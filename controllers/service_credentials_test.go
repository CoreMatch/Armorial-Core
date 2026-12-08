package controllers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/lnb/HRPAuth-Backend-Go/config"
	"github.com/lnb/HRPAuth-Backend-Go/database"
	"github.com/lnb/HRPAuth-Backend-Go/registry"
	"github.com/lnb/HRPAuth-Backend-Go/services"
)

func TestManagedServiceCredentialLifecycle(t *testing.T) {
	r := setupRegisterClientEnv(t)
	seedSuperClientRow(t)
	config.AppConfig.OAuth2.AccessTokenTTL = 300
	config.AppConfig.OAuth2.EnforcedOpsScopes = []string{"ops.sdk.read"}
	for _, stmt := range []string{
		"CREATE TABLE oauth2_service_credentials (client_key INTEGER, credential_id TEXT, secret_digest TEXT, retired_at DATETIME, PRIMARY KEY (client_key, credential_id))",
		"ALTER TABLE oauth2_access_tokens ADD COLUMN credential_id TEXT",
	} {
		if err := database.DB.Exec(stmt).Error; err != nil {
			t.Fatal(err)
		}
	}
	oc := NewOAuth2Controller(nil, nil)
	r.POST("/oauth/token", oc.Token)
	r.POST("/internal/oauth/clients", oc.CreateServiceClient)
	r.PUT("/internal/oauth/clients/:client_id/scopes", oc.UpdateServiceClientScopes)
	r.POST("/internal/oauth/clients/:client_id/credentials", oc.RotateServiceClientCredential)
	r.DELETE("/internal/oauth/clients/:client_id/credentials/:credential_id", oc.RetireServiceClientCredential)
	r.GET("/scoped", func(c *gin.Context) {
		if requireOpsScope(c, "ops.sdk.read") {
			respondOK(c, "allowed", nil)
		}
	})
	const base = "/internal/oauth/clients"
	const clientID = "no-presence"
	const firstBody = `{"client_id":"no-presence","credential_id":"first","scopes":["ops.sdk.read"]}`
	super := basicAuthHeader("test-super", "super-secret")
	call := func(method, path, auth, body string, status int) map[string]any {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", auth)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s %s = %d, want %d: %s", method, path, w.Code, status, w.Body)
		}
		if status == http.StatusCreated && w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("issued secret response was cacheable")
		}
		return decodeBody(t, w)
	}
	issuedValue := func(envelope map[string]any, key string) string {
		t.Helper()
		return envelope["data"].(map[string]any)[key].(string)
	}
	exchange := func(secret, scope string, status int) map[string]any {
		t.Helper()
		return call(http.MethodPost, "/oauth/token", basicAuthHeader(clientID, secret),
			`{"grant_type":"client_credentials","scope":"`+scope+`"}`, status)
	}

	call(http.MethodPost, base, "", firstBody, http.StatusUnauthorized)
	call(http.MethodPost, base, super, `{"client_id":"db-reader","credential_id":"first","scopes":["db.line.read"]}`, http.StatusBadRequest)
	first := issuedValue(call(http.MethodPost, base, super, firstBody, http.StatusCreated), "client_secret")
	call(http.MethodPost, base, super, firstBody, http.StatusConflict)
	call(http.MethodPost, base, basicAuthHeader(clientID, first), firstBody, http.StatusUnauthorized)
	var digest string
	if err := database.DB.Raw("SELECT secret_digest FROM oauth2_service_credentials WHERE credential_id = 'first'").Scan(&digest).Error; err != nil {
		t.Fatal(err)
	}
	if digest == first || len(digest) != 64 {
		t.Fatal("expected only a credential digest to be stored")
	}

	exchange(first, "ops.sdk.write", http.StatusBadRequest)
	firstToken := issuedValue(exchange(first, "ops.sdk.read", http.StatusOK), "access_token")
	call(http.MethodGet, "/scoped", "Bearer "+firstToken, "", http.StatusOK)
	second := issuedValue(call(http.MethodPost, base+"/"+clientID+"/credentials", super,
		`{"credential_id":"second"}`, http.StatusCreated), "client_secret")
	secondToken := issuedValue(exchange(second, "ops.sdk.read", http.StatusOK), "access_token")
	exchange(first, "ops.sdk.read", http.StatusOK)
	call(http.MethodDelete, base+"/"+clientID+"/credentials/first", super, "", http.StatusOK)
	call(http.MethodDelete, base+"/"+clientID+"/credentials/first", super, "", http.StatusOK)
	exchange(first, "ops.sdk.read", http.StatusUnauthorized)
	call(http.MethodGet, "/scoped", "Bearer "+firstToken, "", http.StatusUnauthorized)
	call(http.MethodGet, "/scoped", "Bearer "+secondToken, "", http.StatusOK)

	call(http.MethodPut, base+"/"+clientID+"/scopes", super, `{"scopes":[]}`, http.StatusOK)
	if _, err := services.NewOAuth2Service().ResolveAccessToken(secondToken); err == nil {
		t.Fatal("scope reduction left a broader token active")
	}
	emptyToken := issuedValue(exchange(second, "", http.StatusOK), "access_token")
	call(http.MethodGet, "/scoped", "Bearer "+emptyToken, "", http.StatusForbidden)
	config.AppConfig.OAuth2.EnforcedOpsScopes = nil
	call(http.MethodGet, "/scoped", "Bearer "+emptyToken, "", http.StatusOK)
}

func TestCredentialRoutesBypassServiceForwarding(t *testing.T) {
	gin.SetMode(gin.TestMode)
	rules := NewRouteRegistry()
	rules.rules["relay-target"] = []RouteRule{{
		Service: "relay-target", Paths: []string{"/internal/oauth/*", "/oauth/*"},
		PreURL: "http://127.0.0.1:1", PostURL: "http://127.0.0.1:1",
	}}
	relays := NewRelayRegistry()
	relays.rules["/internal"] = RelayRule{Service: "relay-target", Dest: "/internal", Source: "http://127.0.0.1:1"}
	relays.rules["/oauth"] = RelayRule{Service: "relay-target", Dest: "/oauth", Source: "http://127.0.0.1:1"}
	presence := registry.NewPresenceRegistry()
	r := gin.New()
	r.Use(RelayMiddleware(relays, presence), OrchestrationMiddleware(rules, presence))
	for _, path := range []string{"/oauth/token", "/oauth/register", "/internal/oauth/clients", "/internal/oauth/clients/example/scopes"} {
		r.POST(path, func(c *gin.Context) { c.Status(http.StatusNoContent) })
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, nil))
		if w.Code != http.StatusNoContent {
			t.Fatalf("credential endpoint %s did not reach Core: status %d", path, w.Code)
		}
	}
}
