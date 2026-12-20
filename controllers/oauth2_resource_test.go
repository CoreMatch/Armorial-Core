package controllers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/lnb/HRPAuth-Backend-Go/config"
	"github.com/lnb/HRPAuth-Backend-Go/database"
)

func TestRWResourceTokenLifecycle(t *testing.T) {
	const resource = "https://cascade.example.invalid/rw"
	const sibling = "https://cascade-b.example.invalid/rw"
	r := setupRegisterClientEnv(t)
	seedSuperClientRow(t)
	config.AppConfig.Manage.Token = "test-manage"
	config.AppConfig.OAuth2.AccessTokenTTL = 300
	config.AppConfig.OAuth2.ServiceTokenResources = map[string]string{"arena-rw": resource}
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
	r.POST("/internal/verify-token", NewAuthController().VerifyToken)
	r.GET("/legacy-ops", func(c *gin.Context) {
		if RequireAuthLevel(c, SecurityLevelOps) {
			c.Status(http.StatusOK)
		}
	})
	call := func(path, auth string, body gin.H, status int) map[string]any {
		t.Helper()
		method := http.MethodPost
		if path == "/legacy-ops" {
			method = http.MethodGet
		}
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.Header.Set("Authorization", auth)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s returned %d, want %d", path, w.Code, status)
		}
		if w.Body.Len() == 0 {
			return nil
		}
		return decodeBody(t, w)
	}
	dataField := func(envelope map[string]any, field string) string {
		t.Helper()
		data, _ := envelope["data"].(map[string]any)
		value, ok := data[field].(string)
		if !ok {
			t.Fatalf("missing %q in response", field)
		}
		return value
	}
	makeClient := func(id string, scopes ...string) string {
		t.Helper()
		reply := call("/internal/oauth/clients", basicAuthHeader("test-super", "super-secret"),
			gin.H{"client_id": id, "credential_id": "initial", "scopes": scopes}, http.StatusCreated)
		return basicAuthHeader(id, dataField(reply, "client_secret"))
	}
	exchange := func(auth, audience, scope string, status int) map[string]any {
		t.Helper()
		return call("/oauth/token", auth, gin.H{
			"grant_type": "client_credentials", "resource": audience, "scope": scope,
		}, status)
	}
	arena := makeClient("arena-rw", "rw_lobby_read", "rw_binding_decide", "rw_invitation_manage", "rw_selection_bind", "ops.token.verify")
	verifier := makeClient("cascade-verifier", "ops.token.verify")
	unscoped := makeClient("legacy-service", "rw_lobby_read")
	for _, invalid := range []string{"", sibling, resource + "?query", "http://cascade.example.invalid/rw"} {
		if got := exchange(arena, invalid, "rw_lobby_read", http.StatusBadRequest)["code"]; got != CodeOAuthInvalidTarget {
			t.Fatalf("wrong error code for invalid target: %v", got)
		}
	}
	exchange(arena, resource, "ops.token.verify", http.StatusBadRequest)
	exchange(arena, resource, "", http.StatusBadRequest)
	exchange(verifier, resource, "ops.token.verify", http.StatusBadRequest)
	exchange(unscoped, "", "rw_lobby_read", http.StatusBadRequest)
	exchange(arena, "", "rw_invitation_manage", http.StatusBadRequest)
	exchange(arena, sibling, "rw_invitation_manage", http.StatusBadRequest)

	token := dataField(exchange(arena, resource, "rw_lobby_read", http.StatusOK), "access_token")
	invitation := dataField(exchange(arena, resource, "rw_invitation_manage", http.StatusOK), "access_token")
	selection := dataField(exchange(arena, resource, "rw_selection_bind", http.StatusOK), "access_token")
	verifierToken := dataField(exchange(verifier, "", "ops.token.verify", http.StatusOK), "access_token")
	verify := func(auth, value, audience string, status int) map[string]any {
		t.Helper()
		return call("/internal/verify-token", "Bearer "+auth, gin.H{"token": value, "resource": audience}, status)
	}
	result := verify(verifierToken, token, resource, http.StatusOK)
	if dataField(result, "client_id") != "arena-rw" || dataField(result, "resource") != resource {
		t.Fatal("verification did not return the issuing client and the bound resource")
	}
	verify(verifierToken, token, sibling, http.StatusUnauthorized)
	verify(verifierToken, invitation, resource, http.StatusOK)
	verify(verifierToken, invitation, sibling, http.StatusUnauthorized)
	verify(verifierToken, selection, resource, http.StatusOK)
	verify(verifierToken, selection, sibling, http.StatusUnauthorized)
	verify(verifierToken, token, "", http.StatusUnauthorized)
	verify(verifierToken, verifierToken, resource, http.StatusUnauthorized)
	verify("test-manage", token, resource, http.StatusForbidden)
	verify(token, token, resource, http.StatusUnauthorized)
	verify("test-manage", verifierToken, "", http.StatusOK)
	call("/legacy-ops", "Bearer "+token, nil, http.StatusUnauthorized)

	delete(config.AppConfig.OAuth2.ServiceTokenResources, "arena-rw")
	verify(verifierToken, token, resource, http.StatusUnauthorized)
}
