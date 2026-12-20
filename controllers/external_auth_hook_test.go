package controllers

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/lnb/HRPAuth-Backend-Go/database"
	"github.com/lnb/HRPAuth-Backend-Go/models"
	"github.com/lnb/HRPAuth-Backend-Go/registry"
	"github.com/lnb/HRPAuth-Backend-Go/services"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestExternalLoginInheritsSitePostVerifyHookWithoutPassword(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&models.WebAuthnCredential{}); err != nil {
		t.Fatal(err)
	}
	previous := database.DB
	database.DB = db
	t.Cleanup(func() { database.DB = previous })
	requests := make(chan []byte, 2)
	callback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		raw, err := io.ReadAll(req.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		requests <- raw
		_, _ = w.Write([]byte(`{"result":"veto"}`))
	}))
	defer callback.Close()

	hooks := NewHookRegistry()
	hooks.rules["fixture"] = []HookRule{
		{Service: "fixture", Paths: []string{"/oauth/login-ticket"}, Phase: HookPhaseAuthInput, URL: callback.URL},
		{Service: "fixture", Paths: []string{"/oauth/login-ticket"}, Phase: HookPhaseAuthPostVerify,
			Capability: HookCapabilityVeto, URL: callback.URL},
	}
	controller := NewOAuth2Controller(hooks, registry.NewPresenceRegistry())
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/external-auth/flows/test/resume", nil)
	controller.continueExternalSiteLogin(c, services.ExternalAuthContinuation{User: &models.User{
		UUID: "test-account", Email: "fixture@example.invalid", Password: "unavailable-to-hook",
	}})
	if w.Code != http.StatusForbidden || len(requests) != 1 {
		t.Fatalf("expected one post-verify veto, status %d and %d callbacks", w.Code, len(requests))
	}
	var callbackData struct {
		Auth map[string]json.RawMessage
	}
	if err := json.Unmarshal(<-requests, &callbackData); err != nil {
		t.Fatal(err)
	}
	if callbackData.Auth["password"] != nil || callbackData.Auth["password_encoding"] != nil {
		t.Fatal("the external-auth hook received password context")
	}
	if string(callbackData.Auth["user_uuid"]) != `"test-account"` {
		t.Fatal("the hook did not receive the resolved Core account")
	}
}
