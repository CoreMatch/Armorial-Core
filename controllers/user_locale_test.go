package controllers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lnb/HRPAuth-Backend-Go/config"
	"github.com/lnb/HRPAuth-Backend-Go/database"
	"github.com/lnb/HRPAuth-Backend-Go/models"
)

func TestAccountLocalePersistsAndOnlyFirstPartyUserCanChangeIt(t *testing.T) {
	router := setupVerifyTokenEnv(t)
	info := NewUserInfoController()
	router.POST("/user", info.GetUser)
	router.PUT("/user/locale", NewUserProfileController().UpdateLocale)
	router.GET("/services/users/by-uid/:uid", info.GetUserUUIDInternal)
	config.AppConfig.OAuth2.PublicClientID = "armorial-web"
	config.AppConfig.OAuth2.EnforcedOpsScopes = []string{"ops.users.read"}
	user := models.User{UID: 1, UUID: strings.Repeat("a", 32), Username: "Alice"}
	other := models.User{UID: 2, UUID: strings.Repeat("b", 32), Username: "Bob"}
	if err := database.DB.Create(&[]models.User{user, other}).Error; err != nil {
		t.Fatal(err)
	}
	for _, token := range []models.OAuth2AccessToken{
		{AccessToken: "alice-web", ClientID: "armorial-web", UserID: &user.UUID, Scopes: `["user.read"]`, SubjectType: "user"},
		{AccessToken: "alice-external", ClientID: "external", UserID: &user.UUID, Scopes: `["user.read"]`, SubjectType: "user"},
		{AccessToken: "vicar-token", ClientID: "vicar", Scopes: `["ops.users.read"]`, SubjectType: "service"},
	} {
		client := models.OAuth2Client{ClientID: token.ClientID, IsActive: true}
		if err := database.DB.Create(&client).Error; err != nil {
			t.Fatal(err)
		}
		token.ExpiresAt = time.Now().Add(time.Hour)
		if err := database.DB.Create(&token).Error; err != nil {
			t.Fatal(err)
		}
	}
	request := func(method, path, token, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		if response.Code != status {
			t.Fatalf("%s %s: got %d, want %d (%s)", method, path, response.Code, status, response.Body)
		}
		return response
	}
	locale := func(response *httptest.ResponseRecorder, want any) {
		t.Helper()
		if got, exists := verifyTokenData(t, response)["locale"]; !exists || got != want {
			t.Fatalf("locale = %v, present = %t, want %v", got, exists, want)
		}
	}
	locale(request(http.MethodPost, "/user", "alice-web", "", http.StatusOK), nil)
	request(http.MethodPut, "/user/locale", "alice-external", `{"locale":"en"}`, http.StatusForbidden)
	request(http.MethodPut, "/user/locale", "vicar-token", `{"locale":"en"}`, http.StatusForbidden)
	request(http.MethodPut, "/user/locale", "alice-web", `{"locale":"fr"}`, http.StatusBadRequest)
	locale(request(http.MethodPut, "/user/locale?uid=2", "alice-web", `{"locale":"en"}`, http.StatusOK), "en")
	locale(request(http.MethodPost, "/user", "alice-web", "", http.StatusOK), "en")
	locale(request(http.MethodGet, "/services/users/by-uid/1", "vicar-token", "", http.StatusOK), "en")
	locale(request(http.MethodGet, "/services/users/by-uid/2", "vicar-token", "", http.StatusOK), nil)
}
