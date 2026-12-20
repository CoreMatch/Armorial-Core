package services

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/lnb/HRPAuth-Backend-Go/config"
	"github.com/lnb/HRPAuth-Backend-Go/database"
	"github.com/lnb/HRPAuth-Backend-Go/models"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func setupRefreshTokenDB(t *testing.T) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "oauth2.db")+"?_foreign_keys=on"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	// SQLite needs a text column in place of MySQL's subject_type enum.
	if err := db.Exec(`CREATE TABLE oauth2_access_tokens (
        site_session_id TEXT, primary_authenticated_at DATETIME,
        external_auth_provider_id TEXT, external_auth_generation INTEGER,
        desktop_family TEXT, desktop_lease TEXT,
		id INTEGER PRIMARY KEY, access_token TEXT UNIQUE, client_id TEXT, user_id TEXT,
		scopes TEXT, subject_type TEXT, target_uid INTEGER, target_email TEXT, resource TEXT,
		expires_at DATETIME, revoked_at DATETIME, created_at DATETIME
	)`).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`CREATE TABLE oauth2_refresh_tokens (
		id INTEGER PRIMARY KEY, refresh_token TEXT UNIQUE, client_id TEXT, user_id TEXT,
		scopes TEXT, expires_at DATETIME, revoked_at DATETIME, created_at DATETIME,
		access_token_id INTEGER NOT NULL REFERENCES oauth2_access_tokens(id) ON DELETE CASCADE
	)`).Error; err != nil {
		t.Fatal(err)
	}

	oldDB, oldConfig := database.DB, config.AppConfig
	database.DB = db
	config.AppConfig = &config.Config{OAuth2: config.OAuth2Config{
		PublicClientID: "test-client", AccessTokenTTL: 3600, RefreshTokenTTL: config.MaxOAuth2UserSessionSeconds,
	}}
	t.Cleanup(func() {
		database.DB, config.AppConfig = oldDB, oldConfig
	})
}

// Seed the lifetimes a previous Core version would have issued.
func seedLegacyTokenPair(t *testing.T, issuedAt time.Time) (*models.OAuth2AccessToken, *models.OAuth2RefreshToken) {
	t.Helper()
	access, refresh, err := createUserTokenPair(database.DB, "test-client", "test-user", nil, issuedAt)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.DB.Model(refresh).Update("expires_at", issuedAt.Add(30*24*time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
	return access, refresh
}

func TestOAuth2CleanupPreservesRefreshWindow(t *testing.T) {
	setupRefreshTokenDB(t)
	service := NewOAuth2Service()
	now := time.Now()
	_, recent := seedLegacyTokenPair(t, now.Add(-maxUserSessionAge+time.Hour))
	_, inactive := seedLegacyTokenPair(t, now.Add(-maxUserSessionAge))

	if _, _, err := service.RefreshUserToken("test-client", inactive.RefreshToken); !errors.Is(err, ErrOAuthInvalidGrant) {
		t.Fatalf("legacy refresh token at the 14-day cutoff: %v", err)
	}
	deleted, err := service.CleanupExpiredAccessTokens()
	if err != nil || deleted != 1 {
		t.Fatalf("cleanup deleted %d access rows, want 1: %v", deleted, err)
	}
	if err := database.DB.First(&models.OAuth2RefreshToken{}, inactive.ID).Error; !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("expected cascade deletion of inactive refresh token, got %v", err)
	}

	_, rotated, err := service.RefreshUserToken("test-client", recent.RefreshToken)
	if err != nil {
		t.Fatalf("token within refresh window was lost in cleanup: %v", err)
	}
	if rotated.RefreshToken == recent.RefreshToken || rotated.CreatedAt.Before(now) ||
		rotated.ExpiresAt.Sub(rotated.CreatedAt) != maxUserSessionAge {
		t.Fatal("rotation did not issue a new 14-day refresh window")
	}
	if _, _, err := service.RefreshUserToken("test-client", recent.RefreshToken); !errors.Is(err, ErrOAuthInvalidGrant) {
		t.Fatalf("expected rotated token to be single-use, got %v", err)
	}
}

func TestOAuth2RefreshRollsBackConsumptionWhenIssuanceFails(t *testing.T) {
	setupRefreshTokenDB(t)
	service := NewOAuth2Service()
	_, previous := seedLegacyTokenPair(t, time.Now())
	if err := database.DB.Exec(`CREATE TRIGGER fail_refresh BEFORE INSERT ON oauth2_refresh_tokens
		BEGIN SELECT RAISE(ABORT, 'refresh insert failed'); END`).Error; err != nil {
		t.Fatal(err)
	}
	if _, _, err := service.RefreshUserToken("test-client", previous.RefreshToken); err == nil {
		t.Fatal("expected a failed refresh while insertion is blocked")
	}
	if err := database.DB.Exec("DROP TRIGGER fail_refresh").Error; err != nil {
		t.Fatal(err)
	}
	if _, _, err := service.RefreshUserToken("test-client", previous.RefreshToken); err != nil {
		t.Fatalf("failed issuance consumed the previous refresh token: %v", err)
	}
}

func TestOAuth2UserAccessCannotOutliveInactivityLimit(t *testing.T) {
	setupRefreshTokenDB(t)
	service := NewOAuth2Service()
	now := time.Now()
	access, _ := seedLegacyTokenPair(t, now.Add(-maxUserSessionAge))
	if err := database.DB.Model(access).Update("expires_at", now.Add(time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := service.ResolveAccessToken(access.AccessToken); !errors.Is(err, ErrOAuthInvalidGrant) {
		t.Fatalf("legacy user access token at the 14-day cutoff: %v", err)
	}
}

func TestExternalSessionRevocationSurvivesRefresh(t *testing.T) {
	setupRefreshTokenDB(t)
	if err := database.DB.AutoMigrate(&ExternalAuthProvider{}, &externalAuthRevocation{}, &models.User{}); err != nil {
		t.Fatal(err)
	}
	provider := ExternalAuthProvider{ID: "fixture", ClientID: "fixture", FlowGeneration: 2, SessionGeneration: 1}
	if err := database.DB.Create(&provider).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.DB.Exec("CREATE TABLE oauth2_clients (id INTEGER PRIMARY KEY, client_id TEXT, is_active INTEGER)").Error; err != nil {
		t.Fatal(err)
	}
	if err := database.DB.Exec("INSERT INTO oauth2_clients (client_id, is_active) VALUES (?, 1)", "test-client").Error; err != nil {
		t.Fatal(err)
	}
	access, refresh := seedLegacyTokenPair(t, time.Now())
	siteID := "fixture-session"
	when := access.CreatedAt
	if err := setSiteSessionOrigin(database.DB, access, &siteID, &when, &provider.ID, &provider.SessionGeneration); err != nil {
		t.Fatal(err)
	}
	oauth := NewOAuth2Service()
	rotated, rotatedRefresh, err := oauth.RefreshUserToken("test-client", refresh.RefreshToken)
	if err != nil || rotated.SiteSessionID == nil || *rotated.SiteSessionID != siteID ||
		rotated.PrimaryAuthenticatedAt == nil || !rotated.PrimaryAuthenticatedAt.Equal(when) {
		t.Fatalf("refresh did not retain first authentication: %v", err)
	}
	if _, err := oauth.ResolveAccessToken(rotated.AccessToken); err != nil {
		t.Fatal(err)
	}
	localAccess, localRefresh, err := oauth.IssueFirstPartyUserTokens("test-user")
	if err != nil {
		t.Fatal(err)
	}
	otherProvider := ExternalAuthProvider{ID: "sibling", ClientID: "sibling", FlowGeneration: 1, SessionGeneration: 1}
	if err := database.DB.Create(&otherProvider).Error; err != nil {
		t.Fatal(err)
	}
	otherAccess, otherRefresh := seedLegacyTokenPair(t, time.Now())
	otherSessionID := "sibling-session"
	otherWhen := otherAccess.CreatedAt
	if err := setSiteSessionOrigin(database.DB, otherAccess, &otherSessionID, &otherWhen, &otherProvider.ID, &otherProvider.SessionGeneration); err != nil {
		t.Fatal(err)
	}

	flows := ExternalAuthFlows{DB: database.DB}
	for range 2 {
		generation, err := flows.RevokeSessions(context.Background(), provider.ID, "incident-1", "fixture-operator")
		if err != nil || generation != 2 {
			t.Fatalf("revocation generation = %d, err = %v", generation, err)
		}
	}
	if _, err := oauth.ResolveAccessToken(rotated.AccessToken); !errors.Is(err, ErrOAuthInvalidGrant) {
		t.Fatalf("revoked external access token accepted: %v", err)
	}
	if _, _, err := oauth.RefreshUserToken("test-client", rotatedRefresh.RefreshToken); !errors.Is(err, ErrOAuthInvalidGrant) {
		t.Fatalf("revoked external refresh token accepted: %v", err)
	}
	if _, err := oauth.ResolveAccessToken(localAccess.AccessToken); err != nil {
		t.Fatalf("local session was affected: %v", err)
	}
	if _, _, err := oauth.RefreshUserToken("test-client", localRefresh.RefreshToken); err != nil {
		t.Fatalf("local refresh was affected: %v", err)
	}
	if _, err := oauth.ResolveAccessToken(otherAccess.AccessToken); err != nil {
		t.Fatalf("another provider's access was affected: %v", err)
	}
	if _, _, err := oauth.RefreshUserToken("test-client", otherRefresh.RefreshToken); err != nil {
		t.Fatalf("another provider's refresh was affected: %v", err)
	}
}
