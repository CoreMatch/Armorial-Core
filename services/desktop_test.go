package services

import (
	"testing"
	"time"

	"github.com/lnb/HRPAuth-Backend-Go/config"
	"github.com/lnb/HRPAuth-Backend-Go/database"
)

func TestDesktopFamilyIsolation(t *testing.T) {
	setupRefreshTokenDB(t)
	config.AppConfig.OAuth2.RefreshTokenTTL = 30 * 24 * 3600
	db := database.DB
	for _, statement := range []string{
		"CREATE TABLE users (uuid TEXT PRIMARY KEY, uid INTEGER, deleted_at DATETIME)",
		"INSERT INTO users (uuid,uid) VALUES ('player',1)",
		"CREATE TABLE oauth2_clients (id INTEGER PRIMARY KEY, client_id TEXT,is_active INTEGER)",
		"INSERT INTO oauth2_clients VALUES (1,'samuel-desktop',1)",
	} {
		if err := db.Exec(statement).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := db.AutoMigrate(&desktopFamily{}); err != nil {
		t.Fatal(err)
	}
	config.AppConfig.OAuth2.DesktopVerifiers = map[string]string{"arena": arenaResource, "rw": "https://gyllir.mcnb.dev"}
	svc := NewOAuth2Service()
	parent, refresh, err := svc.issueUserTokens(DesktopID, "player", []string{"desktop.exchange"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.ResolveAccessToken(parent.AccessToken); err == nil {
		t.Fatal("parent accepted as business token")
	}
	lease, err := DesktopSession("open", parent.AccessToken, "", "")
	if err != nil {
		t.Fatal(err)
	}
	child, err := ExchangeDesktop(parent.AccessToken, arenaResource, "arena.play", lease)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ResolveDesktopChild(child.AccessToken, arenaResource, "arena"); err != nil {
		t.Fatal(err)
	}
	if _, err = ResolveDesktopChild(child.AccessToken, arenaResource, "rw"); err == nil {
		t.Fatal("wrong verifier")
	}
	if _, err = svc.ResolveAccessToken(child.AccessToken); err == nil {
		t.Fatal("unbound verification accepted child")
	}
	if _, err = ExchangeDesktop(child.AccessToken, arenaResource, "arena.play", lease); err == nil {
		t.Fatal("delegated child")
	}
	if _, err = ExchangeDesktop(parent.AccessToken, arenaResource, "ops.token.verify", lease); err == nil {
		t.Fatal("escalated scope")
	}
	next, nextRefresh, err := svc.RefreshUserToken(DesktopID, refresh.RefreshToken)
	if err != nil || next.RevokeHandle != parent.RevokeHandle {
		t.Fatalf("rotation: %v", err)
	}
	if refresh.ExpiresAt.Sub(refresh.CreatedAt) != 14*24*time.Hour || nextRefresh.ExpiresAt.Sub(nextRefresh.CreatedAt) != 14*24*time.Hour {
		t.Fatal("desktop inactivity window depends on site configuration")
	}
	if _, err = DesktopSession("renew", next.AccessToken, lease, ""); err != nil {
		t.Fatal(err)
	}
	if _, err = DesktopSession("close", next.AccessToken, lease, ""); err != nil {
		t.Fatal(err)
	}
	if _, err = ResolveDesktopChild(child.AccessToken, arenaResource, "arena"); err == nil {
		t.Fatal("closed lease accepted")
	}
	if _, err = DesktopSession("renew", next.AccessToken, lease, ""); err == nil {
		t.Fatal("closed lease revived")
	}
	lease, err = DesktopSession("open", next.AccessToken, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Model(&desktopFamily{}).Where("lease_id = ?", lease).Update("lease_until", time.Now().Add(-time.Second)).Error; err != nil {
		t.Fatal(err)
	}
	if _, err = DesktopSession("renew", next.AccessToken, lease, ""); err == nil {
		t.Fatal("expired lease revived")
	}
	rw, err := ExchangeDesktop(next.AccessToken, "https://gyllir.mcnb.dev", "rw.profiles rw.launch", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = DesktopSession("revoke", "", "", next.RevokeHandle); err != nil {
		t.Fatal(err)
	}
	if _, err = ResolveDesktopChild(rw.AccessToken, "https://gyllir.mcnb.dev", "rw"); err == nil {
		t.Fatal("revoked child")
	}
	if _, _, err = svc.RefreshUserToken(DesktopID, nextRefresh.RefreshToken); err == nil {
		t.Fatal("revoked refresh")
	}
}

func TestDesktopCallback(t *testing.T) {
	const good = "http://127.0.0.1:54321/oauth/callback"
	if !desktopCallback(good) {
		t.Fatal("loopback rejected")
	}
	for _, bad := range []string{good + "?", good + "#", "http://localhost:54321/oauth/callback", "http://127.0.0.1:0/oauth/callback", "http://127.0.0.1:65536/oauth/callback", "http://127.0.0.1:80@other.example/oauth/callback"} {
		if desktopCallback(bad) {
			t.Fatal("accepted", bad)
		}
	}
}
