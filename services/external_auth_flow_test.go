package services

import (
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/lnb/HRPAuth-Backend-Go/config"
	"github.com/lnb/HRPAuth-Backend-Go/models"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestExternalAuthFlowAssertionAndCancel(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&ExternalAuthProvider{}, &ExternalAuthProviderMetadata{}, &externalAuthFlow{}); err != nil {
		t.Fatal(err)
	}
	provider := ExternalAuthProvider{
		ID: "fixture", ClientID: "fixture-service", AuthorizationURL: "https://fixture.example/authorize",
		AllowLogin: true, Enabled: true, FlowGeneration: 1, SessionGeneration: 1,
	}
	if err := db.Create(&provider).Error; err != nil {
		t.Fatal(err)
	}
	present := false
	flows := ExternalAuthFlows{DB: db, Present: func(clientID string) bool {
		return present && clientID == provider.ClientID
	}}
	ctx := context.Background()
	if _, err := flows.Start(ctx, provider.ID, "login"); !errors.Is(err, ErrExternalProviderUnavailable) {
		t.Fatalf("start without presence: %v", err)
	}
	present = true
	if _, err := flows.Start(ctx, provider.ID, "login"); !errors.Is(err, ErrExternalProviderUnavailable) {
		t.Fatalf("start without authenticated lease: %v", err)
	}
	registration := ExternalAuthProviderRegistration{
		ExternalAuthProviderDisplay: ExternalAuthProviderDisplay{
			ID: provider.ID, Labels: map[string]string{"en": "Fixture"}, Icon: "generic", Actions: []string{"login"},
		},
		AuthorizationURL: provider.AuthorizationURL,
	}
	if _, err := flows.RegisterProvider(ctx, "another-client", provider.ID, registration); !errors.Is(err, ErrExternalProviderForbidden) {
		t.Fatalf("registration by another client: %v", err)
	}
	for range 2 {
		if _, err := flows.RegisterProvider(ctx, provider.ClientID, provider.ID, registration); err != nil {
			t.Fatal(err)
		}
	}
	display, err := flows.ListProviders(ctx)
	if err != nil || len(display) != 1 || display[0].Labels["en"] != "Fixture" || display[0].Actions[0] != "login" {
		t.Fatalf("unexpected discovered providers: %+v (%v)", display, err)
	}
	present = false
	display, err = flows.ListProviders(ctx)
	if err != nil || len(display) != 0 {
		t.Fatalf("provider without presence discovered: %+v (%v)", display, err)
	}
	present = true
	if _, err := flows.Start(ctx, provider.ID, "register"); !errors.Is(err, ErrExternalProviderUnavailable) {
		t.Fatalf("start with unauthorized entrypoint: %v", err)
	}
	start, err := flows.Start(ctx, provider.ID, "login")
	if err != nil {
		t.Fatal(err)
	}
	target, err := url.Parse(start.AuthorizationURL)
	if err != nil || target.Query().Get("flow_id") != start.FlowID || target.Query().Has("browser_proof") {
		t.Fatalf("unexpected browser authorization target: %s, %v", start.AuthorizationURL, err)
	}
	assertion := ExternalAuthAssertion{
		Challenge: target.Query().Get("challenge"), Result: "verified", Subject: "CaseSensitive",
		ReceiptSHA256: base64.RawURLEncoding.EncodeToString(externalProofDigest(externalRandom(32))),
	}
	if err := flows.Assert(ctx, "another-client", start.FlowID, assertion); !errors.Is(err, ErrExternalProviderForbidden) {
		t.Fatalf("cross-provider assertion: %v", err)
	}
	if err := flows.Assert(ctx, provider.ClientID, start.FlowID, assertion); err != nil {
		t.Fatal(err)
	}
	if err := flows.Assert(ctx, provider.ClientID, start.FlowID, assertion); err != nil {
		t.Fatalf("exact replay should be acknowledged: %v", err)
	}
	assertion.Subject = "casesensitive"
	if err := flows.Assert(ctx, provider.ClientID, start.FlowID, assertion); !errors.Is(err, ErrExternalAssertionConflict) {
		t.Fatalf("changed assertion: %v", err)
	}
	if err := db.Model(&provider).Update("flow_generation", 2).Error; err != nil {
		t.Fatal(err)
	}
	if err := flows.Assert(ctx, provider.ClientID, start.FlowID, assertion); !errors.Is(err, ErrExternalProviderUnavailable) {
		t.Fatalf("stale generation accepted: %v", err)
	}
	if err := flows.Cancel(ctx, start.FlowID, externalRandom(32)); !errors.Is(err, ErrExternalFlowInvalid) {
		t.Fatalf("cancel with wrong proof: %v", err)
	}
	for range 2 {
		if err := flows.Cancel(ctx, start.FlowID, start.BrowserProof); err != nil {
			t.Fatalf("cancel: %v", err)
		}
	}
}

func TestExternalAuthGrantDisableFencesExistingFlow(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&ExternalAuthProvider{}, &ExternalAuthProviderMetadata{}, &externalAuthFlow{}); err != nil {
		t.Fatal(err)
	}
	oldConfig := config.AppConfig
	config.AppConfig = &config.Config{OAuth2: config.OAuth2Config{
		ServiceTokenResources: map[string]string{
			"fixture-client": "https://armorial.example" + ExternalAuthResourcePath,
			"another-client": "https://armorial.example" + ExternalAuthResourcePath,
		},
	}}
	t.Cleanup(func() { config.AppConfig = oldConfig })
	flows := ExternalAuthFlows{DB: db, Present: func(string) bool { return true }}
	ctx := context.Background()
	grant := ExternalAuthGrant{
		ID: "fixture", ClientID: "fixture-client", AuthorizationURL: "https://fixture.example/login",
		Actions: []string{"login"}, Enabled: true,
	}
	if err := flows.PutGrant(ctx, grant); err != nil {
		t.Fatal(err)
	}
	request := ExternalAuthProviderRegistration{
		ExternalAuthProviderDisplay: ExternalAuthProviderDisplay{
			ID: grant.ID, Labels: map[string]string{"en": "Fixture"}, Icon: "generic", Actions: grant.Actions,
		},
		AuthorizationURL: grant.AuthorizationURL,
	}
	if _, err := flows.RegisterProvider(ctx, grant.ClientID, grant.ID, request); err != nil {
		t.Fatal(err)
	}
	start, err := flows.Start(ctx, grant.ID, "login")
	if err != nil {
		t.Fatal(err)
	}
	target, err := url.Parse(start.AuthorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	moved := grant
	moved.ClientID = "another-client"
	if err := flows.PutGrant(ctx, moved); !errors.Is(err, ErrExternalProviderForbidden) {
		t.Fatalf("provider namespace reassigned: %v", err)
	}
	if err := flows.DisableGrant(ctx, grant.ID); err != nil {
		t.Fatal(err)
	}
	if err := flows.PutGrant(ctx, grant); err != nil {
		t.Fatal(err)
	}
	if _, err := flows.Start(ctx, grant.ID, "login"); !errors.Is(err, ErrExternalProviderUnavailable) {
		t.Fatalf("re-enabled provider without fresh metadata: %v", err)
	}
	if _, err := flows.RegisterProvider(ctx, grant.ClientID, grant.ID, request); err != nil {
		t.Fatal(err)
	}
	assertion := ExternalAuthAssertion{
		Challenge: target.Query().Get("challenge"), Result: "verified", Subject: "fixture",
		ReceiptSHA256: base64.RawURLEncoding.EncodeToString(externalProofDigest(externalRandom(32))),
	}
	if err := flows.Assert(ctx, grant.ClientID, start.FlowID, assertion); !errors.Is(err, ErrExternalProviderUnavailable) {
		t.Fatalf("re-enabled provider revived an old flow: %v", err)
	}
}

func TestExternalAuthResumeAndRegister(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&models.User{}, &ExternalAuthProvider{}, &ExternalAuthProviderMetadata{}, &externalAuthFlow{}, &externalAuthLink{}, &externalAuthLinkRemoval{}); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		"CREATE TABLE core_account_identity_write_lock (id INTEGER PRIMARY KEY)",
		"INSERT INTO core_account_identity_write_lock (id) VALUES (1)",
	} {
		if err := db.Exec(stmt).Error; err != nil {
			t.Fatal(err)
		}
	}
	provider := ExternalAuthProvider{
		ID: "fixture", ClientID: "fixture", AuthorizationURL: "https://fixture.example/login",
		AllowLogin: true, Enabled: true, FlowGeneration: 1, SessionGeneration: 1,
	}
	if err := db.Create(&provider).Error; err != nil {
		t.Fatal(err)
	}
	flows := ExternalAuthFlows{DB: db, Present: func(string) bool { return true }}
	ctx := context.Background()
	metadata := ExternalAuthProviderRegistration{
		ExternalAuthProviderDisplay: ExternalAuthProviderDisplay{
			ID: provider.ID, Labels: map[string]string{"en": "Fixture"}, Icon: "generic", Actions: []string{"login"},
		},
		AuthorizationURL: provider.AuthorizationURL,
	}
	if _, err := flows.RegisterProvider(ctx, provider.ID, provider.ID, metadata); err != nil {
		t.Fatal(err)
	}

	prove := func() (ExternalAuthStart, string) {
		t.Helper()
		start, err := flows.Start(ctx, provider.ID, "login")
		if err != nil {
			t.Fatal(err)
		}
		target, err := url.Parse(start.AuthorizationURL)
		if err != nil {
			t.Fatal(err)
		}
		receipt := externalRandom(32)
		if err := flows.Assert(ctx, provider.ID, start.FlowID, ExternalAuthAssertion{
			Challenge: target.Query().Get("challenge"), Result: "verified", Subject: "fixture",
			ReceiptSHA256: base64.RawURLEncoding.EncodeToString(externalProofDigest(receipt)),
		}); err != nil {
			t.Fatal(err)
		}
		return start, receipt
	}

	start, receipt := prove()
	if _, err := flows.Resume(ctx, start.FlowID, start.BrowserProof, externalRandom(32)); !errors.Is(err, ErrExternalFlowInvalid) {
		t.Fatalf("resume with bad receipt: %v", err)
	}
	outcome, err := flows.Resume(ctx, start.FlowID, start.BrowserProof, receipt)
	if err != nil || outcome.User != nil || !outcome.CanLinkExistingAccount {
		t.Fatalf("expected the registration continuation: %+v, %v", outcome, err)
	}
	created, err := flows.RegisterLocal(ctx, start.FlowID, start.BrowserProof, "test@example.com", "Fixture", "fixture-hash", "127.0.0.1")
	if err != nil || created.User == nil || created.Reservation == "" {
		t.Fatalf("registration did not reserve a login: %+v, %v", created, err)
	}
	if _, err := flows.RegisterLocal(ctx, start.FlowID, start.BrowserProof, "duplicate@example.com", "Duplicate", "fixture-hash", "127.0.0.1"); !errors.Is(err, ErrExternalAssertionConflict) {
		t.Fatalf("registration replay: %v", err)
	}
	start, receipt = prove()
	linked, err := flows.Resume(ctx, start.FlowID, start.BrowserProof, receipt)
	if err != nil || linked.User == nil || linked.User.UUID != created.User.UUID {
		t.Fatalf("linked login failed: %+v, %v", linked, err)
	}
	if _, err := flows.Resume(ctx, start.FlowID, start.BrowserProof, receipt); !errors.Is(err, ErrExternalAssertionConflict) {
		t.Fatalf("login reserved twice: %v", err)
	}
	if err := db.Model(created.User).Update("deleted_at", time.Now()).Error; err != nil {
		t.Fatal(err)
	}
	start, receipt = prove()
	if _, err := flows.Resume(ctx, start.FlowID, start.BrowserProof, receipt); !errors.Is(err, ErrExternalIdentityConflict) {
		t.Fatalf("soft-deleted login was not rejected: %v", err)
	}
	removed, err := flows.RemoveLink(ctx, provider.ID, created.User.UUID, "operator", "fixture-request")
	if !removed || err != nil {
		t.Fatalf("unlink: removed=%t, err=%v", removed, err)
	}
	removed, err = flows.RemoveLink(ctx, provider.ID, created.User.UUID, "operator", "retry")
	if removed || err != nil {
		t.Fatalf("unlink replay: removed=%t, err=%v", removed, err)
	}
	var audit externalAuthLinkRemoval
	if err := db.First(&audit).Error; err != nil || audit.ProviderID != provider.ID ||
		audit.UserID != created.User.UUID || audit.OperatorID != "operator" || audit.RequestID != "fixture-request" {
		t.Fatalf("unlink audit: %+v, err=%v", audit, err)
	}

}
