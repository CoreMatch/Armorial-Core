package services

import (
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"testing"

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
