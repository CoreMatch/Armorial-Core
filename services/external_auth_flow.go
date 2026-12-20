package services

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/url"
	"time"
	"unicode"
	"unicode/utf8"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const ExternalAuthFlowLifetime = 10 * time.Minute

var (
	ErrExternalProviderUnavailable = errors.New("external_provider_unavailable")
	ErrExternalProviderForbidden   = errors.New("external_provider_forbidden")
	ErrExternalFlowInvalid         = errors.New("external_flow_invalid")
	ErrExternalFlowExpired         = errors.New("external_flow_expired")
	ErrExternalAssertionConflict   = errors.New("external_assertion_conflict")
)

type ExternalAuthProvider struct {
	ID                string `gorm:"primaryKey"`
	ClientID          string
	AuthorizationURL  string
	AllowLogin        bool
	AllowRegister     bool
	Enabled           bool
	FlowGeneration    uint64
	SessionGeneration uint64
}

func (ExternalAuthProvider) TableName() string { return "external_auth_providers" }

type ExternalAuthProviderMetadata struct {
	ProviderID     string            `gorm:"primaryKey"`
	Labels         map[string]string `gorm:"serializer:json"`
	Icon           string
	SortOrder      int
	OfferLogin     bool
	OfferRegister  bool
	LeaseExpiresAt time.Time
}

func (ExternalAuthProviderMetadata) TableName() string { return "external_auth_provider_metadata" }

type externalAuthFlow struct {
	ID                        string `gorm:"primaryKey"`
	ProviderID                string
	FlowGeneration            uint64
	Entrypoint                string
	State                     string
	ChallengeDigest           []byte
	BrowserProofDigest        []byte
	AssertionResult           *string
	ReceiptDigest             []byte
	Subject                   []byte
	CompletionDigest          []byte
	LinkConfirmationDigest    []byte
	LinkSessionID             *string
	LinkUserID                *string
	LinkConfirmationExpiresAt *time.Time
	ExpiresAt                 time.Time
}

func (externalAuthFlow) TableName() string { return "external_auth_flows" }

type ExternalAuthStart struct {
	FlowID           string `json:"flow_id"`
	BrowserProof     string `json:"browser_proof"`
	AuthorizationURL string `json:"authorization_url"`
	ExpiresIn        int    `json:"expires_in"`
}

type ExternalAuthAssertion struct {
	Challenge     string `json:"challenge"`
	Result        string `json:"result"`
	ReceiptSHA256 string `json:"receipt_sha256"`
	Subject       string `json:"subject,omitempty"`
}

type ExternalAuthFlows struct {
	DB      *gorm.DB
	Present func(clientID string) bool
}

func (s ExternalAuthFlows) Start(ctx context.Context, providerID, entrypoint string) (ExternalAuthStart, error) {
	if entrypoint != "login" && entrypoint != "register" {
		return ExternalAuthStart{}, ErrExternalFlowInvalid
	}

	flowID := externalRandom(16)
	challenge := externalRandom(32)
	proof := externalRandom(32)
	start := ExternalAuthStart{
		FlowID:       flowID,
		BrowserProof: proof,
		ExpiresIn:    int(ExternalAuthFlowLifetime / time.Second),
	}

	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		provider, err := lockExternalProvider(tx, providerID)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		metadata, err := s.available(tx, provider, now)
		if err != nil {
			return err
		}
		switch entrypoint {
		case "login":
			if !provider.AllowLogin || !metadata.OfferLogin {
				return ErrExternalProviderUnavailable
			}
		case "register":
			if !provider.AllowRegister || !metadata.OfferRegister {
				return ErrExternalProviderUnavailable
			}
		}
		if !validExternalAuthorizationURL(provider.AuthorizationURL) {
			return ErrExternalProviderUnavailable
		}
		target, err := url.Parse(provider.AuthorizationURL)
		if err != nil {
			return ErrExternalProviderUnavailable
		}
		target.RawQuery = url.Values{"flow_id": {flowID}, "challenge": {challenge}}.Encode()
		start.AuthorizationURL = target.String()
		return tx.Create(&externalAuthFlow{
			ID: flowID, ProviderID: provider.ID, FlowGeneration: provider.FlowGeneration,
			Entrypoint: entrypoint, State: "started", ChallengeDigest: externalProofDigest(challenge),
			BrowserProofDigest: externalProofDigest(proof), ExpiresAt: now.Add(ExternalAuthFlowLifetime),
		}).Error
	})
	if err != nil {
		return ExternalAuthStart{}, err
	}
	return start, nil
}

func (s ExternalAuthFlows) Assert(ctx context.Context, clientID, flowID string, assertion ExternalAuthAssertion) error {
	receiptDigest, err := decodeExternalReceiptDigest(assertion.ReceiptSHA256)
	if err != nil || !validExternalValue(assertion.Challenge, 32) || !validExternalAssertion(assertion) {
		return ErrExternalFlowInvalid
	}
	return s.withLockedFlow(ctx, flowID, func(tx *gorm.DB, provider ExternalAuthProvider, flow externalAuthFlow) error {
		if provider.ClientID != clientID {
			return ErrExternalProviderForbidden
		}
		if subtle.ConstantTimeCompare(externalProofDigest(assertion.Challenge), flow.ChallengeDigest) != 1 {
			return ErrExternalFlowInvalid
		}
		now := time.Now().UTC()
		if !now.Before(flow.ExpiresAt) {
			return ErrExternalFlowExpired
		}
		if provider.FlowGeneration != flow.FlowGeneration {
			return ErrExternalProviderUnavailable
		}
		if _, err := s.available(tx, provider, now); err != nil {
			return err
		}
		if flow.AssertionResult != nil {
			if *flow.AssertionResult == assertion.Result && string(flow.Subject) == assertion.Subject &&
				subtle.ConstantTimeCompare(receiptDigest, flow.ReceiptDigest) == 1 {
				return nil
			}
			return ErrExternalAssertionConflict
		}
		if flow.State != "started" {
			return ErrExternalAssertionConflict
		}
		return tx.Model(&flow).Updates(map[string]any{
			"state": "asserted", "assertion_result": assertion.Result, "receipt_digest": receiptDigest,
			"subject": []byte(assertion.Subject),
		}).Error
	})
}

func (s ExternalAuthFlows) Cancel(ctx context.Context, flowID, browserProof string) error {
	if !validExternalValue(browserProof, 32) {
		return ErrExternalFlowInvalid
	}
	return s.withLockedFlow(ctx, flowID, func(tx *gorm.DB, _ ExternalAuthProvider, flow externalAuthFlow) error {
		if subtle.ConstantTimeCompare(externalProofDigest(browserProof), flow.BrowserProofDigest) != 1 {
			return ErrExternalFlowInvalid
		}
		if flow.State == "canceled" {
			return nil
		}
		if !time.Now().Before(flow.ExpiresAt) {
			return ErrExternalFlowExpired
		}
		if flow.State == "completed" {
			return ErrExternalAssertionConflict
		}
		return tx.Model(&flow).Update("state", "canceled").Error
	})
}

func (s ExternalAuthFlows) withLockedFlow(ctx context.Context, id string, transition func(*gorm.DB, ExternalAuthProvider, externalAuthFlow) error) error {
	if !validExternalValue(id, 16) {
		return ErrExternalFlowInvalid
	}
	return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var flow externalAuthFlow
		err := tx.Select("provider_id").First(&flow, "id = ?", id).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrExternalFlowInvalid
		}
		if err != nil {
			return err
		}
		provider, err := lockExternalProvider(tx, flow.ProviderID)
		if err != nil {
			return err
		}
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&flow, "id = ?", id).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrExternalFlowInvalid
			}
			return err
		}
		return transition(tx, provider, flow)
	})
}

func lockExternalProvider(tx *gorm.DB, id string) (ExternalAuthProvider, error) {
	var provider ExternalAuthProvider
	err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&provider, "id = ?", id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ExternalAuthProvider{}, ErrExternalProviderUnavailable
	}
	return provider, err
}

func (s ExternalAuthFlows) available(tx *gorm.DB, provider ExternalAuthProvider, now time.Time) (ExternalAuthProviderMetadata, error) {
	if !provider.Enabled || !s.Present(provider.ClientID) {
		return ExternalAuthProviderMetadata{}, ErrExternalProviderUnavailable
	}
	var metadata ExternalAuthProviderMetadata
	err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&metadata, "provider_id = ?", provider.ID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ExternalAuthProviderMetadata{}, ErrExternalProviderUnavailable
	}
	if err != nil {
		return ExternalAuthProviderMetadata{}, err
	}
	if !now.Before(metadata.LeaseExpiresAt) {
		return ExternalAuthProviderMetadata{}, ErrExternalProviderUnavailable
	}
	return metadata, nil
}

func externalRandom(size int) string {
	value := make([]byte, size)
	rand.Read(value)
	return base64.RawURLEncoding.EncodeToString(value)
}

func validExternalValue(value string, size int) bool {
	if len(value) != base64.RawURLEncoding.EncodedLen(size) {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(decoded) == size
}

func externalProofDigest(proof string) []byte {
	digest := sha256.Sum256([]byte(proof))
	return digest[:]
}

func decodeExternalReceiptDigest(value string) ([]byte, error) {
	if !validExternalValue(value, sha256.Size) {
		return nil, ErrExternalFlowInvalid
	}
	return base64.RawURLEncoding.DecodeString(value)
}

func validExternalAssertion(assertion ExternalAuthAssertion) bool {
	switch assertion.Result {
	case "verified":
		if len(assertion.Subject) == 0 || len(assertion.Subject) > 255 || !utf8.ValidString(assertion.Subject) {
			return false
		}
		for _, r := range assertion.Subject {
			if unicode.IsControl(r) {
				return false
			}
		}
		return true
	case "canceled":
		return assertion.Subject == ""
	default:
		return false
	}
}

// CleanupExpiredExternalFlows bounds each write transaction and stops when the
// caller's deadline expires, leaving the remaining rows for the next sweep.
func (s ExternalAuthFlows) CleanupExpiredExternalFlows(ctx context.Context) (int64, error) {
	const batchSize = 500
	cutoff := time.Now().UTC()
	var total int64
	for {
		var ids []string
		query := s.DB.WithContext(ctx)
		if err := query.Model(&externalAuthFlow{}).Where("expires_at <= ?", cutoff).
			Order("expires_at").Limit(batchSize).Pluck("id", &ids).Error; err != nil {
			return total, err
		}
		if len(ids) == 0 {
			return total, nil
		}
		result := query.Where("id IN ? AND expires_at <= ?", ids, cutoff).Delete(&externalAuthFlow{})
		if result.Error != nil {
			return total, result.Error
		}
		total += result.RowsAffected
	}
}
