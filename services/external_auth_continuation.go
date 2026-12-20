package services

import (
	"context"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/lnb/HRPAuth-Backend-Go/models"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var ErrExternalIdentityConflict = errors.New("external_identity_conflict")

type externalAuthLink struct {
	ProviderID string `gorm:"primaryKey"`
	Subject    []byte `gorm:"primaryKey"`
	UserID     string
	CreatedAt  time.Time
}

func (externalAuthLink) TableName() string { return "external_auth_links" }

type ExternalAuthContinuation struct {
	ProviderID             string
	User                   *models.User
	Reservation            string
	ExpiresAt              time.Time
	Canceled               bool
	FactorPending          bool
	CanLinkExistingAccount bool
}

func (s ExternalAuthFlows) Resume(ctx context.Context, flowID, browserProof, receipt string) (ExternalAuthContinuation, error) {
	if !validExternalValue(browserProof, 32) || !validExternalValue(receipt, 32) {
		return ExternalAuthContinuation{}, ErrExternalFlowInvalid
	}
	var outcome ExternalAuthContinuation
	err := s.withLockedFlow(ctx, flowID, func(tx *gorm.DB, provider ExternalAuthProvider, flow externalAuthFlow) error {
		if subtle.ConstantTimeCompare(externalProofDigest(browserProof), flow.BrowserProofDigest) != 1 ||
			subtle.ConstantTimeCompare(externalProofDigest(receipt), flow.ReceiptDigest) != 1 {
			return ErrExternalFlowInvalid
		}
		metadata, err := s.activeContinuation(tx, provider, flow)
		if err != nil {
			return err
		}
		outcome = ExternalAuthContinuation{
			ProviderID: provider.ID, ExpiresAt: flow.ExpiresAt,
			CanLinkExistingAccount: provider.AllowLogin && metadata.OfferLogin,
		}
		if flow.State == "factor_required" {
			outcome.FactorPending = true
			return nil
		}
		if flow.State == "canceled" {
			outcome.Canceled = true
			return nil
		}
		if flow.State != "asserted" && flow.State != "registration_required" {
			return ErrExternalAssertionConflict
		}
		if flow.AssertionResult == nil {
			return ErrExternalFlowInvalid
		}
		if *flow.AssertionResult == "canceled" {
			outcome.Canceled = true
			return tx.Model(&flow).Update("state", "canceled").Error
		}
		if len(flow.CompletionDigest) != 0 {
			return ErrExternalAssertionConflict
		}
		var association externalAuthLink
		err = tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			First(&association, "provider_id = ? AND subject = ?", provider.ID, flow.Subject).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return tx.Model(&flow).Update("state", "registration_required").Error
		}
		if err != nil {
			return err
		}
		user, err := activeExternalCoreUser(tx, association.UserID)
		if err != nil {
			return err
		}
		outcome.User = &user
		outcome.Reservation = externalRandom(32)
		return tx.Model(&flow).Update("completion_digest", externalProofDigest(outcome.Reservation)).Error
	})
	if err != nil {
		return ExternalAuthContinuation{}, err
	}
	return outcome, nil
}

func (s ExternalAuthFlows) RegisterLocal(ctx context.Context, flowID, browserProof, email, username, passwordHash, ip string) (ExternalAuthContinuation, error) {
	if !validExternalValue(browserProof, 32) {
		return ExternalAuthContinuation{}, ErrExternalFlowInvalid
	}
	var outcome ExternalAuthContinuation
	err := s.withLockedFlow(ctx, flowID, func(tx *gorm.DB, provider ExternalAuthProvider, flow externalAuthFlow) error {
		if subtle.ConstantTimeCompare(externalProofDigest(browserProof), flow.BrowserProofDigest) != 1 {
			return ErrExternalFlowInvalid
		}
		if _, err := s.activeContinuation(tx, provider, flow); err != nil {
			return err
		}
		if flow.State != "registration_required" || len(flow.CompletionDigest) != 0 {
			return ErrExternalAssertionConflict
		}
		var matched externalAuthLink
		err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			First(&matched, "provider_id = ? AND subject = ?", provider.ID, flow.Subject).Error
		if err == nil {
			return ErrExternalIdentityConflict
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		user, err := CreateLocalAccount(tx, email, username, passwordHash, ip)
		if err != nil {
			return err
		}
		if err := tx.Create(&externalAuthLink{
			ProviderID: provider.ID, Subject: flow.Subject, UserID: user.UUID, CreatedAt: time.Now().UTC(),
		}).Error; err != nil {
			return err
		}
		outcome = ExternalAuthContinuation{
			ProviderID: provider.ID, User: &user, ExpiresAt: flow.ExpiresAt, Reservation: externalRandom(32),
		}
		return tx.Model(&flow).Updates(map[string]any{
			"state": "asserted", "completion_digest": externalProofDigest(outcome.Reservation),
		}).Error
	})
	if err != nil {
		return ExternalAuthContinuation{}, err
	}
	return outcome, nil
}

func (s ExternalAuthFlows) activeContinuation(tx *gorm.DB, provider ExternalAuthProvider, flow externalAuthFlow) (ExternalAuthProviderMetadata, error) {
	now := time.Now().UTC()
	if !now.Before(flow.ExpiresAt) {
		return ExternalAuthProviderMetadata{}, ErrExternalFlowExpired
	}
	if provider.FlowGeneration != flow.FlowGeneration {
		return ExternalAuthProviderMetadata{}, ErrExternalProviderUnavailable
	}
	return s.available(tx, provider, now)
}

func activeExternalCoreUser(tx *gorm.DB, uuid string) (models.User, error) {
	var user models.User
	err := findUserForIdentityWrite(tx, &user, "uuid = ? AND deleted_at IS NULL", uuid)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return models.User{}, ErrExternalIdentityConflict
	}
	return user, err
}
