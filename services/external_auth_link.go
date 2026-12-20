package services

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"regexp"
	"time"

	"github.com/lnb/HRPAuth-Backend-Go/config"
	"github.com/lnb/HRPAuth-Backend-Go/models"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var ErrExternalReauthenticationRequired = errors.New("external_reauthentication_required")

type ExternalAuthLinkConfirmation struct {
	ID      string `json:"confirmation_id"`
	Account string `json:"account"`
}

func (s ExternalAuthFlows) PrepareLink(ctx context.Context, flowID, browserProof string, session *models.OAuth2AccessToken) (ExternalAuthLinkConfirmation, error) {
	var confirmation ExternalAuthLinkConfirmation
	err := s.withLockedFlow(ctx, flowID, func(tx *gorm.DB, provider ExternalAuthProvider, flow externalAuthFlow) error {
		if err := s.checkLinkFlow(tx, provider, flow, browserProof, session); err != nil {
			return err
		}
		if flow.State != "registration_required" || len(flow.CompletionDigest) != 0 {
			return ErrExternalAssertionConflict
		}
		user, err := activeExternalCoreUser(tx, *session.UserID)
		if err != nil {
			return err
		}
		confirmation = ExternalAuthLinkConfirmation{ID: externalRandom(32), Account: user.Email}
		deadline := minTime(flow.ExpiresAt, time.Now().UTC().Add(2*time.Minute))
		return tx.Model(&flow).Updates(map[string]any{
			"link_confirmation_digest": externalProofDigest(confirmation.ID), "link_user_id": user.UUID,
			"link_session_id": *session.SiteSessionID, "link_confirmation_expires_at": deadline,
		}).Error
	})
	if err != nil {
		return ExternalAuthLinkConfirmation{}, err
	}
	return confirmation, nil
}

func (s ExternalAuthFlows) ConfirmLink(ctx context.Context, flowID, browserProof, confirmation string, session *models.OAuth2AccessToken) error {
	if !validExternalValue(confirmation, 32) {
		return ErrExternalFlowInvalid
	}
	return s.withLockedFlow(ctx, flowID, func(tx *gorm.DB, provider ExternalAuthProvider, flow externalAuthFlow) error {
		if err := s.checkLinkFlow(tx, provider, flow, browserProof, session); err != nil {
			return err
		}
		if flow.LinkUserID == nil || flow.LinkSessionID == nil || *flow.LinkUserID != *session.UserID ||
			*flow.LinkSessionID != *session.SiteSessionID ||
			subtle.ConstantTimeCompare(externalProofDigest(confirmation), flow.LinkConfirmationDigest) != 1 {
			return ErrExternalReauthenticationRequired
		}
		var matched externalAuthLink
		err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			First(&matched, "provider_id = ? AND subject = ?", provider.ID, flow.Subject).Error
		if flow.State == "completed" && err == nil && matched.UserID == *session.UserID {
			return nil
		}
		if flow.State != "registration_required" || len(flow.CompletionDigest) != 0 ||
			flow.LinkConfirmationExpiresAt == nil || !time.Now().Before(*flow.LinkConfirmationExpiresAt) {
			return ErrExternalAssertionConflict
		}
		if err == nil {
			return ErrExternalIdentityConflict
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		if _, err := activeExternalCoreUser(tx, *session.UserID); err != nil {
			return err
		}
		err = tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			First(&matched, "provider_id = ? AND user_id = ?", provider.ID, *session.UserID).Error
		if err == nil {
			return ErrExternalIdentityConflict
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		if err := tx.Create(&externalAuthLink{
			ProviderID: provider.ID, UserID: *session.UserID, Subject: flow.Subject, CreatedAt: time.Now().UTC(),
		}).Error; err != nil {
			return err
		}
		return tx.Model(&flow).Update("state", "completed").Error
	})
}

func (s ExternalAuthFlows) checkLinkFlow(tx *gorm.DB, provider ExternalAuthProvider, flow externalAuthFlow, browserProof string, session *models.OAuth2AccessToken) error {
	if !validExternalValue(browserProof, 32) ||
		subtle.ConstantTimeCompare(externalProofDigest(browserProof), flow.BrowserProofDigest) != 1 {
		return ErrExternalFlowInvalid
	}
	metadata, err := s.activeContinuation(tx, provider, flow)
	if err != nil {
		return err
	}
	if !provider.AllowLogin || !metadata.OfferLogin {
		return ErrExternalProviderForbidden
	}
	now := time.Now()
	if session == nil || session.SubjectType != "user" || session.ClientID != config.AppConfig.OAuth2.PublicClientID ||
		session.SiteSessionID == nil || session.UserID == nil || session.PrimaryAuthenticatedAt == nil ||
		!now.Before(session.ExpiresAt) || session.RevokedAt != nil ||
		now.Sub(*session.PrimaryAuthenticatedAt) > 5*time.Minute ||
		(session.ExternalAuthProviderID != nil && *session.ExternalAuthProviderID == provider.ID) {
		return ErrExternalReauthenticationRequired
	}
	return nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

var (
	externalCoreUUID       = regexp.MustCompile(`^[0-9a-f]{32}$`)
	externalAuditRequestID = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
)

type externalAuthLinkRemoval struct {
	ID         uint64 `gorm:"primaryKey"`
	ProviderID string
	UserID     string
	OperatorID string
	RequestID  string
	CreatedAt  time.Time
}

func (externalAuthLinkRemoval) TableName() string { return "external_auth_link_removals" }

func (s ExternalAuthFlows) RemoveLink(ctx context.Context, providerID, userID, operatorID, requestID string) (bool, error) {
	if !externalProviderID.MatchString(providerID) || !externalCoreUUID.MatchString(userID) {
		return false, ErrExternalFlowInvalid
	}
	if !externalAuditRequestID.MatchString(requestID) {
		digest := sha256.Sum256([]byte(requestID))
		requestID = hex.EncodeToString(digest[:])
	}
	var removed bool
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if _, err := lockExternalProvider(tx, providerID); err != nil {
			if errors.Is(err, ErrExternalProviderUnavailable) {
				return ErrExternalProviderForbidden
			}
			return err
		}
		result := tx.Where("provider_id = ? AND user_id = ?", providerID, userID).Delete(&externalAuthLink{})
		if result.Error != nil || result.RowsAffected == 0 {
			return result.Error
		}
		removed = true
		return tx.Create(&externalAuthLinkRemoval{
			ProviderID: providerID, UserID: userID, OperatorID: operatorID,
			RequestID: requestID, CreatedAt: time.Now().UTC(),
		}).Error
	})
	return removed && err == nil, err
}
