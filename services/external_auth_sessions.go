package services

import (
	"context"
	"crypto/subtle"
	"errors"
	"strings"
	"time"
	"unicode"

	"github.com/lnb/HRPAuth-Backend-Go/config"
	"github.com/lnb/HRPAuth-Backend-Go/models"
	"github.com/lnb/HRPAuth-Backend-Go/utils"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type externalAuthRevocation struct {
	ProviderID  string `gorm:"primaryKey"`
	IncidentRef string `gorm:"primaryKey"`
	Generation  uint64
	OperatorID  string
	CreatedAt   time.Time
}

func (externalAuthRevocation) TableName() string { return "external_auth_revocations" }

func (s ExternalAuthFlows) RevokeSessions(ctx context.Context, providerID, incidentRef, operatorID string) (uint64, error) {
	if strings.TrimSpace(incidentRef) != incidentRef || len(incidentRef) == 0 || len(incidentRef) > 128 ||
		strings.ContainsFunc(incidentRef, unicode.IsControl) {
		return 0, ErrExternalFlowInvalid
	}
	var generation uint64
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		provider, err := lockExternalProvider(tx, providerID)
		if err != nil {
			return err
		}
		if provider.Enabled {
			return ErrExternalAssertionConflict
		}
		var previous externalAuthRevocation
		err = tx.First(&previous, "provider_id = ? AND incident_ref = ?", providerID, incidentRef).Error
		if err == nil {
			generation = previous.Generation
			return nil
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		generation = provider.SessionGeneration + 1
		if err := tx.Model(&provider).Update("session_generation", generation).Error; err != nil {
			return err
		}
		return tx.Create(&externalAuthRevocation{
			ProviderID: provider.ID, IncidentRef: incidentRef, Generation: generation,
			OperatorID: operatorID, CreatedAt: time.Now().UTC(),
		}).Error
	})
	return generation, err
}

func (s ExternalAuthFlows) MarkFactorPending(ctx context.Context, flowID, reservation string) error {
	return s.externalFactorTransition(ctx, flowID, reservation, "asserted", true)
}

func (s ExternalAuthFlows) CheckFactorPending(ctx context.Context, flowID, reservation string) error {
	return s.externalFactorTransition(ctx, flowID, reservation, "factor_required", false)
}

func (s ExternalAuthFlows) externalFactorTransition(ctx context.Context, flowID, reservation, state string, mark bool) error {
	if !validExternalValue(reservation, 32) {
		return ErrExternalFlowInvalid
	}
	return s.withLockedFlow(ctx, flowID, func(tx *gorm.DB, provider ExternalAuthProvider, flow externalAuthFlow) error {
		if _, err := s.activeContinuation(tx, provider, flow); err != nil {
			return err
		}
		if flow.State != state || subtle.ConstantTimeCompare(externalProofDigest(reservation), flow.CompletionDigest) != 1 {
			return ErrExternalAssertionConflict
		}
		if mark {
			return tx.Model(&flow).Update("state", "factor_required").Error
		}
		return nil
	})
}

// CompleteSiteLogin checks the reserved flow and inserts the access/refresh
// pair inside the same transaction that consumes the external continuation.
func (s ExternalAuthFlows) CompleteSiteLogin(ctx context.Context, flowID, reservation, uid string, factorSatisfied bool) (*models.OAuth2AccessToken, *models.OAuth2RefreshToken, error) {
	if !validExternalValue(reservation, 32) {
		return nil, nil, ErrExternalFlowInvalid
	}
	var accessToken *models.OAuth2AccessToken
	var refreshToken *models.OAuth2RefreshToken
	err := s.withLockedFlow(ctx, flowID, func(tx *gorm.DB, provider ExternalAuthProvider, flow externalAuthFlow) error {
		if _, err := s.activeContinuation(tx, provider, flow); err != nil {
			return err
		}
		expectedState := "asserted"
		if factorSatisfied {
			expectedState = "factor_required"
		}
		if flow.State != expectedState || subtle.ConstantTimeCompare(externalProofDigest(reservation), flow.CompletionDigest) != 1 {
			return ErrExternalAssertionConflict
		}
		var link externalAuthLink
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			First(&link, "provider_id = ? AND subject = ?", provider.ID, flow.Subject).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrExternalIdentityConflict
			}
			return err
		}
		if link.UserID != uid {
			return ErrExternalIdentityConflict
		}
		if _, err := activeExternalCoreUser(tx, uid); err != nil {
			return err
		}
		now := time.Now().UTC()
		access, refresh, err := createUserTokenPair(tx, config.AppConfig.OAuth2.PublicClientID, uid, publicSiteScopes(), now)
		if err != nil {
			return err
		}
		siteID := utils.GenerateRandomToken(32)
		if err := setSiteSessionOrigin(tx, access, &siteID, &now, &provider.ID, &provider.SessionGeneration); err != nil {
			return err
		}
		if err := tx.Model(&flow).Update("state", "completed").Error; err != nil {
			return err
		}
		accessToken, refreshToken = access, refresh
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return accessToken, refreshToken, nil
}

func setSiteSessionOrigin(tx *gorm.DB, access *models.OAuth2AccessToken, siteID *string, authenticatedAt *time.Time, providerID *string, generation *uint64) error {
	access.SiteSessionID = siteID
	access.PrimaryAuthenticatedAt = authenticatedAt
	access.ExternalAuthProviderID = providerID
	access.ExternalAuthGeneration = generation
	return tx.Model(access).Updates(map[string]any{
		"site_session_id": siteID, "primary_authenticated_at": authenticatedAt,
		"external_auth_provider_id": providerID, "external_auth_generation": generation,
	}).Error
}

func checkExternalSessionOrigin(tx *gorm.DB, access *models.OAuth2AccessToken, lock bool) error {
	if access.ExternalAuthProviderID == nil {
		return nil
	}
	query := tx.Select("session_generation")
	if lock {
		query = query.Clauses(clause.Locking{Strength: "UPDATE"})
	}
	var provider ExternalAuthProvider
	if access.ExternalAuthGeneration == nil ||
		query.First(&provider, "id = ?", *access.ExternalAuthProviderID).Error != nil ||
		provider.SessionGeneration != *access.ExternalAuthGeneration {
		return ErrOAuthInvalidGrant
	}
	return nil
}
