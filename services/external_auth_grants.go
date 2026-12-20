package services

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/lnb/HRPAuth-Backend-Go/config"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type ExternalAuthGrant struct {
	ID               string   `json:"id"`
	ClientID         string   `json:"client_id"`
	AuthorizationURL string   `json:"authorization_url"`
	Actions          []string `json:"actions"`
	Enabled          bool     `json:"enabled"`
}

func (s ExternalAuthFlows) ListGrants(ctx context.Context) ([]ExternalAuthGrant, error) {
	var providers []ExternalAuthProvider
	if err := s.DB.WithContext(ctx).Order("id").Find(&providers).Error; err != nil {
		return nil, err
	}
	grants := make([]ExternalAuthGrant, 0, len(providers))
	for _, provider := range providers {
		grants = append(grants, ExternalAuthGrant{
			ID: provider.ID, ClientID: provider.ClientID, AuthorizationURL: provider.AuthorizationURL,
			Actions: externalActions(provider.AllowLogin, provider.AllowRegister), Enabled: provider.Enabled,
		})
	}
	return grants, nil
}

func (s ExternalAuthFlows) PutGrant(ctx context.Context, grant ExternalAuthGrant) error {
	allowLogin, allowRegister, actionsValid := externalProviderActions(grant.Actions)
	if !externalProviderID.MatchString(grant.ID) || !actionsValid || !validExternalAuthorizationURL(grant.AuthorizationURL) {
		return ErrExternalFlowInvalid
	}
	if !serviceClientIDAllowed(grant.ClientID) {
		return ErrExternalProviderForbidden
	}
	resource := config.AppConfig.OAuth2.ServiceTokenResources[grant.ClientID]
	if !validServiceResource(resource) ||
		!validResourceScopes(resource, []string{ExternalAuthRegisterScope, ExternalAuthAssertScope}) {
		return ErrExternalProviderForbidden
	}
	return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		proposed := ExternalAuthProvider{
			ID: grant.ID, ClientID: grant.ClientID, AuthorizationURL: grant.AuthorizationURL,
			AllowLogin: allowLogin, AllowRegister: allowRegister, Enabled: grant.Enabled,
			FlowGeneration: 1, SessionGeneration: 1,
		}
		result := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&proposed)
		if result.Error != nil {
			return result.Error
		}
		current, err := lockExternalProvider(tx, grant.ID)
		if err != nil {
			return err
		}
		if current.ClientID != grant.ClientID {
			return ErrExternalProviderForbidden
		}
		changed := current.AuthorizationURL != grant.AuthorizationURL || current.AllowLogin != allowLogin ||
			current.AllowRegister != allowRegister || current.Enabled != grant.Enabled
		if !changed {
			return nil
		}
		if err := tx.Model(&current).Updates(map[string]any{
			"authorization_url": grant.AuthorizationURL, "allow_login": allowLogin,
			"allow_register": allowRegister, "enabled": grant.Enabled,
			"flow_generation": current.FlowGeneration + 1,
		}).Error; err != nil {
			return err
		}
		return tx.Delete(&ExternalAuthProviderMetadata{}, "provider_id = ?", grant.ID).Error
	})
}

func (s ExternalAuthFlows) DisableGrant(ctx context.Context, providerID string) error {
	return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		provider, err := lockExternalProvider(tx, providerID)
		if errors.Is(err, ErrExternalProviderUnavailable) {
			return ErrExternalProviderForbidden
		}
		if err != nil || !provider.Enabled {
			return err
		}
		if err := tx.Model(&provider).Updates(map[string]any{
			"enabled": false, "flow_generation": provider.FlowGeneration + 1,
		}).Error; err != nil {
			return err
		}
		return tx.Delete(&ExternalAuthProviderMetadata{}, "provider_id = ?", provider.ID).Error
	})
}

func validExternalAuthorizationURL(raw string) bool {
	if len(raw) > 2048 || strings.ContainsAny(raw, "?#\\ \t\r\n") {
		return false
	}
	target, err := url.Parse(raw)
	return err == nil && target.Scheme == "https" && target.Hostname() != "" && target.User == nil
}
