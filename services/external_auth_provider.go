package services

import (
	"context"
	"errors"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/language"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const externalAuthLease = 120 * time.Second

var externalProviderID = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$`)

type ExternalAuthProviderDisplay struct {
	ID        string            `json:"id"`
	Labels    map[string]string `json:"labels"`
	Icon      string            `json:"icon"`
	SortOrder int32             `json:"sort_order"`
	Actions   []string          `json:"actions"`
}

type ExternalAuthProviderRegistration struct {
	ExternalAuthProviderDisplay
	AuthorizationURL string `json:"authorization_url"`
}

func (s ExternalAuthFlows) RegisterProvider(ctx context.Context, clientID, providerID string, request ExternalAuthProviderRegistration) (ExternalAuthProviderDisplay, error) {
	login, register, valid := externalProviderActions(request.Actions)
	if !externalProviderID.MatchString(providerID) || request.ID != providerID ||
		!valid || !validExternalProviderLabels(request.Labels) || request.Icon != "generic" {
		return ExternalAuthProviderDisplay{}, ErrExternalFlowInvalid
	}

	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		provider, err := lockExternalProvider(tx, providerID)
		if errors.Is(err, ErrExternalProviderUnavailable) {
			return ErrExternalProviderForbidden
		}
		if err != nil {
			return err
		}
		if clientID != provider.ClientID || request.AuthorizationURL != provider.AuthorizationURL ||
			(login && !provider.AllowLogin) || (register && !provider.AllowRegister) {
			return ErrExternalProviderForbidden
		}
		if !provider.Enabled || !s.Present(clientID) {
			return ErrExternalProviderUnavailable
		}
		metadata := ExternalAuthProviderMetadata{
			ProviderID: provider.ID, Labels: request.Labels, Icon: request.Icon,
			SortOrder: int(request.SortOrder), OfferLogin: login, OfferRegister: register,
			LeaseExpiresAt: time.Now().UTC().Add(externalAuthLease),
		}
		return tx.Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "provider_id"}},
			DoUpdates: clause.AssignmentColumns([]string{
				"labels", "icon", "sort_order", "offer_login", "offer_register", "lease_expires_at",
			}),
		}).Create(&metadata).Error
	})
	if err != nil {
		return ExternalAuthProviderDisplay{}, err
	}
	request.Actions = externalActions(login, register)
	return request.ExternalAuthProviderDisplay, nil
}

func (s ExternalAuthFlows) ListProviders(ctx context.Context) ([]ExternalAuthProviderDisplay, error) {
	var rows []struct {
		ExternalAuthProviderMetadata `gorm:"embedded"`
		ClientID                     string
		AllowLogin                   bool
		AllowRegister                bool
	}
	now := time.Now().UTC()
	err := s.DB.WithContext(ctx).Table("external_auth_provider_metadata AS metadata").
		Select("metadata.*, provider.client_id, provider.allow_login, provider.allow_register").
		Joins("JOIN external_auth_providers AS provider ON metadata.provider_id = provider.id").
		Where("provider.enabled = ? AND metadata.lease_expires_at > ?", true, now).
		Scan(&rows).Error
	if err != nil {
		return nil, err
	}
	providers := make([]ExternalAuthProviderDisplay, 0, len(rows))
	for _, row := range rows {
		actions := externalActions(row.AllowLogin && row.OfferLogin, row.AllowRegister && row.OfferRegister)
		if len(actions) != 0 && s.Present(row.ClientID) {
			providers = append(providers, ExternalAuthProviderDisplay{
				ID: row.ProviderID, Labels: row.Labels, Icon: row.Icon,
				SortOrder: int32(row.SortOrder), Actions: actions,
			})
		}
	}
	sort.Slice(providers, func(i, j int) bool {
		if providers[i].SortOrder != providers[j].SortOrder {
			return providers[i].SortOrder < providers[j].SortOrder
		}
		return providers[i].ID < providers[j].ID
	})
	return providers, nil
}

func externalProviderActions(actions []string) (login, register, valid bool) {
	if len(actions) == 0 || len(actions) > 2 {
		return false, false, false
	}
	for _, action := range actions {
		switch {
		case action == "login" && !login:
			login = true
		case action == "register" && !register:
			register = true
		default:
			return false, false, false
		}
	}
	return login, register, true
}

func externalActions(login, register bool) []string {
	actions := make([]string, 0, 2)
	if login {
		actions = append(actions, "login")
	}
	if register {
		actions = append(actions, "register")
	}
	return actions
}

func validExternalProviderLabels(labels map[string]string) bool {
	if len(labels) == 0 {
		return false
	}
	for locale, label := range labels {
		if _, err := language.Parse(locale); err != nil {
			return false
		}
		if !utf8.ValidString(label) || strings.TrimSpace(label) == "" ||
			strings.ContainsFunc(label, unicode.IsControl) {
			return false
		}
	}
	return true
}
