package services

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/lnb/HRPAuth-Backend-Go/config"
	"github.com/lnb/HRPAuth-Backend-Go/database"
	"github.com/lnb/HRPAuth-Backend-Go/models"
	"github.com/lnb/HRPAuth-Backend-Go/utils"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	DesktopID     = "samuel-desktop"
	ExchangeGrant = "urn:ietf:params:oauth:grant-type:token-exchange"
	AccessType    = "urn:ietf:params:oauth:token-type:access_token"
	arenaResource = "https://arena.mcnb.dev"
)

var desktopScopes = map[string][]string{
	arenaResource:             {"arena.play"},
	"https://ha.mcnb.dev":     {"minecraft.profiles", "minecraft.launch"},
	"https://gyllir.mcnb.dev": {"rw.profiles", "rw.launch"},
}

func ensureDesktop(tx *gorm.DB) error {
	var existing models.OAuth2Client
	err := tx.Where("client_id = ?", DesktopID).First(&existing).Error
	if err == nil {
		if existing.Type != "public" || existing.IsSuper || !existing.IsInternal {
			return ErrOAuthInvalidClient
		}
		return nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	return tx.Create(&models.OAuth2Client{
		ClientID: DesktopID, Name: "SamuelClient", Type: "public", IsInternal: true, IsActive: true,
		GrantTypes:   mustMarshalStringSlice([]string{"authorization_code", "refresh_token", ExchangeGrant}),
		RedirectURIs: "[]", Scopes: `["desktop.exchange"]`,
	}).Error
}

func desktopCallback(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	return err == nil && port > 0 && raw == "http://127.0.0.1:"+strconv.FormatUint(port, 10)+"/oauth/callback"
}

type desktopFamily struct {
	ID           string `gorm:"primaryKey"`
	UserID       string
	RevokeHandle string
	ExpiresAt    time.Time
	LeaseID      string
	LeaseUntil   *time.Time
}

func (desktopFamily) TableName() string { return "oauth2_desktop_families" }

func activeFamily(tx *gorm.DB, id, subject string, lock bool) (desktopFamily, error) {
	var f desktopFamily
	q := tx.Where("id = ? AND user_id = ?", id, subject)
	if lock {
		q = q.Clauses(clause.Locking{Strength: "UPDATE"})
	}
	if err := q.Take(&f).Error; err != nil || !time.Now().Before(f.ExpiresAt) {
		return f, ErrOAuthInvalidGrant
	}
	var user models.User
	if err := tx.Select("uuid").Where("uuid = ? AND deleted_at IS NULL", subject).Take(&user).Error; err != nil {
		return f, ErrOAuthInvalidGrant
	}
	return f, nil
}

// Bind the new parent and consume the previous generation in the caller's transaction.
func bindDesktop(tx *gorm.DB, access *models.OAuth2AccessToken, refresh *models.OAuth2RefreshToken, previous uint) error {
	if access.ClientID != DesktopID {
		return nil
	}
	subject := *access.UserID
	var f desktopFamily
	if previous == 0 {
		f = desktopFamily{ID: utils.GenerateRandomToken(32), UserID: subject, RevokeHandle: utils.GenerateRandomToken(32), ExpiresAt: refresh.ExpiresAt}
		if err := tx.Create(&f).Error; err != nil {
			return err
		}
	} else {
		var old models.OAuth2AccessToken
		if err := tx.First(&old, previous).Error; err != nil || old.DesktopFamily == nil || old.RevokedAt != nil {
			return ErrOAuthInvalidGrant
		}
		var err error
		f, err = activeFamily(tx, *old.DesktopFamily, subject, true)
		if err != nil {
			return err
		}
		if err = tx.Model(&f).Update("expires_at", refresh.ExpiresAt).Error; err != nil {
			return err
		}
		if err = tx.Model(&old).Update("revoked_at", time.Now()).Error; err != nil {
			return err
		}
	}
	access.DesktopFamily = &f.ID
	access.RevokeHandle = f.RevokeHandle
	return tx.Model(access).Update("desktop_family", f.ID).Error
}

func withParent(raw string, fn func(*gorm.DB, desktopFamily) error) error {
	if raw == "" {
		return ErrOAuthInvalidGrant
	}
	return database.DB.Transaction(func(tx *gorm.DB) error {
		var t models.OAuth2AccessToken
		if err := tx.Where("access_token = ? AND client_id = ? AND resource IS NULL AND revoked_at IS NULL", raw, DesktopID).Take(&t).Error; err != nil || t.AccessToken != raw || t.UserID == nil || t.DesktopFamily == nil || t.Scopes != `["desktop.exchange"]` {
			return ErrOAuthInvalidGrant
		}
		f, err := activeFamily(tx, *t.DesktopFamily, *t.UserID, true)
		if err != nil {
			return err
		}
		var client models.OAuth2Client
		if err = tx.Where("client_id = ? AND is_active = 1", DesktopID).Take(&client).Error; err != nil {
			return ErrOAuthInvalidClient
		}
		if err = tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ? AND revoked_at IS NULL AND expires_at > ?", t.ID, time.Now()).Take(&t).Error; err != nil {
			return ErrOAuthInvalidGrant
		}
		return fn(tx, f)
	})
}

func (f desktopFamily) live(id string) bool {
	return id != "" && id == f.LeaseID && f.LeaseUntil != nil && time.Now().Before(*f.LeaseUntil)
}

func DesktopSession(action, parent, lease, handle string) (string, error) {
	if action == "revoke" && len(handle) == 64 {
		return "", database.DB.Where("revoke_handle = ?", handle).Delete(&desktopFamily{}).Error
	}
	err := withParent(parent, func(tx *gorm.DB, f desktopFamily) error {
		switch action {
		case "open":
			lease = utils.GenerateRandomToken(32)
		case "renew":
			if !f.live(lease) {
				return ErrOAuthInvalidGrant
			}
		case "close":
			if f.LeaseID != lease {
				return nil
			}
			return tx.Model(&f).Updates(map[string]any{"lease_id": "", "lease_until": nil}).Error
		default:
			return ErrOAuthInvalidGrant
		}
		return tx.Model(&f).Updates(map[string]any{"lease_id": lease, "lease_until": time.Now().Add(30 * time.Second)}).Error
	})
	return lease, err
}

func ExchangeDesktop(parent, resource, scope, lease string) (*models.OAuth2AccessToken, error) {
	allowed, ok := desktopScopes[resource]
	if !ok {
		return nil, ErrOAuthInvalidResource
	}
	requested := strings.Fields(scope)
	if len(requested) == 0 || len(requested) > len(allowed) {
		return nil, ErrOAuthInvalidScope
	}
	for _, item := range requested {
		if !containsAny(allowed, []string{item}) {
			return nil, ErrOAuthInvalidScope
		}
	}
	var t models.OAuth2AccessToken
	err := withParent(parent, func(tx *gorm.DB, f desktopFamily) error {
		if resource == arenaResource {
			if !f.live(lease) {
				return ErrOAuthInvalidGrant
			}
			t.DesktopLease = &lease
		} else if lease != "" {
			return ErrOAuthInvalidGrant
		}
		t.AccessToken = "sc1_" + utils.GenerateRandomToken(32)
		t.SubjectType = "user"
		t.ClientID = DesktopID
		t.DesktopFamily = &f.ID
		t.UserID = &f.UserID
		t.Resource = &resource
		t.Scopes = mustMarshalStringSlice(requested)
		t.ExpiresAt = time.Now().Add(5 * time.Minute)
		if f.ExpiresAt.Before(t.ExpiresAt) {
			t.ExpiresAt = f.ExpiresAt
		}
		return tx.Create(&t).Error
	})
	return &t, err
}

func ResolveDesktopChild(raw, resource, verifier string) (*OAuth2TokenContext, error) {
	if verifier == "" || config.AppConfig.OAuth2.DesktopVerifiers[verifier] != resource || desktopScopes[resource] == nil {
		return nil, ErrOAuthInvalidGrant
	}
	var t models.OAuth2AccessToken
	db := database.DB
	if err := db.Where("access_token = ? AND client_id = ? AND revoked_at IS NULL", raw, DesktopID).Take(&t).Error; err != nil || t.AccessToken != raw || t.Resource == nil || *t.Resource != resource || t.UserID == nil || t.DesktopFamily == nil || !time.Now().Before(t.ExpiresAt) {
		return nil, ErrOAuthInvalidGrant
	}
	f, err := activeFamily(db, *t.DesktopFamily, *t.UserID, false)
	if err != nil {
		return nil, err
	}
	if resource == arenaResource && (t.DesktopLease == nil || !f.live(*t.DesktopLease)) {
		return nil, ErrOAuthInvalidGrant
	}
	client, err := NewOAuth2Service().GetClient(DesktopID)
	if err != nil {
		return nil, err
	}
	var user models.User
	if err = db.Where("uuid = ? AND deleted_at IS NULL", f.UserID).Take(&user).Error; err != nil {
		return nil, ErrOAuthInvalidGrant
	}
	scopes, err := unmarshalStringSlice(t.Scopes)
	if err != nil {
		return nil, ErrOAuthInvalidGrant
	}
	return &OAuth2TokenContext{Token: &t, User: &user, Client: client, Scopes: scopes}, nil
}
