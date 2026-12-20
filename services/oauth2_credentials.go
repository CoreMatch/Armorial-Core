package services

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/lnb/HRPAuth-Backend-Go/config"
	"github.com/lnb/HRPAuth-Backend-Go/database"
	"github.com/lnb/HRPAuth-Backend-Go/models"
	"github.com/lnb/HRPAuth-Backend-Go/utils"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	managedServiceSecret = "(managed)"
	legacyDigestPrefix   = "(sha256):"
	legacyCredentialID   = "legacy"
	serviceSecretPrefix  = "arcs_"
)

var (
	ErrOAuthClientConflict = errors.New("oauth_client_conflict")
	ErrOAuthClientNotFound = errors.New("oauth_client_not_found")
	clientIDPattern        = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,100}$`)
	credentialIDPattern    = regexp.MustCompile(`^[a-zA-Z0-9-]{1,64}$`)
)

var opsServiceScopes = []string{
	"ops.token.verify",
	"ops.credentials.verify",
	"ops.users.read",
	"ops.rw.accounts.read",
	"ops.users.claim",
	"ops.migrations.read",
	"ops.migrations.rollback",
	"ops.presence.key",
	"ops.sdk.read",
	"ops.sdk.write",
}

type serviceCredential struct {
	ClientKey    uint       `gorm:"column:client_key;primaryKey"`
	CredentialID string     `gorm:"column:credential_id;primaryKey"`
	SecretDigest string     `gorm:"column:secret_digest"`
	RetiredAt    *time.Time `gorm:"column:retired_at"`
}

func (serviceCredential) TableName() string { return "oauth2_service_credentials" }

type IssuedServiceCredential struct {
	ClientID     string   `json:"client_id"`
	CredentialID string   `json:"credential_id"`
	ClientSecret string   `json:"client_secret"`
	Scopes       []string `json:"scopes"`
}

func serviceClientIDAllowed(clientID string) bool {
	cfg := config.AppConfig.OAuth2
	return clientIDPattern.MatchString(clientID) &&
		!strings.EqualFold(clientID, cfg.SuperClientID) &&
		!strings.EqualFold(clientID, DesktopID) && !strings.EqualFold(clientID, cfg.PublicClientID)
}

func serviceCredentialIDAllowed(id string) bool {
	return credentialIDPattern.MatchString(id) && !strings.EqualFold(id, legacyCredentialID)
}

func ValidateEnforcedOpsScopes(scopes []string) error {
	for _, scope := range scopes {
		if !slices.Contains(opsServiceScopes, scope) {
			return fmt.Errorf("unknown enforced operations scope %q", scope)
		}
	}
	return nil
}

func managedScopes(scopes []string) ([]string, error) {
	if scopes == nil {
		return nil, ErrOAuthInvalidClientMetadata
	}
	known := serviceSiteScopes()
	granted := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		if (!slices.Contains(known, scope) && !requiresServiceResource(scope)) || slices.Contains(granted, scope) {
			return nil, ErrOAuthInvalidClientMetadata
		}
		granted = append(granted, scope)
	}
	if slices.ContainsFunc(granted, isExternalAuthServiceScope) &&
		!validResourceScopes(ExternalAuthResourcePath, granted) {
		return nil, ErrOAuthInvalidClientMetadata
	}
	return granted, nil
}

func credentialDigest(secret string) string {
	hash := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(hash[:])
}

func recoverableLegacySecret(stored string) bool {
	return stored != "" && stored != managedServiceSecret && !strings.HasPrefix(stored, legacyDigestPrefix)
}

func matchesLegacyServiceSecret(stored, presented string) bool {
	if presented == "" || isSuperClientSecret(presented) {
		return false
	}
	if digest, ok := strings.CutPrefix(stored, legacyDigestPrefix); ok {
		return subtle.ConstantTimeCompare([]byte(digest), []byte(credentialDigest(presented))) == 1
	}
	return recoverableLegacySecret(stored) &&
		subtle.ConstantTimeCompare([]byte(stored), []byte(presented)) == 1
}

// Once the plaintext registration API is disabled, keep existing credentials
// usable while replacing their plaintext database values with digests.
func migrateLegacyServiceSecrets(tx *gorm.DB) error {
	var legacyClients []models.OAuth2Client
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
		Where("type = ? AND is_super = 0 AND client_secret NOT IN (?, ?) AND client_secret NOT LIKE ?",
			"confidential", "", managedServiceSecret, legacyDigestPrefix+"%").
		Find(&legacyClients).Error; err != nil {
		return err
	}
	for _, client := range legacyClients {
		stored := legacyDigestPrefix + credentialDigest(client.ClientSecret)
		if isSuperClientSecret(client.ClientSecret) {
			stored = managedServiceSecret
			if err := activeServiceTokens(tx, client.ClientID).Update("revoked_at", time.Now()).Error; err != nil {
				return err
			}
		}
		if err := tx.Model(&client).Update("client_secret", stored).Error; err != nil {
			return err
		}
	}
	return nil
}

func duplicateCredential(err error) bool {
	var duplicate *mysql.MySQLError
	return errors.Is(err, gorm.ErrDuplicatedKey) ||
		(errors.As(err, &duplicate) && duplicate.Number == 1062) ||
		strings.Contains(err.Error(), "UNIQUE constraint failed:")
}

func lockedServiceClient(tx *gorm.DB, clientID string) (*models.OAuth2Client, error) {
	var client models.OAuth2Client
	err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
		Where("client_id = ? AND type = ? AND is_super = 0 AND is_active = 1", clientID, "confidential").
		First(&client).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrOAuthClientNotFound
	}
	return &client, err
}

func issueServiceCredential(tx *gorm.DB, client *models.OAuth2Client, id string, scopes []string) (*IssuedServiceCredential, error) {
	random := utils.GenerateRandomToken(32)
	if random == "" {
		return nil, errors.New("unable to generate service credential")
	}
	secret := serviceSecretPrefix + id + "_" + random
	row := serviceCredential{ClientKey: client.ID, CredentialID: id, SecretDigest: credentialDigest(secret)}
	if err := tx.Create(&row).Error; err != nil {
		if duplicateCredential(err) {
			return nil, ErrOAuthClientConflict
		}
		return nil, err
	}
	return &IssuedServiceCredential{ClientID: client.ClientID, CredentialID: id, ClientSecret: secret, Scopes: scopes}, nil
}

func (os *OAuth2Service) CreateServiceCredential(clientID, credentialID string, scopes []string) (*IssuedServiceCredential, error) {
	if !serviceClientIDAllowed(clientID) || !serviceCredentialIDAllowed(credentialID) {
		return nil, ErrOAuthInvalidClientMetadata
	}
	scopes, err := managedScopes(scopes)
	if err != nil {
		return nil, err
	}
	client := &models.OAuth2Client{
		ClientID: clientID, ClientSecret: managedServiceSecret, Name: clientID,
		Type: "confidential", GrantTypes: `["client_credentials"]`,
		RedirectURIs: "[]", Scopes: mustMarshalStringSlice(scopes), IsInternal: true, IsActive: true,
	}
	var issued *IssuedServiceCredential
	err = database.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(client).Error; err != nil {
			if duplicateCredential(err) {
				return ErrOAuthClientConflict
			}
			return err
		}
		var err error
		issued, err = issueServiceCredential(tx, client, credentialID, scopes)
		return err
	})
	return issued, err
}

func (os *OAuth2Service) RotateServiceCredential(clientID, credentialID string) (*IssuedServiceCredential, error) {
	if !serviceClientIDAllowed(clientID) || !serviceCredentialIDAllowed(credentialID) {
		return nil, ErrOAuthInvalidClientMetadata
	}
	var issued *IssuedServiceCredential
	err := database.DB.Transaction(func(tx *gorm.DB) error {
		client, err := lockedServiceClient(tx, clientID)
		if err != nil {
			return err
		}
		if !os.supportsGrantType(client, "client_credentials") {
			return ErrOAuthClientNotFound
		}
		scopes, err := unmarshalStringSlice(client.Scopes)
		if err != nil {
			return err
		}
		if scopes == nil {
			scopes = []string{}
		}
		issued, err = issueServiceCredential(tx, client, credentialID, scopes)
		return err
	})
	return issued, err
}

func activeServiceTokens(tx *gorm.DB, clientID string) *gorm.DB {
	return tx.Model(&models.OAuth2AccessToken{}).
		Where("client_id = ? AND subject_type = ? AND revoked_at IS NULL", clientID, "service")
}

func (os *OAuth2Service) UpdateServiceScopes(clientID string, scopes []string) ([]string, error) {
	if !serviceClientIDAllowed(clientID) {
		return nil, ErrOAuthInvalidClientMetadata
	}
	scopes, err := managedScopes(scopes)
	if err != nil {
		return nil, err
	}
	err = database.DB.Transaction(func(tx *gorm.DB) error {
		client, err := lockedServiceClient(tx, clientID)
		if err != nil {
			return err
		}
		if !os.supportsGrantType(client, "client_credentials") {
			return ErrOAuthClientNotFound
		}
		old, err := unmarshalStringSlice(client.Scopes)
		if err != nil {
			return err
		}
		for _, scope := range old {
			if !slices.Contains(scopes, scope) {
				if err := activeServiceTokens(tx, client.ClientID).Update("revoked_at", time.Now()).Error; err != nil {
					return err
				}
				break
			}
		}
		return tx.Model(client).Update("scopes", mustMarshalStringSlice(scopes)).Error
	})
	return scopes, err
}

func (os *OAuth2Service) RetireServiceCredential(clientID, credentialID string) error {
	if !serviceClientIDAllowed(clientID) || (!serviceCredentialIDAllowed(credentialID) && credentialID != legacyCredentialID) {
		return ErrOAuthInvalidClientMetadata
	}
	return database.DB.Transaction(func(tx *gorm.DB) error {
		client, err := lockedServiceClient(tx, clientID)
		if err != nil {
			return err
		}
		if !os.supportsGrantType(client, "client_credentials") {
			return ErrOAuthClientNotFound
		}
		now := time.Now()
		tokens := activeServiceTokens(tx, client.ClientID)
		if credentialID == legacyCredentialID {
			if err := tx.Model(client).Update("client_secret", managedServiceSecret).Error; err != nil {
				return err
			}
			return tokens.Where("credential_id IS NULL").Update("revoked_at", now).Error
		}
		var credential serviceCredential
		err = tx.Where("client_key = ? AND credential_id = ?", client.ID, credentialID).First(&credential).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrOAuthClientNotFound
		}
		if err != nil || credential.RetiredAt != nil {
			return err
		}
		if err := tx.Model(&credential).Update("retired_at", now).Error; err != nil {
			return err
		}
		return tokens.Where("credential_id = ?", credentialID).Update("revoked_at", now).Error
	})
}

func authenticateOAuthClient(tx *gorm.DB, clientID, secret string, lock bool) (*models.OAuth2Client, string, error) {
	var client models.OAuth2Client
	lookup := tx.Where("client_id = ? AND is_active = 1", clientID)
	if lock {
		lookup = lookup.Clauses(clause.Locking{Strength: "UPDATE"})
	}
	err := lookup.First(&client).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, "", ErrOAuthInvalidClient
	}
	if err != nil {
		return nil, "", err
	}
	if client.IsSuper && client.IsInternal && client.ClientID == config.AppConfig.OAuth2.SuperClientID {
		if !isSuperClientSecret(secret) {
			return nil, "", ErrOAuthInvalidClient
		}
		return &client, "", nil
	}
	if client.Type != "confidential" {
		return &client, "", nil
	}
	if matchesLegacyServiceSecret(client.ClientSecret, secret) {
		return &client, "", nil
	}
	id, _, ok := strings.Cut(strings.TrimPrefix(secret, serviceSecretPrefix), "_")
	if !strings.HasPrefix(secret, serviceSecretPrefix) || !ok || !serviceCredentialIDAllowed(id) {
		return nil, "", ErrOAuthInvalidClient
	}
	var credential serviceCredential
	err = tx.Where("client_key = ? AND credential_id = ? AND retired_at IS NULL", client.ID, id).First(&credential).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, "", ErrOAuthInvalidClient
	}
	if err != nil {
		return nil, "", err
	}
	if subtle.ConstantTimeCompare([]byte(credential.SecretDigest), []byte(credentialDigest(secret))) != 1 {
		return nil, "", ErrOAuthInvalidClient
	}
	return &client, id, nil
}

func (os *OAuth2Service) ExchangeClientCredentials(clientID, secret, scope, targetUID, targetEmail, resource string) (*models.OAuth2AccessToken, error) {
	var token *models.OAuth2AccessToken
	err := database.DB.Transaction(func(tx *gorm.DB) error {
		client, credentialID, err := authenticateOAuthClient(tx, clientID, secret, true)
		if err != nil {
			return err
		}
		token, err = os.issueClientCredentialsToken(tx, client, credentialID, scope, targetUID, targetEmail, resource)
		return err
	})
	return token, err
}
