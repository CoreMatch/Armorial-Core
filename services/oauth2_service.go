package services

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/lnb/HRPAuth-Backend-Go/config"
	"github.com/lnb/HRPAuth-Backend-Go/database"
	"github.com/lnb/HRPAuth-Backend-Go/models"
	"github.com/lnb/HRPAuth-Backend-Go/utils"
	"gorm.io/gorm"
)

var (
	ErrOAuthInvalidClient        = errors.New("invalid_client")
	ErrOAuthInvalidGrant         = errors.New("invalid_grant")
	ErrOAuthInvalidScope         = errors.New("invalid_scope")
	ErrOAuthUnauthorizedClient   = errors.New("unauthorized_client")
	ErrOAuthInvalidRedirectURI   = errors.New("invalid_redirect_uri")
	ErrOAuthUnsupportedGrantType = errors.New("unsupported_grant_type")
	ErrOAuthInvalidCodeChallenge = errors.New("invalid_code_challenge")
	ErrOAuthAccessDenied         = errors.New("access_denied")
	ErrOAuthInvalidTarget        = errors.New("invalid_target")
	ErrOAuthInvalidResource      = errors.New("invalid_resource")
	ErrOAuthInsufficientScope    = errors.New("insufficient_scope")
	// ErrOAuthInvalidClientMetadata is the RFC 7591 §3.2.2 error for a
	// self-service registration request whose client metadata (service name
	// or scope) fails validation; it maps to HTTP 400.
	ErrOAuthInvalidClientMetadata = errors.New("invalid_client_metadata")
	// ErrOAuthRegistrationConflict is returned when self-service
	// registration hits an existing row whose stored secret equals the
	// super client secret (legacy poisoned data). The row must never be
	// handed out — returning it would distribute the root credential.
	ErrOAuthRegistrationConflict = errors.New("registration_conflict")
)

// isSuperClientSecret reports whether secret equals the configured super
// client secret, using a constant-time comparison. An empty secret or an
// unconfigured super secret never matches, so deployments without a super
// secret are unaffected by the guard.
func isSuperClientSecret(secret string) bool {
	super := config.AppConfig.OAuth2.SuperClientSecret
	if super == "" || secret == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(secret), []byte(super)) == 1
}

type OAuth2Service struct{}

type OAuth2TokenContext struct {
	Token       *models.OAuth2AccessToken
	Client      *models.OAuth2Client
	User        *models.User
	Scopes      []string
	IsSuper     bool
	IsService   bool
	TargetUID   string
	TargetEmail string
}

func NewOAuth2Service() *OAuth2Service {
	return &OAuth2Service{}
}

func (os *OAuth2Service) EnsureBuiltInClients() error {
	return database.DB.Transaction(func(tx *gorm.DB) error {
		if err := ensureDesktop(tx); err != nil {
			return err
		}
		if err := os.upsertBuiltInPublicClient(tx); err != nil {
			return err
		}
		if err := os.upsertBuiltInSuperClient(tx); err != nil {
			return err
		}
		if config.AppConfig.OAuth2.DisableLegacyClientRegistration {
			return migrateLegacyServiceSecrets(tx)
		}
		return nil
	})
}

func (os *OAuth2Service) upsertBuiltInPublicClient(tx *gorm.DB) error {
	redirectURIsJSON, err := marshalStringSlice(config.AppConfig.OAuth2.PublicRedirectURIs)
	if err != nil {
		return err
	}
	scopesJSON, err := marshalStringSlice(publicSiteScopes())
	if err != nil {
		return err
	}
	grantTypesJSON, err := marshalStringSlice([]string{"authorization_code", "refresh_token"})
	if err != nil {
		return err
	}

	values := map[string]any{
		"client_secret": "",
		"name":          "Armorial WebUI",
		"type":          "public",
		"grant_types":   grantTypesJSON,
		"redirect_uris": redirectURIsJSON,
		"scopes":        scopesJSON,
		"is_internal":   true,
		"is_super":      false,
		"is_active":     true,
	}

	var client models.OAuth2Client
	err = tx.Where("client_id = ?", config.AppConfig.OAuth2.PublicClientID).First(&client).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		client = models.OAuth2Client{
			ClientID:     config.AppConfig.OAuth2.PublicClientID,
			ClientSecret: "",
			Name:         "Armorial WebUI",
			Type:         "public",
			GrantTypes:   grantTypesJSON,
			RedirectURIs: redirectURIsJSON,
			Scopes:       scopesJSON,
			IsInternal:   true,
			IsSuper:      false,
			IsActive:     true,
		}
		return tx.Create(&client).Error
	}
	if err != nil {
		return err
	}
	return tx.Model(&client).Updates(values).Error
}

func (os *OAuth2Service) upsertBuiltInSuperClient(tx *gorm.DB) error {
	// Start with the default service scopes and merge any extra scopes from
	// config. Extra scopes are validated against the known database scope list
	// so that only db.* scopes can be delegated this way.
	scopes := serviceSiteScopes()
	for _, extra := range config.AppConfig.OAuth2.SuperClientExtraScopes {
		extra = strings.TrimSpace(extra)
		if extra == "" {
			continue
		}
		if slices.Contains(databaseScopes(), extra) && !slices.Contains(scopes, extra) {
			scopes = append(scopes, extra)
		}
	}

	scopesJSON, err := marshalStringSlice(scopes)
	if err != nil {
		return err
	}
	grantTypesJSON, err := marshalStringSlice([]string{"client_credentials"})
	if err != nil {
		return err
	}
	values := map[string]any{
		"client_secret": "(config)",
		"name":          "Armorial Internal Super Client",
		"type":          "confidential",
		"grant_types":   grantTypesJSON,
		"redirect_uris": "[]",
		"scopes":        scopesJSON,
		"is_internal":   true,
		"is_super":      true,
		"is_active":     true,
	}

	var client models.OAuth2Client
	err = tx.Where("client_id = ?", config.AppConfig.OAuth2.SuperClientID).First(&client).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		client = models.OAuth2Client{
			ClientID:     config.AppConfig.OAuth2.SuperClientID,
			ClientSecret: "(config)",
			Name:         "Armorial Internal Super Client",
			Type:         "confidential",
			GrantTypes:   grantTypesJSON,
			RedirectURIs: "[]",
			Scopes:       scopesJSON,
			IsInternal:   true,
			IsSuper:      true,
			IsActive:     true,
		}
		return tx.Create(&client).Error
	}
	if err != nil {
		return err
	}
	return tx.Model(&client).Updates(values).Error
}

// ServiceRegistrationScopes resolves the scope grant for a self-service
// client registration (POST /oauth/register). Each requested scope must be
// a known service scope (serviceSiteScopes — super privileges and db.*
// scopes can never be granted this way) and appear in the service's
// configured allowlist (oauth2.service_scope_allowlist). An empty request
// falls back to the service's full allowlist, intersected with the known
// service scopes so misconfigured allowlist entries never take effect.
// Any violation yields ErrOAuthInvalidClientMetadata.
func (os *OAuth2Service) ServiceRegistrationScopes(serviceName, scope string) ([]string, error) {
	known := serviceSiteScopes()
	allowlist := config.AppConfig.OAuth2.ServiceScopeAllowlist[serviceName]

	requested := splitScopes(scope)
	if len(requested) == 0 {
		granted := make([]string, 0, len(allowlist))
		for _, item := range allowlist {
			if slices.Contains(known, item) && !slices.Contains(granted, item) {
				granted = append(granted, item)
			}
		}
		return granted, nil
	}

	return validateServiceScopes(allowlist, requested)
}

func validateServiceScopes(allowlist, requested []string) ([]string, error) {
	known := serviceSiteScopes()
	granted := make([]string, 0, len(requested))
	for _, item := range requested {
		if !slices.Contains(known, item) || !slices.Contains(allowlist, item) {
			return nil, ErrOAuthInvalidClientMetadata
		}
		if !slices.Contains(granted, item) {
			granted = append(granted, item)
		}
	}
	return granted, nil
}

// RegisterServiceClient implements the get-or-create semantics of the
// self-service registration endpoint: the client_id is the presence
// service name; an existing row is returned unchanged (including its
// secret), otherwise a confidential client_credentials client with
// is_super=false is created. This idempotency is an extension on top of
// RFC 7591, which issues a fresh client per registration. The second
// return value reports whether a new row was created.
func (os *OAuth2Service) RegisterServiceClient(serviceName string, scopes []string) (*models.OAuth2Client, bool, error) {
	var existing models.OAuth2Client
	err := database.DB.Where("client_id = ?", serviceName).First(&existing).Error
	if err == nil {
		// Never hand out a row whose stored secret equals the super
		// client secret (legacy poisoned data, e.g. a pre-guard seed that
		// copied the root credential into a service row): returning it
		// would distribute the root credential to the caller. Refuse; an
		// operator must remove or re-secret the row first.
		if !recoverableLegacySecret(existing.ClientSecret) {
			return nil, false, ErrOAuthClientConflict
		}
		if isSuperClientSecret(existing.ClientSecret) {
			return nil, false, ErrOAuthRegistrationConflict
		}
		return &existing, false, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, false, err
	}

	grantTypesJSON, err := marshalStringSlice([]string{"client_credentials"})
	if err != nil {
		return nil, false, err
	}
	scopesJSON, err := marshalStringSlice(scopes)
	if err != nil {
		return nil, false, err
	}
	client := models.OAuth2Client{
		ClientID:     serviceName,
		ClientSecret: utils.GenerateRandomToken(32),
		Name:         serviceName,
		Type:         "confidential",
		GrantTypes:   grantTypesJSON,
		RedirectURIs: "[]",
		Scopes:       scopesJSON,
		IsInternal:   true,
		IsSuper:      false,
		IsActive:     true,
	}
	if err := database.DB.Create(&client).Error; err != nil {
		// 并发注册时另一个请求可能已在 First 与 Create 之间插入同一
		// client_id（唯一索引兜底）。复查到行即视为 get，只有真正的
		// 数据库错误才上抛。携带 super secret 的脏行同样拒绝下发。
		var raced models.OAuth2Client
		if qerr := database.DB.Where("client_id = ?", serviceName).First(&raced).Error; qerr == nil {
			if !recoverableLegacySecret(raced.ClientSecret) {
				return nil, false, ErrOAuthClientConflict
			}
			if isSuperClientSecret(raced.ClientSecret) {
				return nil, false, ErrOAuthRegistrationConflict
			}
			return &raced, false, nil
		}
		return nil, false, err
	}
	return &client, true, nil
}

func (os *OAuth2Service) AuthenticateClient(clientID, clientSecret string) (*models.OAuth2Client, error) {
	client, _, err := authenticateOAuthClient(database.DB, clientID, clientSecret, false)
	return client, err
}

func (os *OAuth2Service) GetClient(clientID string) (*models.OAuth2Client, error) {
	var client models.OAuth2Client
	if err := database.DB.Where("client_id = ? AND is_active = 1", clientID).First(&client).Error; err != nil {
		return nil, ErrOAuthInvalidClient
	}
	return &client, nil
}

func (os *OAuth2Service) ValidateAuthorizationRequest(clientID, redirectURI, scope, codeChallenge, codeChallengeMethod string) (*models.OAuth2Client, []string, error) {
	client, err := os.GetClient(clientID)
	if err != nil {
		return nil, nil, err
	}
	if !os.supportsGrantType(client, "authorization_code") {
		return nil, nil, ErrOAuthUnauthorizedClient
	}
	if client.Type != "public" {
		return nil, nil, ErrOAuthUnauthorizedClient
	}
	if codeChallenge == "" || strings.ToUpper(codeChallengeMethod) != "S256" {
		return nil, nil, ErrOAuthInvalidCodeChallenge
	}
	if client.ClientID == DesktopID && (clientID != DesktopID || len(codeChallenge) != 43 || codeChallengeMethod != "S256") {
		return nil, nil, ErrOAuthInvalidCodeChallenge
	}
	if !os.redirectURIAllowed(client, redirectURI) {
		return nil, nil, ErrOAuthInvalidRedirectURI
	}
	scopes, err := os.resolveRequestedScopes(client, scope)
	if err != nil {
		return nil, nil, err
	}
	return client, scopes, nil
}

func (os *OAuth2Service) CreateAuthorizationCode(clientID, userID, redirectURI string, scopes []string, codeChallenge, codeChallengeMethod string) (*models.OAuth2AuthorizationCode, error) {
	code := &models.OAuth2AuthorizationCode{
		Code:                utils.GenerateRandomToken(32),
		ClientID:            clientID,
		UserID:              userID,
		RedirectURI:         redirectURI,
		Scopes:              mustMarshalStringSlice(scopes),
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: strings.ToUpper(codeChallengeMethod),
		ExpiresAt:           time.Now().Add(time.Duration(config.AppConfig.OAuth2.AuthorizationCodeTTL) * time.Second),
	}
	if err := database.DB.Create(code).Error; err != nil {
		return nil, err
	}
	return code, nil
}

func (os *OAuth2Service) ExchangeAuthorizationCode(clientID, code, redirectURI, codeVerifier string) (*models.OAuth2AccessToken, *models.OAuth2RefreshToken, error) {
	var authCode models.OAuth2AuthorizationCode
	if err := database.DB.Where("code = ?", code).First(&authCode).Error; err != nil {
		return nil, nil, ErrOAuthInvalidGrant
	}
	if authCode.Code != code || authCode.ClientID != clientID || authCode.RedirectURI != redirectURI {
		return nil, nil, ErrOAuthInvalidGrant
	}
	if authCode.ConsumedAt != nil || time.Now().After(authCode.ExpiresAt) {
		return nil, nil, ErrOAuthInvalidGrant
	}
	if !verifyPKCE(codeVerifier, authCode.CodeChallenge) {
		return nil, nil, ErrOAuthInvalidGrant
	}

	var scopes []string
	if err := json.Unmarshal([]byte(authCode.Scopes), &scopes); err != nil {
		return nil, nil, err
	}

	// 原子标记 consumed_at：只有首个并发请求能影响 1 行，其余请求 RowsAffected==0。
	now := time.Now()
	res := database.DB.Model(&models.OAuth2AuthorizationCode{}).
		Where("code = ? AND consumed_at IS NULL AND expires_at > ?", code, now).
		Update("consumed_at", &now)
	if res.Error != nil {
		return nil, nil, res.Error
	}
	if res.RowsAffected == 0 {
		return nil, nil, ErrOAuthInvalidGrant
	}

	accessToken, refreshToken, err := os.issueUserTokens(clientID, authCode.UserID, scopes)
	if err != nil {
		return nil, nil, err
	}
	return accessToken, refreshToken, nil
}

const maxUserSessionAge = time.Duration(config.MaxOAuth2UserSessionSeconds) * time.Second

func usableRefreshTokens(query *gorm.DB, now time.Time) *gorm.DB {
	return query.Where("revoked_at IS NULL AND expires_at > ? AND created_at > ?", now, now.Add(-maxUserSessionAge))
}

func (os *OAuth2Service) RefreshUserToken(clientID, refreshTokenValue string) (*models.OAuth2AccessToken, *models.OAuth2RefreshToken, error) {
	var accessToken *models.OAuth2AccessToken
	var newRefreshToken *models.OAuth2RefreshToken

	err := database.DB.Transaction(func(tx *gorm.DB) error {
		var previous models.OAuth2RefreshToken
		if err := tx.Where("refresh_token = ? AND client_id = ?", refreshTokenValue, clientID).First(&previous).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrOAuthInvalidGrant
			}
			return err
		}

		var previousAccess models.OAuth2AccessToken
		if err := tx.First(&previousAccess, "id = ?", previous.AccessTokenID).Error; err != nil {
			return ErrOAuthInvalidGrant
		}
		if err := checkExternalSessionOrigin(tx, &previousAccess, true); err != nil {
			return err
		}

		// Only one refresh request can consume the old token. A failed issuance rolls back consumption.
		now := time.Now()
		result := usableRefreshTokens(tx.Model(&models.OAuth2RefreshToken{}), now).
			Where("id = ?", previous.ID).
			Update("revoked_at", now)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			return ErrOAuthInvalidGrant
		}

		var scopes []string
		if err := json.Unmarshal([]byte(previous.Scopes), &scopes); err != nil {
			return err
		}
		var err error
		if previous.RefreshToken != refreshTokenValue {
			return ErrOAuthInvalidGrant
		}
		accessToken, newRefreshToken, err = createUserTokenPair(tx, clientID, previous.UserID, scopes, now)
		if err != nil {
			return err
		}
		if previousAccess.SiteSessionID != nil {
			if err := setSiteSessionOrigin(tx, accessToken, previousAccess.SiteSessionID, previousAccess.PrimaryAuthenticatedAt,
				previousAccess.ExternalAuthProviderID, previousAccess.ExternalAuthGeneration); err != nil {
				return err
			}
		}
		return bindDesktop(tx, accessToken, newRefreshToken, previous.AccessTokenID)
	})
	if err != nil {
		return nil, nil, err
	}
	return accessToken, newRefreshToken, nil
}

func (os *OAuth2Service) issueClientCredentialsToken(tx *gorm.DB, client *models.OAuth2Client, credentialID, scope, targetUID, targetEmail, resource string) (*models.OAuth2AccessToken, error) {
	if !os.supportsGrantType(client, "client_credentials") {
		return nil, ErrOAuthUnauthorizedClient
	}
	scopes, err := os.resolveRequestedScopes(client, scope)
	if err != nil {
		return nil, err
	}
	allowedResource, bound := config.AppConfig.OAuth2.ServiceTokenResources[client.ClientID]
	if bound {
		if client.IsSuper || resource != allowedResource || !validServiceResource(resource) || targetUID != "" || targetEmail != "" {
			return nil, ErrOAuthInvalidResource
		}
		if !validResourceScopes(resource, scopes) {
			return nil, ErrOAuthInvalidScope
		}
	} else if resource != "" {
		return nil, ErrOAuthInvalidResource
	} else if slices.ContainsFunc(scopes, requiresServiceResource) {
		return nil, ErrOAuthInvalidScope
	}
	if (targetUID != "" || targetEmail != "") && !containsAny(scopes, targetedServiceScopes()) {
		return nil, ErrOAuthInsufficientScope
	}

	token := &models.OAuth2AccessToken{
		AccessToken: utils.GenerateRandomToken(32),
		ClientID:    client.ClientID,
		Scopes:      mustMarshalStringSlice(scopes),
		SubjectType: "service",
		ExpiresAt:   time.Now().Add(time.Duration(config.AppConfig.OAuth2.AccessTokenTTL) * time.Second),
	}
	if bound {
		token.Resource = &resource
	}
	if targetUID != "" {
		if uid, ok := utils.ParseUintString(targetUID); ok {
			// 检查目标用户是否在冷静期（已软删除）
			var count int64
			tx.Model(&models.User{}).Where("uid = ?", uid).Count(&count)
			if count == 0 {
				return nil, ErrOAuthInvalidTarget
			}
			token.TargetUID = &uid
		} else {
			return nil, ErrOAuthInvalidTarget
		}
	}
	if targetEmail != "" {
		targetEmail = strings.TrimSpace(strings.ToLower(targetEmail))
		// 检查目标用户是否在冷静期
		var count int64
		tx.Model(&models.User{}).Where("email = ?", targetEmail).Count(&count)
		if count == 0 {
			return nil, ErrOAuthInvalidTarget
		}
		token.TargetEmail = &targetEmail
	}
	if err := tx.Create(token).Error; err != nil {
		return nil, err
	}
	if credentialID != "" {
		if err := tx.Model(token).Update("credential_id", credentialID).Error; err != nil {
			return nil, err
		}
	}
	return token, nil
}

func (os *OAuth2Service) ResolveAccessToken(accessToken string) (*OAuth2TokenContext, error) {
	return os.resolveAccessToken(accessToken, "")
}

func (os *OAuth2Service) ResolveResourceAccessToken(accessToken, resource string) (*OAuth2TokenContext, error) {
	if !validServiceResource(resource) {
		return nil, ErrOAuthInvalidGrant
	}
	return os.resolveAccessToken(accessToken, resource)
}

func (os *OAuth2Service) resolveAccessToken(accessToken, resource string) (*OAuth2TokenContext, error) {
	var token models.OAuth2AccessToken
	if err := database.DB.Where("access_token = ?", accessToken).First(&token).Error; err != nil {
		return nil, ErrOAuthInvalidGrant
	}
	now := time.Now()
	if resource == "" {
		if token.Resource != nil || token.ClientID == DesktopID {
			return nil, ErrOAuthInvalidGrant
		}
	} else if token.Resource == nil || *token.Resource != resource || token.SubjectType != "service" {
		return nil, ErrOAuthInvalidGrant
	}
	if token.RevokedAt != nil || !now.Before(token.ExpiresAt) {
		return nil, ErrOAuthInvalidGrant
	}
	if token.SubjectType == "user" && !token.CreatedAt.After(now.Add(-maxUserSessionAge)) {
		return nil, ErrOAuthInvalidGrant
	}

	if err := checkExternalSessionOrigin(database.DB, &token, false); err != nil {
		return nil, err
	}

	client, err := os.GetClient(token.ClientID)
	if err != nil {
		return nil, err
	}
	allowedResource, bound := config.AppConfig.OAuth2.ServiceTokenResources[client.ClientID]
	if (bound && resource == "") || (resource != "" && (client.IsSuper || allowedResource != resource)) {
		return nil, ErrOAuthInvalidGrant
	}

	scopes := []string{}
	if err := json.Unmarshal([]byte(token.Scopes), &scopes); err != nil {
		return nil, err
	}
	if resource != "" && (!validResourceScopes(resource, scopes)) {
		return nil, ErrOAuthInvalidGrant
	}

	ctx := &OAuth2TokenContext{
		Token:       &token,
		Client:      client,
		Scopes:      scopes,
		IsSuper:     client.IsSuper,
		IsService:   token.SubjectType == "service",
		TargetUID:   "",
		TargetEmail: "",
	}
	if token.TargetUID != nil {
		ctx.TargetUID = utils.UintToString(*token.TargetUID)
	}
	if token.TargetEmail != nil {
		ctx.TargetEmail = *token.TargetEmail
	}
	if token.UserID != nil {
		var user models.User
		if err := database.DB.Where("uuid = ?", *token.UserID).First(&user).Error; err == nil {
			ctx.User = &user
		}
	}
	return ctx, nil
}

var rwServiceScopes = []string{
	"rw_lobby_read", "rw_binding_decide", "rw_challenge_register", "rw_challenge_consume", "rw_binding_submit",
	"rw_invitation_manage", "rw_selection_bind",
}

func isRWServiceScope(scope string) bool {
	return slices.Contains(rwServiceScopes, scope)
}

const (
	ExternalAuthResourcePath  = "/services/external-auth"
	ExternalAuthRegisterScope = "external_auth.register"
	ExternalAuthAssertScope   = "external_auth.assert"
	ExternalAuthManageScope   = "ops.external_auth.manage_providers"
	ExternalAuthRevokeScope   = "ops.external_auth.revoke_sessions"
)

func isExternalAuthProviderScope(scope string) bool {
	return scope == ExternalAuthRegisterScope || scope == ExternalAuthAssertScope
}

func isExternalAuthServiceScope(scope string) bool {
	return isExternalAuthProviderScope(scope) || isExternalAuthOperatorScope(scope)
}

func isExternalAuthOperatorScope(scope string) bool {
	return scope == ExternalAuthManageScope || scope == ExternalAuthRevokeScope
}

func requiresServiceResource(scope string) bool {
	return isRWServiceScope(scope) || isExternalAuthServiceScope(scope)
}

func validResourceScopes(resource string, scopes []string) bool {
	if len(scopes) == 0 {
		return false
	}
	if audience, err := url.Parse(resource); err == nil && audience.EscapedPath() == ExternalAuthResourcePath {
		if len(scopes) == 1 && isExternalAuthOperatorScope(scopes[0]) {
			return true
		}
		return !slices.ContainsFunc(scopes, func(scope string) bool { return !isExternalAuthProviderScope(scope) })
	}
	return !slices.ContainsFunc(scopes, func(scope string) bool { return !isRWServiceScope(scope) })
}

func validServiceResource(resource string) bool {
	if len(resource) == 0 || len(resource) > 255 || strings.ContainsAny(resource, "?# \t\r\n") {
		return false
	}
	u, err := url.Parse(resource)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil
}

func (os *OAuth2Service) RevokeAccessToken(accessToken string) error {
	now := time.Now()
	return database.DB.Model(&models.OAuth2AccessToken{}).
		Where("access_token = ? AND revoked_at IS NULL", accessToken).
		Update("revoked_at", &now).Error
}

// CleanupExpiredAccessTokens retains expired access rows while a usable refresh token still references them.
func (os *OAuth2Service) CleanupExpiredAccessTokens() (int64, error) {
	now := time.Now()
	// Deleting an access row cascades to its refresh rows, so check the same window used to authorize refresh.
	activeRefresh := usableRefreshTokens(database.DB.Model(&models.OAuth2RefreshToken{}), now).
		Select("1").
		Where("oauth2_refresh_tokens.access_token_id = oauth2_access_tokens.id")
	result := database.DB.
		Where("revoked_at IS NOT NULL OR ((expires_at <= ? OR (subject_type = ? AND created_at <= ?)) AND NOT EXISTS (?))",
			now, "user", now.Add(-maxUserSessionAge), activeRefresh).
		Delete(&models.OAuth2AccessToken{})
	if result.Error != nil {
		return 0, result.Error
	}
	return result.RowsAffected, nil
}

// CleanupExpiredAuthorizationCodes 删除已过期的 OAuth2 authorization code。
// 返回被删除的行数。
func (os *OAuth2Service) CleanupExpiredAuthorizationCodes() (int64, error) {
	now := time.Now()
	result := database.DB.Where("expires_at < ?", now).
		Delete(&models.OAuth2AuthorizationCode{})
	if result.Error != nil {
		return 0, result.Error
	}
	return result.RowsAffected, nil
}

func (os *OAuth2Service) IssueFirstPartyUserTokens(userID string) (*models.OAuth2AccessToken, *models.OAuth2RefreshToken, error) {
	var accessToken *models.OAuth2AccessToken
	var refreshToken *models.OAuth2RefreshToken
	err := database.DB.Transaction(func(tx *gorm.DB) error {
		now := time.Now().UTC()
		access, refresh, err := createUserTokenPair(tx, config.AppConfig.OAuth2.PublicClientID, userID, publicSiteScopes(), now)
		if err != nil {
			return err
		}
		siteID := utils.GenerateRandomToken(32)
		if err := setSiteSessionOrigin(tx, access, &siteID, &now, nil, nil); err != nil {
			return err
		}
		accessToken, refreshToken = access, refresh
		return nil
	})
	return accessToken, refreshToken, err
}

func (os *OAuth2Service) issueUserTokens(clientID, userID string, scopes []string) (*models.OAuth2AccessToken, *models.OAuth2RefreshToken, error) {
	var accessToken *models.OAuth2AccessToken
	var refreshToken *models.OAuth2RefreshToken
	err := database.DB.Transaction(func(tx *gorm.DB) error {
		var err error
		accessToken, refreshToken, err = createUserTokenPair(tx, clientID, userID, scopes, time.Now())
		if err == nil {
			return bindDesktop(tx, accessToken, refreshToken, 0)
		}
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return accessToken, refreshToken, nil
}

func createUserTokenPair(tx *gorm.DB, clientID, userID string, scopes []string, now time.Time) (*models.OAuth2AccessToken, *models.OAuth2RefreshToken, error) {
	oauth := config.AppConfig.OAuth2
	accessToken := &models.OAuth2AccessToken{
		AccessToken: utils.GenerateRandomToken(32),
		ClientID:    clientID,
		UserID:      &userID,
		Scopes:      mustMarshalStringSlice(scopes),
		SubjectType: "user",
		CreatedAt:   now,
		ExpiresAt:   now.Add(time.Duration(oauth.UserAccessTokenTTL()) * time.Second),
	}
	if err := tx.Create(accessToken).Error; err != nil {
		return nil, nil, err
	}

	refreshTTL := time.Duration(oauth.RefreshTokenTTL) * time.Second
	if clientID == DesktopID {
		refreshTTL = 14 * 24 * time.Hour
	}
	refreshToken := &models.OAuth2RefreshToken{
		RefreshToken:  utils.GenerateRandomToken(32),
		AccessTokenID: accessToken.ID,
		ClientID:      clientID,
		UserID:        userID,
		Scopes:        accessToken.Scopes,
		CreatedAt:     now,
		ExpiresAt:     now.Add(refreshTTL),
	}
	if err := tx.Create(refreshToken).Error; err != nil {
		return nil, nil, err
	}
	return accessToken, refreshToken, nil
}

func (os *OAuth2Service) supportsGrantType(client *models.OAuth2Client, grantType string) bool {
	values, err := unmarshalStringSlice(client.GrantTypes)
	if err != nil {
		return false
	}
	return slices.Contains(values, grantType)
}

func (os *OAuth2Service) redirectURIAllowed(client *models.OAuth2Client, redirectURI string) bool {
	if client.ClientID == DesktopID {
		return desktopCallback(redirectURI)
	}
	values, err := unmarshalStringSlice(client.RedirectURIs)
	if err != nil {
		return false
	}
	return slices.Contains(values, redirectURI)
}

func (os *OAuth2Service) resolveRequestedScopes(client *models.OAuth2Client, scope string) ([]string, error) {
	allowed, err := unmarshalStringSlice(client.Scopes)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(scope) == "" {
		return allowed, nil
	}
	requested := splitScopes(scope)
	for _, item := range requested {
		if !slices.Contains(allowed, item) {
			return nil, ErrOAuthInvalidScope
		}
	}
	return requested, nil
}

func splitScopes(scope string) []string {
	parts := strings.Fields(strings.TrimSpace(scope))
	result := make([]string, 0, len(parts))
	for _, item := range parts {
		if item != "" {
			result = append(result, item)
		}
	}
	return result
}

func publicSiteScopes() []string {
	return []string{
		"user.read",
		"user.delete",
		"user.delete.list",
		"profile.change-username",
		"totp.setup",
		"totp.toggle",
		"webauthn.register",
		"webauthn.credentials",
		"webauthn.2fa",
		"email-2fa.toggle",
		"user.security.manage",
	}
}

func serviceSiteScopes() []string {
	scopes := append([]string{"user.claim.as-service", "user.force-bind.as-service"}, targetedServiceScopes()...)
	return append(scopes, opsServiceScopes...)
}

func targetedServiceScopes() []string {
	return []string{
		"user.read.as-service",
		"user.delete.as-service",
		"user.delete.list.as-service",
		"profile.change-username.as-service",
		"totp.setup.as-service",
		"totp.toggle.as-service",
		"webauthn.register.as-service",
		"webauthn.credentials.as-service",
		"webauthn.2fa.as-service",
		"email-2fa.toggle.as-service",
		"user.security.manage.as-service",
	}
}

// databaseScopes returns the set of database-related scopes. These are NOT
// included in the built-in super client's default scopes and must be
// explicitly granted via config (oauth2.super_client_extra_scopes).
func databaseScopes() []string {
	return []string{
		"db.line.read",
		"db.line.write",
		"db.line.delete",
		"db.table.create",
		"db.table.delete",
	}
}

func verifyPKCE(codeVerifier, codeChallenge string) bool {
	sum := sha256.Sum256([]byte(codeVerifier))
	encoded := base64.RawURLEncoding.EncodeToString(sum[:])
	return encoded == codeChallenge
}

func marshalStringSlice(values []string) (string, error) {
	data, err := json.Marshal(values)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func mustMarshalStringSlice(values []string) string {
	data, _ := marshalStringSlice(values)
	return data
}

func unmarshalStringSlice(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return []string{}, nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return out, nil
}

func containsAny(have []string, wants []string) bool {
	for _, want := range wants {
		if slices.Contains(have, want) {
			return true
		}
	}
	return false
}
