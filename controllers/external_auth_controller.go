package controllers

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lnb/HRPAuth-Backend-Go/config"
	"github.com/lnb/HRPAuth-Backend-Go/models"
	appredis "github.com/lnb/HRPAuth-Backend-Go/redis"
	"github.com/lnb/HRPAuth-Backend-Go/services"
	"github.com/lnb/HRPAuth-Backend-Go/utils"
)

func externalJSON(c *gin.Context, request any) bool {
	c.Header("Cache-Control", "no-store")
	origin := c.GetHeader("Origin")
	if origin != "" {
		allowed := strings.TrimRight(config.AppConfig.Server.CORSOrigin, "/")
		if allowed == "" || allowed == "*" {
			allowed = strings.TrimRight(config.AppConfig.Frontend.URL, "/")
		}
		if origin != allowed {
			respondExternalError(c, services.ErrExternalProviderForbidden)
			return false
		}
	}
	decoder := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if c.ContentType() != "application/json" || decoder.Decode(request) != nil {
		respondError(c, http.StatusBadRequest, CodeInvalidJSONBody, "Invalid request body")
		return false
	}
	var excess any
	if err := decoder.Decode(&excess); err != io.EOF {
		respondError(c, http.StatusBadRequest, CodeInvalidJSONBody, "Invalid request body")
		return false
	}
	return true
}

func respondExternalError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, services.ErrExternalProviderUnavailable):
		respondError(c, http.StatusServiceUnavailable, "external_provider_unavailable", "Provider is unavailable")
	case errors.Is(err, services.ErrExternalFlowInvalid):
		respondError(c, http.StatusBadRequest, "external_flow_invalid", "Invalid external authentication flow")
	case errors.Is(err, services.ErrExternalFlowExpired):
		respondError(c, http.StatusGone, "external_flow_expired", "External authentication flow expired")
	case errors.Is(err, services.ErrExternalAssertionConflict):
		respondError(c, http.StatusConflict, "external_assertion_conflict", "External authentication flow has changed")
	case errors.Is(err, services.ErrExternalIdentityConflict):
		respondError(c, http.StatusConflict, "external_identity_conflict", "External identity could not be linked")
	case errors.Is(err, services.ErrExternalReauthenticationRequired):
		respondError(c, http.StatusForbidden, "external_reauthentication_required", "Sign in again before linking")
	case errors.Is(err, services.ErrExternalProviderForbidden):
		respondError(c, http.StatusForbidden, "external_provider_forbidden", "Provider operation is forbidden")
	case errors.Is(err, services.ErrEmailAlreadyRegistered):
		respondError(c, http.StatusConflict, CodeEmailAlreadyRegistered, "Email already registered")
	case errors.Is(err, services.ErrUsernameAlreadyBound):
		respondError(c, http.StatusConflict, CodeUsernameAlreadyTaken, "Username already taken")
	default:
		log.Printf("[external-auth] request_id=%s path=%s outcome=internal_error", requestIDFrom(c), c.FullPath())
		respondError(c, http.StatusInternalServerError, CodeInternalError, "External authentication failed")
	}
}

func externalAudit(c *gin.Context, providerID, caller, outcome string) {
	log.Printf("[external-auth] request_id=%s path=%s provider=%q caller=%q outcome=%s",
		requestIDFrom(c), c.FullPath(), providerID, caller, outcome)
}

func externalServiceCaller(c *gin.Context, scope string) (string, bool) {
	c.Header("Cache-Control", "no-store")
	base, err := url.Parse(config.AppConfig.Callback.URL)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" {
		respondExternalError(c, services.ErrExternalProviderUnavailable)
		return "", false
	}
	resource := (&url.URL{Scheme: base.Scheme, Host: base.Host, Path: services.ExternalAuthResourcePath}).String()
	token, err := services.NewOAuth2Service().ResolveResourceAccessToken(bearerTokenFromRequest(c), resource)
	if err != nil || !token.IsService || token.IsSuper || !hasScope(token.Scopes, scope) {
		externalAudit(c, "", "", "forbidden")
		respondExternalError(c, services.ErrExternalProviderForbidden)
		return "", false
	}
	return token.Token.ClientID, true
}

func externalSiteSession(c *gin.Context) (*models.OAuth2AccessToken, bool) {
	token, err := services.NewOAuth2Service().ResolveAccessToken(bearerTokenFromRequest(c))
	if err != nil || token.IsService || token.User == nil || token.User.DeletedAt != nil {
		respondExternalError(c, services.ErrExternalReauthenticationRequired)
		return nil, false
	}
	return token.Token, true
}

func ExternalAuthProviders(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	providers, err := externalFlows(c).ListProviders(c.Request.Context())
	if err != nil {
		respondExternalError(c, err)
		return
	}
	respondOK(c, "External authentication providers", gin.H{"providers": providers})
}

func ExternalAuthStart(c *gin.Context) {
	var request struct {
		ProviderID string `json:"provider_id"`
		Entrypoint string `json:"entrypoint"`
	}
	if !externalJSON(c, &request) || !externalStartLimit(c, request.ProviderID) {
		return
	}
	flow, err := externalFlows(c).Start(c.Request.Context(), request.ProviderID, request.Entrypoint)
	if err != nil {
		respondExternalError(c, err)
		return
	}
	respondCreated(c, "External authentication started", flow)
}

func ExternalAuthRegisterProvider(c *gin.Context) {
	client, ok := externalServiceCaller(c, services.ExternalAuthRegisterScope)
	if !ok {
		return
	}
	var request services.ExternalAuthProviderRegistration
	if !externalJSON(c, &request) {
		return
	}
	metadata, err := externalFlows(c).RegisterProvider(c.Request.Context(), client, c.Param("id"), request)
	if err != nil {
		externalAudit(c, c.Param("id"), client, "registration_rejected")
		respondExternalError(c, err)
		return
	}
	externalAudit(c, metadata.ID, client, "registration_accepted")
	respondOK(c, "External authentication provider registered", metadata)
}

func ExternalAuthAssert(c *gin.Context) {
	client, ok := externalServiceCaller(c, services.ExternalAuthAssertScope)
	if !ok {
		return
	}
	limit := config.AppConfig.Security.ExternalAuthAssertionLimits[client]
	if limit <= 0 {
		limit = 120
	}
	if !externalAuthLimit(c, "assertion", client, int64(limit)) {
		return
	}
	var request services.ExternalAuthAssertion
	if !externalJSON(c, &request) {
		return
	}
	if err := externalFlows(c).Assert(c.Request.Context(), client, c.Param("id"), request); err != nil {
		externalAudit(c, "", client, "assertion_rejected")
		respondExternalError(c, err)
		return
	}
	externalAudit(c, "", client, "assertion_accepted")
	respondOK(c, "External authentication assertion recorded", nil)
}

type externalBrowserProof struct {
	BrowserProof string `json:"browser_proof"`
}

func (oc *OAuth2Controller) ExternalAuthResume(c *gin.Context) {
	var request struct {
		externalBrowserProof
		Receipt string `json:"receipt"`
	}
	if !externalJSON(c, &request) || !externalFailuresAvailable(c, c.Param("id")) {
		return
	}
	continuation, err := externalFlows(c).Resume(c.Request.Context(), c.Param("id"), request.BrowserProof, request.Receipt)
	if err != nil {
		externalRecordProofFailure(c, c.Param("id"), err)
		respondExternalError(c, err)
		return
	}
	switch {
	case continuation.Canceled:
		respondOK(c, "External authentication canceled", gin.H{"outcome": "canceled"})
	case continuation.FactorPending:
		oc.restoreExternalFactor(c)
	case continuation.User == nil:
		respondOK(c, "Armorial registration required", gin.H{
			"outcome": "registration_required", "provider_id": continuation.ProviderID,
			"can_link_existing_account": continuation.CanLinkExistingAccount,
			"expires_in":                max(0, int(time.Until(continuation.ExpiresAt)/time.Second)),
		})
	default:
		oc.continueExternalSiteLogin(c, continuation)
	}
}

func (oc *OAuth2Controller) ExternalAuthRegister(c *gin.Context) {
	var request struct {
		externalBrowserProof
		RegisterRequest
	}
	if !externalJSON(c, &request) || !externalFailuresAvailable(c, c.Param("id")) ||
		!externalAuthLimit(c, "register", c.Param("id"), 10) || !validateSiteRegistration(c, request.RegisterRequest) {
		return
	}
	hash, err := utils.HashPassword(request.Password)
	if err != nil {
		respondExternalError(c, err)
		return
	}
	result, err := externalFlows(c).RegisterLocal(c.Request.Context(), c.Param("id"), request.BrowserProof,
		request.Email, request.Username, hash, externalClientIP(c))
	if err != nil {
		externalRecordProofFailure(c, c.Param("id"), err)
		respondExternalError(c, err)
		return
	}
	externalAudit(c, result.ProviderID, result.User.UUID, "account_created")
	oc.continueExternalSiteLogin(c, result)
}

func (oc *OAuth2Controller) continueExternalSiteLogin(c *gin.Context, result services.ExternalAuthContinuation) {
	payload := newAuthHookPayload(c, result.User.Email, "")
	payload.Auth.PasswordEncoding = ""
	factors, ok := oc.siteLoginFactors(c, *result.User, payload)
	if !ok {
		return
	}
	flowID := c.Param("id")
	if !factors.required {
		access, refresh, err := externalFlows(c).CompleteSiteLogin(c.Request.Context(), flowID, result.Reservation, result.User.UUID, false)
		if err != nil {
			respondExternalError(c, err)
			return
		}
		respondFirstPartyTokens(c, access, refresh, "OAuth2 token issued", gin.H{"outcome": "signed_in"})
		return
	}
	ttl := min(time.Until(result.ExpiresAt), time.Duration(config.AppConfig.OAuth2.AuthorizationCodeTTL)*time.Second)
	if ttl <= 0 {
		respondExternalError(c, services.ErrExternalFlowExpired)
		return
	}
	data, err := newSiteLoginTicket(LoginTicketPayload{
		UserID: result.User.UUID, ExternalFlowID: flowID, ExternalReservation: result.Reservation,
		OfferedFactors: availableSecondFactors(factors.totp, factors.webAuthn, factors.email, factors.recoveryKey),
	}, factors, ttl)
	if err != nil {
		respondExternalError(c, err)
		return
	}
	data["outcome"] = "factor_required"
	body, err := json.Marshal(data)
	if err == nil {
		err = appredis.Client.Set(c.Request.Context(), externalFactorKey(flowID), body, ttl).Err()
	}
	if err == nil {
		err = externalFlows(c).MarkFactorPending(c.Request.Context(), flowID, result.Reservation)
	}
	if err != nil {
		respondExternalError(c, err)
		return
	}
	respondOK(c, "Login ticket issued", data)
}

func externalFactorKey(flowID string) string {
	return config.AppConfig.Redis.Prefix + "external_auth:factor:" + flowID
}

func (oc *OAuth2Controller) restoreExternalFactor(c *gin.Context) {
	key := externalFactorKey(c.Param("id"))
	body, err := appredis.Client.Get(c.Request.Context(), key).Bytes()
	if err != nil {
		respondExternalError(c, services.ErrExternalFlowExpired)
		return
	}
	ttl, err := appredis.Client.PTTL(c.Request.Context(), key).Result()
	if err != nil || ttl <= 0 {
		respondExternalError(c, services.ErrExternalFlowExpired)
		return
	}
	var data gin.H
	if err := json.Unmarshal(body, &data); err != nil {
		respondExternalError(c, err)
		return
	}
	data["expires_in"] = int(ttl / time.Second)
	respondOK(c, "Login ticket issued", data)
}

func ExternalAuthPrepareLink(c *gin.Context) {
	var request externalBrowserProof
	if !externalJSON(c, &request) || !externalFailuresAvailable(c, c.Param("id")) {
		return
	}
	session, ok := externalSiteSession(c)
	if !ok {
		return
	}
	confirmation, err := externalFlows(c).PrepareLink(c.Request.Context(), c.Param("id"), request.BrowserProof, session)
	if err != nil {
		externalRecordProofFailure(c, c.Param("id"), err)
		respondExternalError(c, err)
		return
	}
	respondOK(c, "Confirm external account link", confirmation)
}

func ExternalAuthLink(c *gin.Context) {
	var request struct {
		externalBrowserProof
		ConfirmationID string `json:"confirmation_id"`
		Confirmed      bool   `json:"confirmed"`
	}
	if !externalJSON(c, &request) || !externalFailuresAvailable(c, c.Param("id")) {
		return
	}
	if !request.Confirmed {
		respondExternalError(c, services.ErrExternalFlowInvalid)
		return
	}
	session, ok := externalSiteSession(c)
	if !ok {
		return
	}
	if err := externalFlows(c).ConfirmLink(c.Request.Context(), c.Param("id"), request.BrowserProof, request.ConfirmationID, session); err != nil {
		externalRecordProofFailure(c, c.Param("id"), err)
		respondExternalError(c, err)
		return
	}
	externalAudit(c, "", *session.UserID, "linked")
	respondOK(c, "External account linked", gin.H{"outcome": "linked"})
}

func ExternalAuthCancel(c *gin.Context) {
	var request externalBrowserProof
	if !externalJSON(c, &request) || !externalFailuresAvailable(c, c.Param("id")) {
		return
	}
	if err := externalFlows(c).Cancel(c.Request.Context(), c.Param("id"), request.BrowserProof); err != nil {
		externalRecordProofFailure(c, c.Param("id"), err)
		respondExternalError(c, err)
		return
	}
	respondOK(c, "External authentication canceled", gin.H{"outcome": "canceled"})
}

func ExternalAuthListGrants(c *gin.Context) {
	if _, ok := externalServiceCaller(c, services.ExternalAuthManageScope); !ok {
		return
	}
	grants, err := externalFlows(c).ListGrants(c.Request.Context())
	if err != nil {
		respondExternalError(c, err)
		return
	}
	respondOK(c, "External authentication provider grants", gin.H{"providers": grants})
}

func ExternalAuthPutGrant(c *gin.Context) {
	client, ok := externalServiceCaller(c, services.ExternalAuthManageScope)
	if !ok {
		return
	}
	var request services.ExternalAuthGrant
	if !externalJSON(c, &request) {
		return
	}
	if request.ID != c.Param("id") {
		respondExternalError(c, services.ErrExternalFlowInvalid)
		return
	}
	if err := externalFlows(c).PutGrant(c.Request.Context(), request); err != nil {
		respondExternalError(c, err)
		return
	}
	externalAudit(c, request.ID, client, "grant_updated")
	respondOK(c, "External authentication grant updated", request)
}

func ExternalAuthDisable(c *gin.Context) {
	client, ok := externalServiceCaller(c, services.ExternalAuthManageScope)
	if !ok {
		return
	}
	var request struct{}
	if !externalJSON(c, &request) {
		return
	}
	if err := externalFlows(c).DisableGrant(c.Request.Context(), c.Param("id")); err != nil {
		respondExternalError(c, err)
		return
	}
	externalAudit(c, c.Param("id"), client, "grant_disabled")
	respondOK(c, "External authentication provider disabled", nil)
}

func ExternalAuthRevokeSessions(c *gin.Context) {
	client, ok := externalServiceCaller(c, services.ExternalAuthRevokeScope)
	if !ok {
		return
	}
	var request struct {
		IncidentReference string `json:"incident_ref"`
	}
	if !externalJSON(c, &request) {
		return
	}
	generation, err := externalFlows(c).RevokeSessions(c.Request.Context(), c.Param("id"), strings.TrimSpace(request.IncidentReference), client)
	if err != nil {
		respondExternalError(c, err)
		return
	}
	externalAudit(c, c.Param("id"), client, "incident_sessions_revoked")
	respondOK(c, "External authentication sessions revoked", gin.H{"generation": generation})
}

func ExternalAuthRemoveLink(c *gin.Context) {
	client, ok := externalServiceCaller(c, services.ExternalAuthManageScope)
	if !ok {
		return
	}
	var request struct{}
	if !externalJSON(c, &request) {
		return
	}
	providerID, userID := c.Param("id"), c.Param("uuid")
	removed, err := externalFlows(c).RemoveLink(c.Request.Context(), providerID, userID, client, requestIDFrom(c))
	if err != nil {
		respondExternalError(c, err)
		return
	}
	externalAudit(c, providerID, client, "link_removal_finished")
	respondOK(c, "External account link removal complete", gin.H{"removed": removed})
}
