package controllers

import (
	"errors"
	"log"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/lnb/HRPAuth-Backend-Go/config"
	"github.com/lnb/HRPAuth-Backend-Go/services"
)

// Credential requests and responses must reach Core without being forwarded
// to a service or copied into an orchestration callback.
func isCoreCredentialRoute(path string) bool {
	return path == "/oauth/token" || path == "/oauth/register" ||
		path == "/internal/oauth/clients" || strings.HasPrefix(path, "/internal/oauth/clients/") ||
		strings.HasPrefix(path, "/external-auth/") || strings.HasPrefix(path, "/internal/oauth/external-auth/")
}

func (oc *OAuth2Controller) requireSuperClient(c *gin.Context) bool {
	c.Header("Cache-Control", "no-store")
	id, secret, ok := basicClientCredentials(c.GetHeader("Authorization"))
	if ok && id == config.AppConfig.OAuth2.SuperClientID {
		caller, err := oc.oauth2Service.AuthenticateClient(id, secret)
		if err == nil && caller.IsSuper && caller.IsInternal {
			return true
		}
	}
	c.Header("WWW-Authenticate", `Basic realm="Armorial service credentials"`)
	oc.finishServiceCredentialOperation(c, c.Param("client_id"), c.Param("credential_id"), nil, services.ErrOAuthInvalidClient)
	return false
}

func (oc *OAuth2Controller) finishServiceCredentialOperation(c *gin.Context, id, credentialID string, scopes []string, err error) {
	status, code, message := http.StatusOK, "", ""
	switch {
	case err == nil:
	case errors.Is(err, services.ErrOAuthInvalidClient):
		status, code, message = http.StatusUnauthorized, CodeOAuthInvalidClient, "Built-in Super Client required"
	case errors.Is(err, services.ErrOAuthInvalidClientMetadata):
		status, code, message = http.StatusBadRequest, CodeOAuthInvalidClientMetadata, "Invalid service client metadata"
	case errors.Is(err, services.ErrOAuthClientConflict):
		status, code, message = http.StatusConflict, CodeOAuthClientConflict, "Client or credential ID is already in use"
	case errors.Is(err, services.ErrOAuthClientNotFound):
		status, code, message = http.StatusNotFound, CodeOAuthClientNotFound, "Service client or credential not found"
	default:
		status, code, message = http.StatusInternalServerError, CodeInternalError, "Service credential operation failed"
	}
	if err == nil && c.Request.Method == http.MethodPost {
		status = http.StatusCreated
	}
	log.Printf("oauth_service_credentials request_id=%q method=%s route=%s client_id=%q credential_id=%q scopes=%q result=%d",
		requestIDFrom(c), c.Request.Method, c.FullPath(), id, credentialID, scopes, status)
	if err != nil {
		respondError(c, status, code, message)
	}
}

func (oc *OAuth2Controller) CreateServiceClient(c *gin.Context) {
	if !oc.requireSuperClient(c) {
		return
	}
	var req struct {
		ClientID     string   `json:"client_id"`
		CredentialID string   `json:"credential_id"`
		Scopes       []string `json:"scopes"`
	}
	if c.ShouldBindJSON(&req) != nil {
		oc.finishServiceCredentialOperation(c, "", "", nil, services.ErrOAuthInvalidClientMetadata)
		return
	}
	issued, err := oc.oauth2Service.CreateServiceCredential(req.ClientID, req.CredentialID, req.Scopes)
	oc.finishServiceCredentialOperation(c, req.ClientID, req.CredentialID, req.Scopes, err)
	if err == nil {
		respondCreated(c, "Service credential issued", issued)
	}
}

func (oc *OAuth2Controller) RotateServiceClientCredential(c *gin.Context) {
	if !oc.requireSuperClient(c) {
		return
	}
	id := c.Param("client_id")
	var req struct {
		CredentialID string `json:"credential_id"`
	}
	if c.ShouldBindJSON(&req) != nil {
		oc.finishServiceCredentialOperation(c, id, "", nil, services.ErrOAuthInvalidClientMetadata)
		return
	}
	issued, err := oc.oauth2Service.RotateServiceCredential(id, req.CredentialID)
	var scopes []string
	if issued != nil {
		scopes = issued.Scopes
	}
	oc.finishServiceCredentialOperation(c, id, req.CredentialID, scopes, err)
	if err == nil {
		respondCreated(c, "Service credential issued", issued)
	}
}

func (oc *OAuth2Controller) UpdateServiceClientScopes(c *gin.Context) {
	if !oc.requireSuperClient(c) {
		return
	}
	id := c.Param("client_id")
	var req struct {
		Scopes []string `json:"scopes"`
	}
	if c.ShouldBindJSON(&req) != nil {
		oc.finishServiceCredentialOperation(c, id, "", nil, services.ErrOAuthInvalidClientMetadata)
		return
	}
	scopes, err := oc.oauth2Service.UpdateServiceScopes(id, req.Scopes)
	oc.finishServiceCredentialOperation(c, id, "", req.Scopes, err)
	if err == nil {
		respondOK(c, "Service scopes updated", gin.H{"scopes": scopes})
	}
}

func (oc *OAuth2Controller) RetireServiceClientCredential(c *gin.Context) {
	if !oc.requireSuperClient(c) {
		return
	}
	id, credentialID := c.Param("client_id"), c.Param("credential_id")
	err := oc.oauth2Service.RetireServiceCredential(id, credentialID)
	oc.finishServiceCredentialOperation(c, id, credentialID, nil, err)
	if err == nil {
		respondOK(c, "Service credential retired", nil)
	}
}
