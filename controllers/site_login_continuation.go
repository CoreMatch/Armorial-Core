package controllers

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lnb/HRPAuth-Backend-Go/config"
	"github.com/lnb/HRPAuth-Backend-Go/models"
	appredis "github.com/lnb/HRPAuth-Backend-Go/redis"
	"github.com/lnb/HRPAuth-Backend-Go/services"
	"github.com/lnb/HRPAuth-Backend-Go/utils"
)

type siteLoginFactors struct {
	totp        bool
	webAuthn    bool
	email       bool
	recoveryKey bool
	required    bool
}

func (oc *OAuth2Controller) siteLoginFactors(c *gin.Context, fullUser models.User, hookPayload *HookRequestPayload) (siteLoginFactors, bool) {
	hasTOTP := fullUser.TwoFA && fullUser.TOTP != ""
	webAuthnCount, err := services.NewWebAuthnService().CountCredentials(fullUser.UUID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, CodeInternalError, "Failed to inspect WebAuthn credentials")
		return siteLoginFactors{}, false
	}
	hasWebAuthn := fullUser.WebAuthn2FAEnabled && webAuthnCount > 0
	hasEmail2FA := fullUser.Email2FAEnabled
	hasRecoveryKey := fullUser.RecoveryKeyEnabled && fullUser.RecoveryKey != ""
	hookPayload.Auth.UserUUID = fullUser.UUID
	hookPayload.Auth.AvailableFactors = availableSecondFactors(hasTOTP, hasWebAuthn, hasEmail2FA, hasRecoveryKey)

	if !oc.hookExecutor.runForPath(c, HookPhaseAuthPostVerify, hookPayload, "/oauth/login-ticket") {
		return siteLoginFactors{}, false
	}

	selectedFactor := strings.TrimSpace(hookPayload.Auth.RequiredSecondFactor)
	if selectedFactor != "" {
		if !containsString(hookPayload.Auth.AvailableFactors, selectedFactor) {
			respondError(c, http.StatusForbidden, CodeHookDenied, "request denied by hook policy")
			return siteLoginFactors{}, false
		}
		hasTOTP = selectedFactor == "totp"
		hasWebAuthn = selectedFactor == "webauthn"
		hasEmail2FA = selectedFactor == "email"
		hasRecoveryKey = selectedFactor == "recovery_key"
	}

	return siteLoginFactors{
		totp: hasTOTP, webAuthn: hasWebAuthn, email: hasEmail2FA, recoveryKey: hasRecoveryKey,
		required: hasTOTP || hasWebAuthn || hasEmail2FA || selectedFactor != "",
	}, true
}

func newSiteLoginTicket(payload LoginTicketPayload, factors siteLoginFactors, ttl time.Duration) (gin.H, error) {
	ticket := utils.GenerateRandomToken(24)
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	key := config.AppConfig.Redis.Prefix + "oauth2:login_ticket:" + ticket
	if err := appredis.Client.Set(context.Background(), key, raw, ttl).Err(); err != nil {
		return nil, err
	}
	return gin.H{
		"totp_required":         factors.totp,
		"webauthn_required":     factors.webAuthn,
		"email_required":        factors.email,
		"recovery_key_required": factors.recoveryKey,
		"second_factors":        availableSecondFactors(factors.totp, factors.webAuthn, factors.email, factors.recoveryKey),
		"login_ticket":          ticket,
		"expires_in":            int(ttl / time.Second),
	}, nil
}
