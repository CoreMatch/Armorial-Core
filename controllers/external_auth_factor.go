package controllers

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/lnb/HRPAuth-Backend-Go/database"
	"github.com/lnb/HRPAuth-Backend-Go/registry"
	"github.com/lnb/HRPAuth-Backend-Go/services"
)

const externalPresenceKey = "external_auth_presence"

func ExternalAuthPresence(presence *registry.PresenceRegistry) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Set(externalPresenceKey, presence)
	}
}

func externalFlows(c *gin.Context) services.ExternalAuthFlows {
	value, _ := c.Get(externalPresenceKey)
	presence, _ := value.(*registry.PresenceRegistry)
	return services.ExternalAuthFlows{DB: database.DB, Present: func(clientID string) bool {
		if presence == nil {
			return false
		}
		_, ok := presence.Get(clientID)
		return ok
	}}
}

func checkExternalTicket(c *gin.Context, ticket *LoginTicketPayload, factor string) bool {
	if ticket.ExternalFlowID == "" {
		return true
	}
	if !containsString(ticket.OfferedFactors, factor) ||
		externalFlows(c).CheckFactorPending(c.Request.Context(), ticket.ExternalFlowID, ticket.ExternalReservation) != nil {
		respondError(c, http.StatusUnauthorized, CodeInvalidLoginTicket, "Invalid or expired login ticket")
		return false
	}
	return externalAuthLimit(c, "factor", ticket.ExternalFlowID, 10)
}

func completeTicketLogin(c *gin.Context, ticket *LoginTicketPayload, message string) {
	if ticket.ExternalFlowID == "" {
		issueAndRespondFirstPartyUserTokens(c, ticket.UserID, message, nil)
		return
	}
	access, refresh, err := externalFlows(c).CompleteSiteLogin(
		c.Request.Context(), ticket.ExternalFlowID, ticket.ExternalReservation, ticket.UserID, true,
	)
	if err != nil {
		respondError(c, http.StatusUnauthorized, CodeInvalidLoginTicket, "Invalid or expired login ticket")
		return
	}
	c.Header("Cache-Control", "no-store")
	respondFirstPartyTokens(c, access, refresh, message, gin.H{"outcome": "signed_in"})
}
