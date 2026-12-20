package controllers

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lnb/HRPAuth-Backend-Go/config"
	appredis "github.com/lnb/HRPAuth-Backend-Go/redis"
	"github.com/lnb/HRPAuth-Backend-Go/services"
	redisv9 "github.com/redis/go-redis/v9"
)

var incrementExternalBucket = redisv9.NewScript(`
local count = redis.call('INCR', KEYS[1])
if count == 1 then
  redis.call('EXPIRE', KEYS[1], 60)
end
return count
`)

func externalLimitKey(bucket, value string) string {
	return fmt.Sprintf("%sexternal_auth:limit:%s:%x", config.AppConfig.Redis.Prefix, bucket, sha256.Sum256([]byte(value)))
}

func externalAuthLimit(c *gin.Context, bucket, value string, limit int64) bool {
	key := externalLimitKey(bucket, value)
	count, err := incrementExternalBucket.Run(c.Request.Context(), appredis.Client, []string{key}).Int64()
	if err != nil {
		respondExternalError(c, services.ErrExternalProviderUnavailable)
		return false
	}
	if count > limit {
		respondExternalRateLimit(c, key)
		return false
	}
	return true
}

func respondExternalRateLimit(c *gin.Context, key string) {
	ttl, err := appredis.Client.TTL(c.Request.Context(), key).Result()
	if err != nil {
		respondExternalError(c, services.ErrExternalProviderUnavailable)
		return
	}
	c.Header("Retry-After", strconv.Itoa(max(1, int(ttl/time.Second))))
	respondError(c, http.StatusTooManyRequests, "oauth_rate_limited", "Too many authentication requests")
}

func externalStartLimit(c *gin.Context, providerID string) bool {
	ip := externalClientIP(c)
	return externalAuthLimit(c, "start_ip", ip, 30) &&
		externalAuthLimit(c, "start_provider_ip", providerID+"|"+ip, 10)
}

// Apache connects to Core over loopback and appends its peer to X-Forwarded-For.
// Discard the caller-controlled prefix and ignore the header on direct traffic.
func externalClientIP(c *gin.Context) string {
	peer := c.RemoteIP()
	remote := net.ParseIP(peer)
	if remote == nil || !remote.IsLoopback() {
		return peer
	}
	forwarded := c.Request.Header.Values("X-Forwarded-For")
	if len(forwarded) == 0 {
		return peer
	}
	last := forwarded[len(forwarded)-1]
	part := strings.TrimSpace(last[strings.LastIndexByte(last, ',')+1:])
	if ip := net.ParseIP(part); ip != nil {
		return ip.String()
	}
	return peer
}

func externalFailuresAvailable(c *gin.Context, flowID string) bool {
	if len(flowID) != 22 {
		respondExternalError(c, services.ErrExternalFlowInvalid)
		return false
	}
	key := externalLimitKey("bad_proof", flowID)
	count, err := appredis.Client.Get(c.Request.Context(), key).Int64()
	if errors.Is(err, redisv9.Nil) {
		return true
	}
	if err != nil {
		respondExternalError(c, services.ErrExternalProviderUnavailable)
		return false
	}
	if count >= 10 {
		respondExternalRateLimit(c, key)
		return false
	}
	return true
}

func externalRecordProofFailure(c *gin.Context, flowID string, err error) {
	if errors.Is(err, services.ErrExternalFlowInvalid) {
		key := externalLimitKey("bad_proof", flowID)
		_ = incrementExternalBucket.Run(c.Request.Context(), appredis.Client, []string{key}).Err()
	}
}
