package main

import (
	"context"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lnb/HRPAuth-Backend-Go/config"
	"github.com/lnb/HRPAuth-Backend-Go/controllers"
	"github.com/lnb/HRPAuth-Backend-Go/database"
	"github.com/lnb/HRPAuth-Backend-Go/redis"
	"github.com/lnb/HRPAuth-Backend-Go/registry"
	"github.com/lnb/HRPAuth-Backend-Go/services"
	"gorm.io/gorm"
)

func CORSMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		origin := config.AppConfig.Server.CORSOrigin
		if origin == "" {
			// Default to frontend URL if CORSOrigin is empty
			origin = strings.TrimRight(config.AppConfig.Frontend.URL, "/")
		} else if origin == "*" {
			// Reflexive origin (unsafe, but allowed if manually configured as "*")
			reqOrigin := c.Request.Header.Get("Origin")
			if reqOrigin != "" {
				origin = reqOrigin
			}
		}

		c.Writer.Header().Set("Access-Control-Allow-Origin", origin)
		c.Writer.Header().Set("Access-Control-Allow-Credentials", "true")
		c.Writer.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		c.Writer.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")

		if c.Request.Method == "OPTIONS" {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}

		c.Next()
	}
}

func DatabaseMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if database.DB == nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"success": false,
				"message": "Database connection is not established yet. Please try again later.",
				"code":    "database_not_ready",
			})
			c.Abort()
			return
		}
		c.Next()
	}
}

func main() {
	// Initialize startup controller to check/create config file
	startupCtrl := controllers.NewStartupController()
	if err := startupCtrl.InitializeConfig(); err != nil {
		log.Fatalf("Failed to initialize config: %v", err)
	}

	config.Load()
	if err := services.ValidateEnforcedOpsScopes(config.AppConfig.OAuth2.EnforcedOpsScopes); err != nil {
		log.Fatal(err)
	}
	database.Init()

	database.RegisterOnConnect(func(db *gorm.DB) {
		if err := startupCtrl.EnsureMigrations(); err != nil {
			log.Printf("warning: failed to ensure database migrations: %v", err)
		}

		if err := services.NewOAuth2Service().EnsureBuiltInClients(); err != nil {
			log.Printf("warning: failed to ensure OAuth2 built-in clients: %v", err)
		}

		oauth2CleanupCtrl := controllers.NewOAuth2CleanupController()
		oauth2CleanupCtrl.Start(24 * time.Hour)

		accountCleanupCtrl := controllers.NewAccountCleanupController()
		accountCleanupCtrl.Start(5 * 24 * time.Hour)
	})

	redis.Init()

	r := gin.Default()

	r.Use(CORSMiddleware())
	r.Use(controllers.RequestIDMiddleware())

	presenceRegistry := registry.NewPresenceRegistry()
	registry.GlobalRegistry = presenceRegistry
	routeRegistry := controllers.NewRouteRegistry()
	relayRegistry := controllers.NewRelayRegistry()
	hookRegistry := controllers.NewHookRegistry()

	// 从 Redis 恢复已持久化的微服务注册数据。
	// 加载失败仅记录日志，不阻塞启动；运行时注册数据会在微服务下次心跳时自然补齐。
	loadCtx, cancelLoad := context.WithTimeout(context.Background(), 10*time.Second)
	if err := presenceRegistry.Load(loadCtx); err != nil {
		log.Printf("warning: failed to load presence registry from redis: %v", err)
	}
	if err := relayRegistry.Load(loadCtx); err != nil {
		log.Printf("warning: failed to load relay registry from redis: %v", err)
	}
	if err := routeRegistry.Load(loadCtx); err != nil {
		log.Printf("warning: failed to load route registry from redis: %v", err)
	}
	if err := hookRegistry.Load(loadCtx); err != nil {
		log.Printf("warning: failed to load hook registry from redis: %v", err)
	}
	cancelLoad()

	heartbeatWorker := registry.NewHeartbeatWorker(presenceRegistry)
	heartbeatWorker.Start(10 * time.Minute)

	presenceCtrl := controllers.NewPresenceController(presenceRegistry)
	routeCtrl := controllers.NewRouteController(routeRegistry, presenceRegistry)
	relayCtrl := controllers.NewRelayController(relayRegistry, presenceRegistry)
	hookCtrl := controllers.NewHookController(hookRegistry, presenceRegistry)
	sdkPackageCtrl := controllers.NewSdkPackageController(controllers.NewSdkPackageStore())

	r.Use(controllers.ExternalAuthPresence(presenceRegistry))
	r.Use(controllers.RelayMiddleware(relayRegistry, presenceRegistry))
	r.Use(controllers.OrchestrationMiddleware(routeRegistry, presenceRegistry))

	authCtrl := controllers.NewAuthController()
	userInfoCtrl := controllers.NewUserInfoController()
	userProfileCtrl := controllers.NewUserProfileController()
	totpCtrl := controllers.NewTOTPController()
	emailCtrl := controllers.NewEmailVerificationController()
	captchaCtrl := controllers.NewCaptchaController()
	oauth2Ctrl := controllers.NewOAuth2Controller(hookRegistry, presenceRegistry)
	webauthnCtrl := controllers.NewWebAuthnController()
	email2faCtrl := controllers.NewEmail2FAController()
	userSecurityCtrl := controllers.NewUserSecurityController()

	r.GET("/", func(c *gin.Context) {
		response := gin.H{
			"success": true,
			"message": "Armorial core service is running.",
			"site": gin.H{
				"name":           config.AppConfig.Site.Name,
				"implementation": config.AppConfig.Site.Implementation,
				"version":        config.AppConfig.Site.Version,
				"url":            strings.TrimRight(config.AppConfig.Callback.URL, "/"),
				"frontend_url":   strings.TrimRight(config.AppConfig.Frontend.URL, "/"),
			},
			"meta": gin.H{
				"request_id": c.GetString("request_id"),
			},
		}

		// 动态聚合所有微服务的 RootMetadata。
		for _, record := range presenceRegistry.GetAllRecords() {
			if len(record.RootMetadata) > 0 {
				for k, v := range record.RootMetadata {
					response[k] = v
				}
			}
		}

		c.JSON(http.StatusOK, response)
	})

	r.GET("/status", func(c *gin.Context) {
		c.Redirect(http.StatusTemporaryRedirect, "/")
	})

	// 专用存活探针：不查数据库、不做重活，供容器 healthcheck / 负载均衡使用。
	// 契约：MC-Contract docs/api/openapi/hrpauth-business.yaml `/health`。
	r.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"success": true,
			"message": "ok",
			"data":    gin.H{"status": "ok"},
			"meta":    gin.H{"request_id": c.GetString("request_id")},
		})
	})

	api := r.Group("")
	api.Use(DatabaseMiddleware())
	{
		api.GET("/oauth/authorize", oauth2Ctrl.Authorize)
		api.POST("/oauth/login-ticket", oauth2Ctrl.LoginTicket)
		api.GET("/external-auth/providers", controllers.ExternalAuthProviders)
		api.POST("/external-auth/flows", controllers.ExternalAuthStart)
		api.POST("/external-auth/flows/:id/resume", oauth2Ctrl.ExternalAuthResume)
		api.POST("/external-auth/flows/:id/register", oauth2Ctrl.ExternalAuthRegister)
		api.POST("/external-auth/flows/:id/link/prepare", controllers.ExternalAuthPrepareLink)
		api.POST("/external-auth/flows/:id/link", controllers.ExternalAuthLink)
		api.POST("/external-auth/flows/:id/cancel", controllers.ExternalAuthCancel)
		api.PUT("/services/external-auth/providers/:id", controllers.ExternalAuthRegisterProvider)
		api.POST("/services/external-auth/flows/:id/assertion", controllers.ExternalAuthAssert)
		api.POST("/services/external-auth/providers/:id/revoke-sessions", controllers.ExternalAuthRevokeSessions)
		api.GET("/internal/oauth/external-auth/providers", controllers.ExternalAuthListGrants)
		api.PUT("/internal/oauth/external-auth/providers/:id", controllers.ExternalAuthPutGrant)
		api.POST("/internal/oauth/external-auth/providers/:id/disable", controllers.ExternalAuthDisable)
		api.DELETE("/internal/oauth/external-auth/providers/:id/links/:uuid", controllers.ExternalAuthRemoveLink)
		api.POST("/oauth/authorize/decision", oauth2Ctrl.AuthorizeDecision)
		api.POST("/oauth/token", oauth2Ctrl.Token)
		api.POST("/oauth/desktop/session", oauth2Ctrl.DesktopSession)
		api.POST("/internal/oauth/desktop/status", oauth2Ctrl.DesktopStatus)
		api.POST("/oauth/revoke", oauth2Ctrl.Revoke)
		api.POST("/oauth/register", oauth2Ctrl.RegisterClient)
		api.POST("/internal/oauth/clients", oauth2Ctrl.CreateServiceClient)
		api.PUT("/internal/oauth/clients/:client_id/scopes", oauth2Ctrl.UpdateServiceClientScopes)
		api.POST("/internal/oauth/clients/:client_id/credentials", oauth2Ctrl.RotateServiceClientCredential)
		api.DELETE("/internal/oauth/clients/:client_id/credentials/:credential_id", oauth2Ctrl.RetireServiceClientCredential)
		api.POST("/webauthn/register/begin", webauthnCtrl.BeginRegistration)
		api.POST("/webauthn/register/finish", webauthnCtrl.FinishRegistration)
		api.GET("/webauthn/credentials", webauthnCtrl.ListCredentials)
		api.DELETE("/webauthn/credentials/:id", webauthnCtrl.DeleteCredential)
		api.POST("/webauthn/2fa/toggle", webauthnCtrl.Toggle2FA)
		api.POST("/webauthn/login/begin", webauthnCtrl.BeginLogin)
		api.POST("/webauthn/login/finish", webauthnCtrl.FinishLogin)
		api.POST("/webauthn/2fa/begin", webauthnCtrl.BeginSecondFactor)
		api.POST("/webauthn/2fa/finish", webauthnCtrl.FinishSecondFactor)

		api.POST("/register", authCtrl.Register)
		api.POST("/forgot-password", authCtrl.ForgotPassword)
		api.POST("/reset-password", authCtrl.ResetPassword)
		api.GET("/logout", authCtrl.Logout)
		api.POST("/internal/verify-credentials", authCtrl.VerifyCredentials)
		api.POST("/internal/verify-token", authCtrl.VerifyToken)
		api.POST("/internal/rw/account-status", authCtrl.RWAccountStatus)
		api.POST("/internal/claim-user", authCtrl.ClaimUserInternal)
		api.GET("/internal/migrations/:migration_id", authCtrl.MigrationStatusInternal)
		api.POST("/internal/migrations/:migration_id/rollback", authCtrl.MigrationRollbackInternal)
		api.POST("/internal/user-exists", authCtrl.UserExists)
		api.POST("/user", userInfoCtrl.GetUser)
		api.PUT("/user/locale", userProfileCtrl.UpdateLocale)
		api.DELETE("/user", userInfoCtrl.DeleteAccount)
		api.GET("/user/deleted", userInfoCtrl.ListDeletedAccounts)
		api.GET("/services/users/:uuid", userInfoCtrl.GetUserInfoInternal)
		api.GET("/services/users/by-uid/:uid", userInfoCtrl.GetUserUUIDInternal)
		api.POST("/user/lookup", userInfoCtrl.LookupUser)

		api.POST("/user/security/change-email/send-code", userSecurityCtrl.SendChangeEmailCode)
		api.POST("/user/security/change-email/webauthn-begin", userSecurityCtrl.BeginWebAuthnSudo)
		api.POST("/user/security/change-email", userSecurityCtrl.ChangeEmail)
		api.POST("/user/security/recovery-key/create", userSecurityCtrl.CreateRecoveryKey)
		api.POST("/user/security/recovery-key/regenerate", userSecurityCtrl.RegenerateRecoveryKey)
		api.POST("/user/security/recovery-key/revoke", userSecurityCtrl.RevokeRecoveryKey)
		api.POST("/user/security/recovery-key/verify", userSecurityCtrl.VerifyRecoveryKey)
		api.POST("/user/security/2fa/status", userSecurityCtrl.GetTwoFactorStatus)

		api.POST("/email-verification", emailCtrl.Handle)

		api.POST("/email-2fa/send", email2faCtrl.SendCode)
		api.POST("/email-2fa/verify", email2faCtrl.VerifyCode)
		api.POST("/email-2fa/toggle", email2faCtrl.Toggle)

		api.GET("/totpgen", totpCtrl.Generate)
		api.POST("/totp/setup", totpCtrl.SetupTOTP)
		api.POST("/totp/verify", totpCtrl.VerifyTOTP)
		api.POST("/totp/toggle", totpCtrl.Toggle2FA)

		api.POST("/change-username", userProfileCtrl.ChangeUsername)

		api.POST("/captcha", captchaCtrl.Generate)
		api.GET("/captcha/enabled", captchaCtrl.Status)
		api.GET("/captcha/image/:token", captchaCtrl.Image)

		api.POST("/services/presence", presenceCtrl.Bonjour)
		api.POST("/services/auth-key", presenceCtrl.AuthKey)
		api.POST("/services/route", routeCtrl.Register)
		api.POST("/services/hook", hookCtrl.Register)
		api.POST("/services/relay", relayCtrl.Register)
		api.DELETE("/services/relay", relayCtrl.Delete)
		api.GET("/services/relay", relayCtrl.List)

		// SDK 包（编译期静态聚合）：satellite 上传，SDKHandler 拉取。
		api.POST("/services/sdk-packages", sdkPackageCtrl.Upload)
		api.GET("/services/sdk-packages", sdkPackageCtrl.List)
		api.GET("/services/sdk-packages/:name", sdkPackageCtrl.Get)
		api.GET("/services/sdk-packages/:name/download", sdkPackageCtrl.Download)
		api.DELETE("/services/sdk-packages/:name", sdkPackageCtrl.Delete)
	}

	r.NoRoute(func(c *gin.Context) {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"message": "Not Found",
			"code":    "route_not_found",
			"error":   "route_not_found",
			"meta": gin.H{
				"request_id": c.GetString("request_id"),
			},
		})
	})

	log.Printf("server listening on %s", config.AppConfig.Server.Port)

	r.Run(config.AppConfig.Server.Port)
}
