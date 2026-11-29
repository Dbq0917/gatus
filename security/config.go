package security

import (
	"encoding/base64"
	"net/http"

	g8 "github.com/TwiN/g8/v2"
	"github.com/TwiN/logr"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/adaptor"
	"github.com/gofiber/fiber/v2/middleware/basicauth"
	"golang.org/x/crypto/bcrypt"
)

const (
	cookieNameState   = "gatus_state"
	cookieNameNonce   = "gatus_nonce"
	cookieNameSession = "gatus_session"
)

// Config is the security configuration for Gatus
type Config struct {
	Basic *BasicConfig `yaml:"basic,omitempty"`
	OIDC  *OIDCConfig  `yaml:"oidc,omitempty"`

	gate           *g8.Gate
	sessionManager *SessionManager
}

// SetSessionManager injects the shared session store used to validate and
// invalidate sessions across instances. Must be called before the handlers are
// registered when OIDC authentication is enabled.
func (c *Config) SetSessionManager(manager *SessionManager) {
	c.sessionManager = manager
	if c.OIDC != nil {
		c.OIDC.sessionManager = manager
	}
}

// SessionManager returns the manager backing session validation, or nil when
// sessions have not been configured (e.g. basic auth deployments).
func (c *Config) SessionManager() *SessionManager {
	return c.sessionManager
}

// ValidateAndSetDefaults returns whether the security configuration is valid or not and sets default values.
func (c *Config) ValidateAndSetDefaults() bool {
	return (c.Basic == nil || c.Basic.isValid()) && (c.OIDC == nil || c.OIDC.ValidateAndSetDefaults())
}

// RegisterHandlers registers all handlers required based on the security configuration
func (c *Config) RegisterHandlers(router fiber.Router) error {
	if c.OIDC != nil {
		if err := c.OIDC.initialize(); err != nil {
			logr.Errorf("[security.RegisterHandlers] Failed to initialize OIDC provider: %s", err.Error())
			return err
		}
		router.All("/oidc/login", c.OIDC.loginHandler)
		router.All("/authorization-code/callback", adaptor.HTTPHandlerFunc(c.OIDC.callbackHandler))
		router.All("/oidc/logout", c.logoutHandler)
		logr.Infof("[security.RegisterHandlers] Registered OIDC routes (/oidc/login, /authorization-code/callback, /oidc/logout)")
	}
	return nil
}

// logoutHandler invalidates the caller's session in the shared store and clears
// the session cookie. Registering it before the protected middleware means the
// endpoint itself does not require a valid session, but a valid cookie is still
// invalidated when present.
func (c *Config) logoutHandler(ctx *fiber.Ctx) error {
	token := c.extractSessionToken(ctx)
	if c.sessionManager != nil && len(token) > 0 {
		if err := c.sessionManager.Logout(token); err != nil {
			logr.Errorf("[security.logoutHandler] Failed to invalidate session: %s", err.Error())
		}
	}
	ctx.Cookie(&fiber.Cookie{
		Name:     cookieNameSession,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HTTPOnly: true,
		SameSite: "strict",
	})
	return ctx.Status(fiber.StatusOK).SendString("logged out")
}

// extractSessionToken returns the raw session token carried by the request
// cookie, or an empty string when the cookie is absent.
func (c *Config) extractSessionToken(ctx *fiber.Ctx) string {
	request, err := adaptor.ConvertRequest(ctx, false)
	if err != nil {
		logr.Errorf("[security.extractSessionToken] Unexpected error converting request: %v", err)
		return ""
	}
	sessionCookie, err := request.Cookie(cookieNameSession)
	if err != nil {
		return ""
	}
	return sessionCookie.Value
}

// ApplySecurityMiddleware applies an authentication middleware to the router passed.
// The router passed should be a sub-router in charge of handlers that require authentication.
func (c *Config) ApplySecurityMiddleware(router fiber.Router) error {
	if c.OIDC != nil {
		// We're going to use g8 for session handling
		clientProvider := g8.NewClientProvider(func(token string) *g8.Client {
			if c.sessionManager != nil && c.sessionManager.IsValid(token) {
				return g8.NewClient(token)
			}
			return nil
		})
		customTokenExtractorFunc := func(request *http.Request) string {
			sessionCookie, err := request.Cookie(cookieNameSession)
			if err != nil {
				return ""
			}
			return sessionCookie.Value
		}
		// TODO: g8: Add a way to update cookie after? would need the writer
		authorizationService := g8.NewAuthorizationService().WithClientProvider(clientProvider)
		c.gate = g8.New().WithAuthorizationService(authorizationService).WithCustomTokenExtractor(customTokenExtractorFunc)
		router.Use(adaptor.HTTPMiddleware(c.gate.Protect))
	} else if c.Basic != nil {
		var decodedBcryptHash []byte
		if len(c.Basic.PasswordBcryptHashBase64Encoded) > 0 {
			var err error
			decodedBcryptHash, err = base64.URLEncoding.DecodeString(c.Basic.PasswordBcryptHashBase64Encoded)
			if err != nil {
				return err
			}
		}
		router.Use(basicauth.New(basicauth.Config{
			Authorizer: func(username, password string) bool {
				if len(c.Basic.PasswordBcryptHashBase64Encoded) > 0 {
					if username != c.Basic.Username || bcrypt.CompareHashAndPassword(decodedBcryptHash, []byte(password)) != nil {
						return false
					}
				}
				return true
			},
			Unauthorized: func(ctx *fiber.Ctx) error {
				ctx.Set("WWW-Authenticate", "Basic")
				return ctx.Status(401).SendString("Unauthorized")
			},
		}))
	}
	return nil
}

// IsAuthenticated checks whether the user is authenticated
// If the Config does not warrant authentication, it will always return true.
func (c *Config) IsAuthenticated(ctx *fiber.Ctx) bool {
	if c.gate != nil {
		// TODO: Update g8 to support fasthttp natively? (see g8's fasthttp branch)
		request, err := adaptor.ConvertRequest(ctx, false)
		if err != nil {
			logr.Errorf("[security.IsAuthenticated] Unexpected error converting request: %v", err)
			return false
		}
		token := c.gate.ExtractTokenFromRequest(request)
		if len(token) == 0 {
			logr.Debug("[security.IsAuthenticated] No session token found in request")
			return false
		}
		isValid := c.sessionManager != nil && c.sessionManager.IsValid(token)
		if isValid {
			logr.Debug("[security.IsAuthenticated] Active session found")
		} else {
			logr.Debug("[security.IsAuthenticated] Session token expired or invalid")
		}
		return isValid
	}
	return false
}
