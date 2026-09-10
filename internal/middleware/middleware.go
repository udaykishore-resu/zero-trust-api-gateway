package middleware

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/udaykishore-resu/zero-trust-api-gateway/internal/audit"
	"github.com/udaykishore-resu/zero-trust-api-gateway/internal/auth"
	"github.com/udaykishore-resu/zero-trust-api-gateway/internal/config"
	"github.com/udaykishore-resu/zero-trust-api-gateway/internal/policy"
	"github.com/udaykishore-resu/zero-trust-api-gateway/internal/ratelimit"
	"github.com/udaykishore-resu/zero-trust-api-gateway/internal/telemetry"

	"go.uber.org/zap"
)

// Context keys — unexported to avoid collisions.
type contextKey string

const (
	ctxRequestID contextKey = "request_id"
	ctxClaims    contextKey = "claims"
	ctxStartTime contextKey = "start_time"
	ctxUpstream  contextKey = "upstream"
)

// GetRequestID retrieves the request ID from context.
func GetRequestID(ctx context.Context) string {
	if v, ok := ctx.Value(ctxRequestID).(string); ok {
		return v
	}
	return ""
}

// GetClaims retrieves JWT claims from context (set by Authenticate middleware).
func GetClaims(ctx context.Context) *auth.Claims {
	if v, ok := ctx.Value(ctxClaims).(*auth.Claims); ok {
		return v
	}
	return nil
}

// Chain composes middleware in order: first middleware = outermost wrapper.
func Chain(middlewares ...func(http.Handler) http.Handler) func(http.Handler) http.Handler {
	return func(final http.Handler) http.Handler {
		for i := len(middlewares) - 1; i >= 0; i-- {
			final = middlewares[i](final)
		}
		return final
	}
}

// ── Middleware implementations ─────────────────────────────────────────────────

// RequestID injects a unique request ID into every request context and response header.
func RequestID() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Accept upstream-provided ID (load balancer, API gateway) or generate one
			reqID := r.Header.Get("X-Request-ID")
			if reqID == "" {
				reqID = uuid.New().String()
			}
			ctx := context.WithValue(r.Context(), ctxRequestID, reqID)
			ctx = context.WithValue(ctx, ctxStartTime, time.Now())
			w.Header().Set("X-Request-ID", reqID)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequestLogger logs every request with structured fields and emits metrics.
func RequestLogger(log *zap.Logger, tel *telemetry.Telemetry) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			wrapped := newResponseWriter(w)

			next.ServeHTTP(wrapped, r)

			duration := time.Since(start)
			reqID := GetRequestID(r.Context())
			claims := GetClaims(r.Context())
			userID := ""
			if claims != nil {
				userID = claims.UserID
			}

			log.Info("request",
				zap.String("request_id", reqID),
				zap.String("method", r.Method),
				zap.String("path", r.URL.Path),
				zap.Int("status", wrapped.status),
				zap.Duration("latency", duration),
				zap.String("client_ip", auth.ClientIP(r)),
				zap.String("user_id", userID),
			)

			tel.RecordRequest(r.Method, r.URL.Path, wrapped.status, duration)
		})
	}
}

// Authenticate validates the JWT in the Authorization header.
// Populates the request context with parsed claims on success.
// Returns 401 on missing/invalid token; skips paths in SkipAuthPaths.
func Authenticate(verifier *auth.JWKSVerifier, cfg config.AuthConfig) func(http.Handler) http.Handler {
	skipPaths := make(map[string]bool, len(cfg.SkipAuthPaths))
	for _, p := range cfg.SkipAuthPaths {
		skipPaths[p] = true
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Skip auth for configured paths (health checks, metrics)
			if skipPaths[r.URL.Path] {
				next.ServeHTTP(w, r)
				return
			}

			tokenStr, err := auth.ExtractBearerToken(r)
			if err != nil {
				writeError(w, http.StatusUnauthorized, "authentication required", err.Error())
				return
			}

			claims, err := verifier.Verify(tokenStr, cfg.AllowedIssuers, cfg.AllowedAudiences)
			if err != nil {
				writeError(w, http.StatusUnauthorized, "invalid token", err.Error())
				return
			}

			// Inject claims into context for downstream middleware
			ctx := context.WithValue(r.Context(), ctxClaims, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// DeviceBinding verifies that the request comes from the same device that
// originally authenticated (detected via device fingerprint in JWT claim).
// When enabled, this prevents stolen tokens from being used from other devices.
func DeviceBinding(required bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !required {
				next.ServeHTTP(w, r)
				return
			}

			claims := GetClaims(r.Context())
			if claims == nil {
				// No claims = unauthenticated path, skip
				next.ServeHTTP(w, r)
				return
			}

			if claims.DeviceHash == "" {
				// Token doesn't include device hash — skip binding check
				next.ServeHTTP(w, r)
				return
			}

			currentFingerprint := auth.DeviceFingerprint(r)
			if currentFingerprint != claims.DeviceHash {
				writeError(w, http.StatusForbidden, "device mismatch",
					"token was issued to a different device")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// Authorize checks the RBAC policy for the authenticated user's roles.
// Must run after Authenticate (needs claims in context).
func Authorize(pe *policy.Engine) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims := GetClaims(r.Context())
			if claims == nil {
				// Unauthenticated requests reach here only if path is public.
				// Check if policy allows it.
				dec := pe.Allow(r.Method, r.URL.Path, nil)
				if !dec.Allowed {
					writeError(w, http.StatusUnauthorized, "authentication required", dec.Reason)
					return
				}
				next.ServeHTTP(w, r)
				return
			}

			dec := pe.Allow(r.Method, r.URL.Path, claims.Roles)
			if !dec.Allowed {
				writeError(w, http.StatusForbidden, "access denied", dec.Reason)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RateLimit enforces per-tenant-per-user request rate limits.
// Returns 429 with Retry-After header when limit is exceeded.
func RateLimit(rl *ratelimit.Limiter, cfg config.RateLimitConfig) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims := GetClaims(r.Context())
			tenantID, clientID := "", auth.ClientIP(r)
			if claims != nil {
				tenantID = claims.TenantID
				clientID = claims.UserID
			}

			result, err := rl.Check(r.Context(), tenantID, clientID)
			if err != nil {
				// Rate limiter error — fail open
				next.ServeHTTP(w, r)
				return
			}

			// Always set rate limit headers
			w.Header().Set("X-RateLimit-Limit", strconv.Itoa(result.Limit))
			w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(result.Remaining))

			if !result.Allowed {
				if !result.ResetAt.IsZero() {
					w.Header().Set("Retry-After",
						strconv.Itoa(int(time.Until(result.ResetAt).Seconds())+1))
				}
				writeError(w, http.StatusTooManyRequests, "rate limit exceeded",
					"please reduce request frequency")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// AuditLog records every proxied request to the audit log.
// Must run last in the chain (wraps the proxy handler) to capture status code.
func AuditLog(al *audit.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			wrapped := newResponseWriter(w)

			next.ServeHTTP(wrapped, r)

			claims := GetClaims(r.Context())
			reqID := GetRequestID(r.Context())
			upstream, _ := r.Context().Value(ctxUpstream).(string)

			userID, email, tenantID, deviceHash := "", "", "", ""
			var roles []string
			if claims != nil {
				userID = claims.UserID
				email = claims.Email
				tenantID = claims.TenantID
				deviceHash = claims.DeviceHash
				roles = claims.Roles
			}

			decision := "allow"
			if wrapped.status == http.StatusForbidden || wrapped.status == http.StatusUnauthorized {
				decision = "deny"
			}

			al.EnqueueRequest(r, reqID, userID, email, tenantID, roles,
				wrapped.status, time.Since(start),
				decision, "", "", upstream, deviceHash)
		})
	}
}

// ── Helpers ───────────────────────────────────────────────────────────────────

type responseWriter struct {
	http.ResponseWriter
	status int
}

func newResponseWriter(w http.ResponseWriter) *responseWriter {
	return &responseWriter{ResponseWriter: w, status: http.StatusOK}
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.status = code
	rw.ResponseWriter.WriteHeader(code)
}

func writeError(w http.ResponseWriter, code int, errMsg, detail string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	data := `{"error":"` + errMsg + `","message":"` + escapeJSON(detail) + `"}`
	_, _ = w.Write([]byte(data))
}

func escapeJSON(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}
