package health

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/udaykishore-resu/zero-trust-api-gateway/internal/auth"
	"github.com/udaykishore-resu/zero-trust-api-gateway/internal/ratelimit"
)

// Checker implements liveness and readiness probes for Kubernetes.
//
// Liveness  (/healthz): Is the process alive? Returns 200 always (if process is running).
// Readiness (/readyz):  Is the gateway ready to serve traffic?
//
//	Returns 200 only when Redis and JWKS are healthy.
type Checker struct {
	limiter   *ratelimit.Limiter
	jwks      *auth.JWKSVerifier
	startedAt time.Time
}

type healthResponse struct {
	Status    string            `json:"status"`
	Timestamp string            `json:"timestamp"`
	Uptime    string            `json:"uptime"`
	Checks    map[string]string `json:"checks"`
}

func NewChecker(rl *ratelimit.Limiter, jwks *auth.JWKSVerifier) *Checker {
	return &Checker{
		limiter:   rl,
		jwks:      jwks,
		startedAt: time.Now(),
	}
}

// LivenessHandler returns 200 as long as the Go process is alive.
// Kubernetes uses this to decide whether to restart the container.
func (c *Checker) LivenessHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, healthResponse{
			Status:    "ok",
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Uptime:    time.Since(c.startedAt).Round(time.Second).String(),
		})
	})
}

// ReadinessHandler checks that all dependencies are healthy.
// Kubernetes stops routing traffic here when this returns non-200.
func (c *Checker) ReadinessHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checks := map[string]string{}
		allOK := true

		// Check Redis
		if c.limiter.Healthy() {
			checks["redis"] = "ok"
		} else {
			checks["redis"] = "unhealthy"
			allOK = false
		}

		// Check JWKS (have keys cached)
		if c.jwks.Healthy() {
			checks["jwks"] = "ok"
		} else {
			checks["jwks"] = "unhealthy — no keys cached"
			allOK = false
		}

		status := "ok"
		code := http.StatusOK
		if !allOK {
			status = "degraded"
			code = http.StatusServiceUnavailable
		}

		writeJSON(w, code, healthResponse{
			Status:    status,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Uptime:    time.Since(c.startedAt).Round(time.Second).String(),
			Checks:    checks,
		})
	})
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
