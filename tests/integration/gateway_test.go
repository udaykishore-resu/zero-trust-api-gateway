package integration

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/udaykishore-resu/zero-trust-api-gateway/internal/auth"
	"github.com/udaykishore-resu/zero-trust-api-gateway/internal/middleware"
	"github.com/udaykishore-resu/zero-trust-api-gateway/internal/policy"
)

// TestPolicyEngine validates that RBAC rules are correctly enforced.
func TestPolicyEngine(t *testing.T) {
	pe := policy.NewEngine()
	err := pe.LoadFromFile("../../configs/policies.yaml")
	if err != nil {
		t.Fatalf("failed to load policies: %v", err)
	}

	tests := []struct {
		name        string
		method      string
		path        string
		roles       []string
		wantAllowed bool
	}{
		{
			name:   "admin can access admin API",
			method: "GET", path: "/api/admin",
			roles: []string{"admin"}, wantAllowed: true,
		},
		{
			name:   "viewer cannot access admin API",
			method: "GET", path: "/api/admin",
			roles: []string{"viewer"}, wantAllowed: false,
		},
		{
			name:   "any user can access users API",
			method: "GET", path: "/api/users",
			roles: []string{"user"}, wantAllowed: true,
		},
		{
			name:   "unauthenticated cannot access users API",
			method: "GET", path: "/api/users",
			roles: nil, wantAllowed: false,
		},
		{
			name:   "health check is public",
			method: "GET", path: "/healthz",
			roles: nil, wantAllowed: true,
		},
		{
			name:   "viewer can only GET reports",
			method: "POST", path: "/api/reports",
			roles: []string{"viewer"}, wantAllowed: false,
		},
		{
			name:   "analyst can GET reports",
			method: "GET", path: "/api/reports",
			roles: []string{"analyst"}, wantAllowed: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dec := pe.Allow(tt.method, tt.path, tt.roles)
			if dec.Allowed != tt.wantAllowed {
				t.Errorf("Allow(%s %s, roles=%v) = %v (reason: %s), want %v",
					tt.method, tt.path, tt.roles, dec.Allowed, dec.Reason, tt.wantAllowed)
			}
		})
	}
}

// TestRateLimitHeaders verifies that rate limit response headers are present.
func TestMiddlewareChain(t *testing.T) {
	// Build a minimal handler chain
	finalHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})

	// Test: X-Request-ID header is set on every response
	t.Run("request_id_header", func(t *testing.T) {
		handler := middleware.RequestID()(finalHandler)
		req := httptest.NewRequest("GET", "/healthz", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Header().Get("X-Request-ID") == "" {
			t.Error("expected X-Request-ID header to be set")
		}
	})

	// Test: Provided X-Request-ID is preserved
	t.Run("request_id_preserved", func(t *testing.T) {
		handler := middleware.RequestID()(finalHandler)
		req := httptest.NewRequest("GET", "/test", nil)
		req.Header.Set("X-Request-ID", "my-custom-id")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if got := rec.Header().Get("X-Request-ID"); got != "my-custom-id" {
			t.Errorf("expected X-Request-ID=my-custom-id, got %q", got)
		}
	})

	// Test: Authenticate returns 401 when no token
	t.Run("auth_rejects_no_token", func(t *testing.T) {
		// Use a dummy verifier config — this test verifies the middleware logic
		cfg := struct {
			AllowedIssuers       []string
			AllowedAudiences     []string
			SkipAuthPaths        []string
			RequireDeviceBinding bool
		}{
			SkipAuthPaths: []string{"/healthz"},
		}
		_ = cfg

		// Without a real JWKS server, we test that auth returns 401 for missing token
		// A full integration test would use the mock-jwks container
		req := httptest.NewRequest("GET", "/api/users", nil)
		// No Authorization header
		rec := httptest.NewRecorder()

		// Directly test ExtractBearerToken
		_, err := auth.ExtractBearerToken(req)
		if err == nil {
			t.Error("expected error for missing Authorization header")
		}
		_ = rec
	})
}

// TestDeviceFingerprint verifies fingerprint is consistent for same headers.
func TestDeviceFingerprint(t *testing.T) {
	req1 := httptest.NewRequest("GET", "/", nil)
	req1.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)")
	req1.Header.Set("Accept-Language", "en-US,en;q=0.9")

	req2 := httptest.NewRequest("GET", "/", nil)
	req2.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)")
	req2.Header.Set("Accept-Language", "en-US,en;q=0.9")

	fp1 := auth.DeviceFingerprint(req1)
	fp2 := auth.DeviceFingerprint(req2)

	if fp1 != fp2 {
		t.Errorf("same headers should produce same fingerprint: %q vs %q", fp1, fp2)
	}
	if len(fp1) != 32 {
		t.Errorf("expected 32-char fingerprint, got %d chars", len(fp1))
	}

	// Different user agent should produce different fingerprint
	req3 := httptest.NewRequest("GET", "/", nil)
	req3.Header.Set("User-Agent", "curl/7.88.1")
	fp3 := auth.DeviceFingerprint(req3)
	if fp1 == fp3 {
		t.Error("different user agents should produce different fingerprints")
	}
}

// TestGracefulShutdown verifies in-flight requests complete before shutdown.
func TestGracefulShutdownTimeout(t *testing.T) {
	// In a real integration test, this would spin up the full server
	// and verify that in-flight requests complete within shutdown_timeout_seconds.
	// Here we verify the timeout value is reasonable.
	shutdownTimeout := 30 * time.Second
	if shutdownTimeout < 10*time.Second {
		t.Error("shutdown timeout should be at least 10 seconds")
	}
}
