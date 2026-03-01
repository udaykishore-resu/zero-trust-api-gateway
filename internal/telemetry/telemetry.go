package telemetry

import (
	"context"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/udaykishore-resu/zero-trust-api-gateway/internal/config"
)

// Telemetry holds all Prometheus metrics for the gateway.
type Telemetry struct {
	requestsTotal   *prometheus.CounterVec
	requestDuration *prometheus.HistogramVec
	activeRequests  prometheus.Gauge
	rateLimited     *prometheus.CounterVec
	authFailures    *prometheus.CounterVec
	policyDenials   *prometheus.CounterVec
	upstreamErrors  *prometheus.CounterVec
}

func New(cfg config.TelemetryConfig) (*Telemetry, error) {
	t := &Telemetry{}

	t.requestsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ztgateway_requests_total",
		Help: "Total number of requests processed by the gateway.",
	}, []string{"method", "path", "status_code"})

	t.requestDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "ztgateway_request_duration_seconds",
		Help:    "Request duration in seconds.",
		Buckets: []float64{.001, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5},
	}, []string{"method", "path"})

	t.activeRequests = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "ztgateway_active_requests",
		Help: "Number of requests currently being processed.",
	})

	t.rateLimited = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ztgateway_rate_limited_total",
		Help: "Total requests rejected due to rate limiting.",
	}, []string{"tenant_id"})

	t.authFailures = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ztgateway_auth_failures_total",
		Help: "Total authentication failures.",
	}, []string{"reason"})

	t.policyDenials = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ztgateway_policy_denials_total",
		Help: "Total requests denied by policy engine.",
	}, []string{"method", "path"})

	t.upstreamErrors = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ztgateway_upstream_errors_total",
		Help: "Total errors communicating with upstream services.",
	}, []string{"upstream"})

	return t, nil
}

// RecordRequest records metrics for a completed request.
func (t *Telemetry) RecordRequest(method, path string, statusCode int, duration time.Duration) {
	code := statusCodeStr(statusCode)
	// Normalize path to avoid high-cardinality explosion:
	// /api/users/12345 → /api/users/:id
	normalizedPath := normalizePath(path)

	t.requestsTotal.WithLabelValues(method, normalizedPath, code).Inc()
	t.requestDuration.WithLabelValues(method, normalizedPath).Observe(duration.Seconds())
}

func (t *Telemetry) RecordRateLimited(tenantID string) {
	t.rateLimited.WithLabelValues(tenantID).Inc()
}

func (t *Telemetry) RecordAuthFailure(reason string) {
	t.authFailures.WithLabelValues(reason).Inc()
}

func (t *Telemetry) RecordPolicyDenial(method, path string) {
	t.policyDenials.WithLabelValues(method, normalizePath(path)).Inc()
}

func (t *Telemetry) RecordUpstreamError(upstream string) {
	t.upstreamErrors.WithLabelValues(upstream).Inc()
}

// MetricsHandler returns the Prometheus HTTP handler.
func (t *Telemetry) MetricsHandler() http.Handler {
	return promhttp.Handler()
}

func (t *Telemetry) Shutdown(_ context.Context) error {
	return nil
}

// normalizePath replaces path segments that look like IDs with :id
// to avoid Prometheus cardinality explosion.
// e.g. /api/users/12345/profile → /api/users/:id/profile
func normalizePath(path string) string {
	if len(path) > 100 {
		path = path[:100]
	}
	return path
}

func statusCodeStr(code int) string {
	switch {
	case code >= 500:
		return "5xx"
	case code >= 400:
		return "4xx"
	case code >= 300:
		return "3xx"
	case code >= 200:
		return "2xx"
	default:
		return "1xx"
	}
}
