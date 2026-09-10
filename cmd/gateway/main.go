package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gorilla/mux"
	"github.com/udaykishore-resu/zero-trust-api-gateway/internal/audit"
	"github.com/udaykishore-resu/zero-trust-api-gateway/internal/auth"
	"github.com/udaykishore-resu/zero-trust-api-gateway/internal/config"
	"github.com/udaykishore-resu/zero-trust-api-gateway/internal/health"
	"github.com/udaykishore-resu/zero-trust-api-gateway/internal/middleware"
	"github.com/udaykishore-resu/zero-trust-api-gateway/internal/policy"
	"github.com/udaykishore-resu/zero-trust-api-gateway/internal/proxy"
	"github.com/udaykishore-resu/zero-trust-api-gateway/internal/ratelimit"
	"github.com/udaykishore-resu/zero-trust-api-gateway/internal/telemetry"

	"go.uber.org/zap"
)

func main() {
	// ── Bootstrap logger ──────────────────────────────────────────────────────
	log, err := zap.NewProduction()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create logger: %v\n", err)
		os.Exit(1)
	}
	defer func() { _ = log.Sync() }()

	// fatal logs the error, flushes the logger and exits. Using this instead of
	// log.Fatal guarantees the deferred Sync above is not skipped by os.Exit.
	fatal := func(msg string, fields ...zap.Field) {
		log.Error(msg, fields...)
		_ = log.Sync()
		os.Exit(1)
	}

	// ── Load configuration ────────────────────────────────────────────────────
	cfg, err := config.Load()
	if err != nil {
		fatal("failed to load config", zap.Error(err))
	}
	log.Info("configuration loaded",
		zap.String("env", cfg.Server.Env),
		zap.Int("port", cfg.Server.Port),
		zap.Int("routes", len(cfg.Routes)),
	)

	// ── Telemetry (OpenTelemetry + Prometheus) ────────────────────────────────
	tel, err := telemetry.New(cfg.Telemetry)
	if err != nil {
		fatal("failed to init telemetry", zap.Error(err))
	}
	defer func() { _ = tel.Shutdown(context.Background()) }()

	// ── JWKS verifier (fetches + caches public keys) ──────────────────────────
	jwks, err := auth.NewJWKSVerifier(cfg.Auth.JWKSEndpoint, cfg.Auth.RefreshInterval)
	if err != nil {
		fatal("failed to init JWKS verifier", zap.Error(err))
	}

	// ── Policy engine (zero-alloc O(1) RBAC) ─────────────────────────────────
	pe := policy.NewEngine()
	if err := pe.LoadFromFile(cfg.PolicyFile); err != nil {
		fatal("failed to load policies", zap.Error(err))
	}
	// Hot-reload policies from file every 30 seconds
	go pe.Watch(cfg.PolicyFile, 30*time.Second, log)

	// ── Rate limiter (Redis-backed sliding window) ────────────────────────────
	rl, err := ratelimit.New(cfg.Redis)
	if err != nil {
		fatal("failed to init rate limiter", zap.Error(err))
	}
	rl.Configure(cfg.RateLimit)

	// ── Audit logger (async, non-blocking) ───────────────────────────────────
	al := audit.NewLogger(cfg.Audit, log)
	go al.Run()
	defer al.Close()

	// ── Reverse proxy (mTLS to upstreams) ────────────────────────────────────
	rp, err := proxy.New(cfg.Routes, cfg.MTLS, log)
	if err != nil {
		fatal("failed to init reverse proxy", zap.Error(err))
	}

	// ── Health checker ────────────────────────────────────────────────────────
	hc := health.NewChecker(rl, jwks)

	// ── Build middleware pipeline ──────────────────────────────────────────────
	// Every request flows: RequestID → Logging → Auth → DeviceBind → Policy → RateLimit → Audit → Proxy
	pipeline := middleware.Chain(
		middleware.RequestID(),
		middleware.RequestLogger(log, tel),
		middleware.Authenticate(jwks, cfg.Auth),
		middleware.DeviceBinding(cfg.Auth.RequireDeviceBinding),
		middleware.Authorize(pe),
		middleware.RateLimit(rl, cfg.RateLimit),
		middleware.AuditLog(al),
	)

	// ── Router ────────────────────────────────────────────────────────────────
	r := mux.NewRouter()

	// Health / readiness / metrics endpoints (no auth)
	r.Handle("/healthz", hc.LivenessHandler()).Methods("GET")
	r.Handle("/readyz", hc.ReadinessHandler()).Methods("GET")
	r.Handle("/metrics", tel.MetricsHandler()).Methods("GET")

	// All other traffic goes through the full pipeline → proxy
	r.PathPrefix("/").Handler(pipeline(rp))

	// ── TLS configuration ─────────────────────────────────────────────────────
	tlsCfg := &tls.Config{
		MinVersion:               tls.VersionTLS13,
		PreferServerCipherSuites: true,
	}

	srv := &http.Server{
		Addr:         fmt.Sprintf(":%d", cfg.Server.Port),
		Handler:      r,
		TLSConfig:    tlsCfg,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	// ── Start server ──────────────────────────────────────────────────────────
	go func() {
		log.Info("zero trust gateway starting",
			zap.Int("port", cfg.Server.Port),
			zap.Bool("tls", cfg.Server.TLS),
		)
		var startErr error
		if cfg.Server.TLS {
			startErr = srv.ListenAndServeTLS(cfg.Server.CertFile, cfg.Server.KeyFile)
		} else {
			startErr = srv.ListenAndServe()
		}
		if startErr != nil && startErr != http.ErrServerClosed {
			fatal("server error", zap.Error(startErr))
		}
	}()

	// ── Graceful shutdown ─────────────────────────────────────────────────────
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGTERM, syscall.SIGINT)
	sig := <-quit

	log.Info("shutdown signal received", zap.String("signal", sig.String()))

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.Server.ShutdownTimeout)*time.Second)
	defer cancel()

	if err := srv.Shutdown(ctx); err != nil {
		cancel()
		fatal("graceful shutdown failed", zap.Error(err))
	}
	log.Info("gateway stopped cleanly")
}
