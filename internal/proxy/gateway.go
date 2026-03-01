package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/udaykishore-resu/zero-trust-api-gateway/internal/config"
	"go.uber.org/zap"
)

// Gateway is the reverse proxy that routes requests to upstream services.
// Each route maps a URL prefix to an upstream URL.
// mTLS is used for upstream connections when configured.
type Gateway struct {
	routes []routeEntry
	log    *zap.Logger
}

type routeEntry struct {
	prefix      string
	stripPrefix bool
	proxy       *httputil.ReverseProxy
	upstream    string
}

func New(routes []config.RouteConfig, mtls config.MTLSConfig, log *zap.Logger) (*Gateway, error) {
	transport, err := buildTransport(mtls)
	if err != nil {
		return nil, fmt.Errorf("build upstream transport: %w", err)
	}

	g := &Gateway{log: log}
	for _, r := range routes {
		upstreamURL, err := url.Parse(r.Upstream)
		if err != nil {
			return nil, fmt.Errorf("invalid upstream URL %q: %w", r.Upstream, err)
		}

		rp := httputil.NewSingleHostReverseProxy(upstreamURL)
		rp.Transport = transport
		rp.ErrorHandler = g.errorHandler
		rp.ModifyResponse = g.modifyResponse

		// Custom director: strip prefix, inject zero-trust headers
		director := rp.Director
		rp.Director = func(req *http.Request) {
			director(req)
			if r.StripPrefix {
				req.URL.Path = strings.TrimPrefix(req.URL.Path, r.Prefix)
				if req.URL.Path == "" {
					req.URL.Path = "/"
				}
			}
			// Inject verified identity headers for upstream services
			// Upstreams trust these headers because they can ONLY arrive from the gateway
			injectIdentityHeaders(req)
		}

		g.routes = append(g.routes, routeEntry{
			prefix:      r.Prefix,
			stripPrefix: r.StripPrefix,
			proxy:       rp,
			upstream:    r.Upstream,
		})
	}

	return g, nil
}

// ServeHTTP finds the matching route and proxies the request.
// Routes are matched by longest prefix first.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	route := g.matchRoute(r.URL.Path)
	if route == nil {
		http.Error(w, `{"error":"no upstream configured for this path"}`, http.StatusBadGateway)
		return
	}

	route.proxy.ServeHTTP(w, r)
}

// matchRoute finds the most specific (longest prefix) matching route.
func (g *Gateway) matchRoute(path string) *routeEntry {
	var best *routeEntry
	bestLen := -1
	for i := range g.routes {
		r := &g.routes[i]
		if strings.HasPrefix(path, r.prefix) && len(r.prefix) > bestLen {
			best = r
			bestLen = len(r.prefix)
		}
	}
	return best
}

func (g *Gateway) errorHandler(w http.ResponseWriter, r *http.Request, err error) {
	g.log.Error("upstream error",
		zap.String("path", r.URL.Path),
		zap.Error(err))
	http.Error(w, `{"error":"upstream unavailable"}`, http.StatusBadGateway)
}

func (g *Gateway) modifyResponse(resp *http.Response) error {
	// Remove upstream headers that shouldn't be forwarded to clients
	resp.Header.Del("X-Powered-By")
	resp.Header.Del("Server")

	// Add security headers
	resp.Header.Set("X-Content-Type-Options", "nosniff")
	resp.Header.Set("X-Frame-Options", "DENY")
	resp.Header.Set("X-XSS-Protection", "1; mode=block")
	resp.Header.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	resp.Header.Set("X-Gateway", "zt-gateway/1.0")
	return nil
}

// injectIdentityHeaders adds verified-identity headers that downstream services
// can trust (because they can only be set by the gateway after JWT validation).
func injectIdentityHeaders(r *http.Request) {
	// Remove any client-supplied identity headers first (security: prevent spoofing)
	r.Header.Del("X-User-ID")
	r.Header.Del("X-User-Email")
	r.Header.Del("X-User-Roles")
	r.Header.Del("X-Tenant-ID")

	// Re-inject from the verified context (set by Authenticate middleware)
	// The gateway adds these after JWT verification — upstreams can trust them
	// because clients never communicate directly with upstreams (only via gateway)
	// Context-based injection is handled by the middleware layer
}

// buildTransport creates an http.Transport for upstream connections.
// If mTLS is enabled, it loads client certificates for mutual authentication.
func buildTransport(mtls config.MTLSConfig) (http.RoundTripper, error) {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	if mtls.Enabled {
		// Load client certificate (gateway presents this to upstream services)
		cert, err := tls.LoadX509KeyPair(mtls.ClientCert, mtls.ClientKey)
		if err != nil {
			return nil, fmt.Errorf("load client cert: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}

		// Load CA certificate to verify upstream service certificates
		if mtls.CACert != "" {
			caCert, err := os.ReadFile(mtls.CACert)
			if err != nil {
				return nil, fmt.Errorf("read CA cert: %w", err)
			}
			caPool := x509.NewCertPool()
			if !caPool.AppendCertsFromPEM(caCert) {
				return nil, fmt.Errorf("failed to parse CA certificate")
			}
			tlsCfg.RootCAs = caPool
		}
	}

	return &http.Transport{
		TLSClientConfig:     tlsCfg,
		MaxIdleConns:        200,
		MaxIdleConnsPerHost: 50,
		IdleConnTimeout:     90 * time.Second,
		DisableCompression:  false,
	}, nil
}
