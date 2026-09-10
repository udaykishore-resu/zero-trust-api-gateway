package auth

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Claims represents the parsed JWT payload.
// We extend RegisteredClaims with our custom fields.
type Claims struct {
	UserID     string   `json:"sub"`
	Email      string   `json:"email"`
	Roles      []string `json:"roles"`
	TenantID   string   `json:"tenant_id"`
	DeviceHash string   `json:"dhash,omitempty"` // SHA256(device_id+user_agent) for binding
	SessionID  string   `json:"sid"`
	jwt.RegisteredClaims
}

// JWKSVerifier fetches and caches public keys from a JWKS endpoint.
// Key rotation is handled automatically: when an unknown kid is encountered,
// keys are refreshed before returning an error.
type JWKSVerifier struct {
	mu       sync.RWMutex
	keys     map[string]*rsa.PublicKey // kid → public key
	endpoint string
	client   *http.Client
	refresh  time.Duration
}

// jwksResponse is the JSON structure returned by the JWKS endpoint.
type jwksResponse struct {
	Keys []jwk `json:"keys"`
}

type jwk struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"` // RSA modulus (base64url)
	E   string `json:"e"` // RSA exponent (base64url)
}

func NewJWKSVerifier(endpoint string, refresh time.Duration) (*JWKSVerifier, error) {
	v := &JWKSVerifier{
		keys:     make(map[string]*rsa.PublicKey),
		endpoint: endpoint,
		refresh:  refresh,
		client: &http.Client{
			Timeout: 10 * time.Second,
		},
	}

	// Initial fetch — fail fast if JWKS is unreachable at startup
	if err := v.fetchKeys(context.Background()); err != nil {
		return nil, fmt.Errorf("initial JWKS fetch failed: %w", err)
	}

	// Background refresh
	go v.autoRefresh()

	return v, nil
}

// Verify parses and validates a JWT string. Returns parsed claims on success.
// This is the hot path — designed for <1ms execution with cached keys.
func (v *JWKSVerifier) Verify(tokenStr string, allowedIssuers, allowedAudiences []string) (*Claims, error) {
	claims := &Claims{}

	validationOpts := []jwt.ParserOption{
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(30 * time.Second), // clock skew tolerance
	}
	if len(allowedAudiences) > 0 {
		validationOpts = append(validationOpts, jwt.WithAudience(allowedAudiences[0]))
	}

	token, err := jwt.ParseWithClaims(tokenStr, claims, v.keyFunc, validationOpts...)
	if err != nil || !token.Valid {
		return nil, fmt.Errorf("invalid token: %w", err)
	}

	// jwt v5 only supports a single expected issuer via jwt.WithIssuer, so
	// validate against the allow-list manually after signature verification.
	if len(allowedIssuers) > 0 {
		issuerOK := false
		for _, iss := range allowedIssuers {
			if claims.Issuer == iss {
				issuerOK = true
				break
			}
		}
		if !issuerOK {
			return nil, fmt.Errorf("invalid token: %w", jwt.ErrTokenInvalidIssuer)
		}
	}

	return claims, nil
}

// keyFunc is called by jwt.ParseWithClaims to look up the signing key by kid.
func (v *JWKSVerifier) keyFunc(token *jwt.Token) (interface{}, error) {
	// Only allow RS256 / ES256 — never HS256 (shared secret, not suitable for gateway)
	switch token.Method.(type) {
	case *jwt.SigningMethodRSA, *jwt.SigningMethodECDSA:
		// ok
	default:
		return nil, fmt.Errorf("signing method %q not allowed", token.Header["alg"])
	}

	kid, _ := token.Header["kid"].(string)
	if kid == "" {
		return nil, fmt.Errorf("missing kid header")
	}

	v.mu.RLock()
	key, ok := v.keys[kid]
	v.mu.RUnlock()

	if !ok {
		// Unknown kid — could be a new key after rotation. Force refresh once.
		if err := v.fetchKeys(context.Background()); err != nil {
			return nil, fmt.Errorf("key refresh failed: %w", err)
		}
		v.mu.RLock()
		key, ok = v.keys[kid]
		v.mu.RUnlock()
		if !ok {
			return nil, fmt.Errorf("key not found after refresh: kid=%s", kid)
		}
	}

	return key, nil
}

func (v *JWKSVerifier) fetchKeys(ctx context.Context) error {
	req, _ := http.NewRequestWithContext(ctx, "GET", v.endpoint, nil)
	resp, err := v.client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch JWKS: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("JWKS endpoint returned %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return fmt.Errorf("read JWKS body: %w", err)
	}

	var jwksResp jwksResponse
	if err := json.Unmarshal(body, &jwksResp); err != nil {
		return fmt.Errorf("unmarshal JWKS: %w", err)
	}

	newKeys := make(map[string]*rsa.PublicKey, len(jwksResp.Keys))
	for _, k := range jwksResp.Keys {
		if k.Kty != "RSA" || k.Use != "sig" {
			continue
		}
		pubKey, err := parseRSAPublicKey(k.N, k.E)
		if err != nil {
			return fmt.Errorf("parse key %s: %w", k.Kid, err)
		}
		newKeys[k.Kid] = pubKey
	}

	v.mu.Lock()
	v.keys = newKeys
	v.mu.Unlock()

	return nil
}

func (v *JWKSVerifier) autoRefresh() {
	ticker := time.NewTicker(v.refresh)
	defer ticker.Stop()
	for range ticker.C {
		// Non-fatal: log error but keep using cached keys
		_ = v.fetchKeys(context.Background())
	}
}

// Healthy returns true if we have at least one key cached.
func (v *JWKSVerifier) Healthy() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return len(v.keys) > 0
}

// parseRSAPublicKey reconstructs an *rsa.PublicKey from base64url-encoded N and E.
func parseRSAPublicKey(nStr, eStr string) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(nStr)
	if err != nil {
		return nil, fmt.Errorf("decode N: %w", err)
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(eStr)
	if err != nil {
		return nil, fmt.Errorf("decode E: %w", err)
	}

	n := new(big.Int).SetBytes(nBytes)
	eInt := new(big.Int).SetBytes(eBytes)

	return &rsa.PublicKey{N: n, E: int(eInt.Int64())}, nil
}
