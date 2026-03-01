package auth

import (
	"crypto/sha256"
	"fmt"
	"net"
	"net/http"
	"strings"
)

// DeviceFingerprint computes a deterministic hash of device-identifying headers.
// This is included as the "dhash" claim in the JWT at login time and
// re-verified on every subsequent request to detect token theft.
//
// We hash: User-Agent + X-Device-ID (if present) + Accept-Language.
// We deliberately exclude IP — users can change networks (mobile, VPN) legitimately.
func DeviceFingerprint(r *http.Request) string {
	ua := r.Header.Get("User-Agent")
	deviceID := r.Header.Get("X-Device-ID") // set by mobile apps / managed endpoints
	lang := r.Header.Get("Accept-Language")

	raw := fmt.Sprintf("%s|%s|%s", ua, deviceID, lang)
	h := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("%x", h[:16]) // 32-char hex (first 16 bytes is sufficient)
}

// ExtractBearerToken pulls the JWT from the Authorization header.
// Supports: "Bearer <token>" format only (not Basic, not Digest).
func ExtractBearerToken(r *http.Request) (string, error) {
	header := r.Header.Get("Authorization")
	if header == "" {
		return "", fmt.Errorf("missing Authorization header")
	}
	if len(header) < 8 || header[:7] != "Bearer " {
		return "", fmt.Errorf("invalid Authorization format, expected 'Bearer <token>'")
	}
	token := header[7:]
	if token == "" {
		return "", fmt.Errorf("empty bearer token")
	}
	return token, nil
}

// ClientIP extracts the real client IP, respecting X-Forwarded-For if set
// by a trusted upstream (load balancer / CDN). Falls back to RemoteAddr.
func ClientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		for _, part := range strings.Split(xff, ",") {
			ipStr := strings.TrimSpace(part)
			if ip := net.ParseIP(ipStr); ip != nil && !ip.IsLoopback() && !ip.IsPrivate() {
				return ip.String()
			}
		}
	}
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

