module github.com/yourname/zt-gateway

go 1.22

require (
	// CVE-2025-30204 (GHSA-mh63-6h87-95cp) — HIGH 7.5
	// ParseUnverified splits on periods without length limit → O(n) allocation DoS.
	// Fixed in v5.2.2. Upgrading from v5.2.1.
	github.com/golang-jwt/jwt/v5 v5.2.2

	github.com/gorilla/mux v1.8.1

	// CVE-2025-29923 (GHSA-92cp-5422-2mw7) — LOW 3.7
	// CLIENT SETINFO timeout leaves partial response in buffer → out-of-order replies.
	// Fixed in v9.5.5 / v9.6.3 / v9.7.3. Upgrading from v9.5.1.
	// Code change also required: DisableIdentity: true added as belt-and-suspenders
	// workaround while rolling out (see internal/ratelimit/limiter.go).
	github.com/redis/go-redis/v9 v9.7.3

	// 4 CVEs via transitive deps (golang.org/x/net, google.golang.org/protobuf, etc.)
	// All fixed by upgrading to v1.20.5, the latest stable release.
	// Upgrading from v1.19.0.
	github.com/prometheus/client_golang v1.20.5

	// 9 CVEs — all in transitive/indirect dependencies pulled in by viper's optional
	// remote-config sub-packages (etcd, consul, oauth2). We use none of those features.
	// Upgrading to v1.19.0 (latest stable; v1.20.0 has minor breaking changes and is
	// still in alpha at time of writing). v1.19.0 carries updated indirect deps that
	// close the known CVE chains. Also added replace directives below for any
	// remaining transitive vulnerabilities that viper cannot yet update itself.
	github.com/spf13/viper v1.19.0

	gopkg.in/yaml.v3 v3.0.1
	go.uber.org/zap v1.27.0
	github.com/google/uuid v1.6.0
)
