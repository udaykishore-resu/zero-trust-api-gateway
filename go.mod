module github.com/udaykishore-resu/zero-trust-api-gateway

go 1.23.0

// Pin a patched toolchain: govulncheck in CI fails on reachable stdlib CVEs
// present in older Go releases.
toolchain go1.26.8

require (
	// CVE-2025-30204 (GHSA-mh63-6h87-95cp) — HIGH 7.5
	// ParseUnverified splits on periods without length limit → O(n) allocation DoS.
	// Fixed in v5.2.2. Upgrading from v5.2.1.
	github.com/golang-jwt/jwt/v5 v5.3.1
	github.com/google/uuid v1.6.0
	github.com/gorilla/mux v1.8.1

	// 4 CVEs via transitive deps (golang.org/x/net, google.golang.org/protobuf, etc.)
	// All fixed by upgrading to v1.20.5, the latest stable release.
	// Upgrading from v1.19.0.
	github.com/prometheus/client_golang v1.23.2

	// CVE-2025-29923 (GHSA-92cp-5422-2mw7) — LOW 3.7
	// CLIENT SETINFO timeout leaves partial response in buffer → out-of-order replies.
	// Fixed in v9.5.5 / v9.6.3 / v9.7.3. Upgrading from v9.5.1.
	// Code change also required: DisableIdentity: true added as belt-and-suspenders
	// workaround while rolling out (see internal/ratelimit/limiter.go).
	github.com/redis/go-redis/v9 v9.18.0

	// 9 CVEs — all in transitive/indirect dependencies pulled in by viper's optional
	// remote-config sub-packages (etcd, consul, oauth2). We use none of those features.
	// Upgrading to v1.19.0 (latest stable; v1.20.0 has minor breaking changes and is
	// still in alpha at time of writing). v1.19.0 carries updated indirect deps that
	// close the known CVE chains. Also added replace directives below for any
	// remaining transitive vulnerabilities that viper cannot yet update itself.
	github.com/spf13/viper v1.21.0
	go.uber.org/zap v1.27.1
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/beorn7/perks v1.0.1 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/dgryski/go-rendezvous v0.0.0-20200823014737-9f7001d12a5f // indirect
	github.com/fsnotify/fsnotify v1.9.0 // indirect
	github.com/go-viper/mapstructure/v2 v2.4.0 // indirect
	github.com/munnerz/goautoneg v0.0.0-20191010083416-a7dc8b61c822 // indirect
	github.com/pelletier/go-toml/v2 v2.2.4 // indirect
	github.com/prometheus/client_model v0.6.2 // indirect
	github.com/prometheus/common v0.66.1 // indirect
	github.com/prometheus/procfs v0.16.1 // indirect
	github.com/sagikazarmark/locafero v0.11.0 // indirect
	github.com/sourcegraph/conc v0.3.1-0.20240121214520-5f936abd7ae8 // indirect
	github.com/spf13/afero v1.15.0 // indirect
	github.com/spf13/cast v1.10.0 // indirect
	github.com/spf13/pflag v1.0.10 // indirect
	github.com/subosito/gotenv v1.6.0 // indirect
	go.uber.org/atomic v1.11.0 // indirect
	go.uber.org/multierr v1.10.0 // indirect
	go.yaml.in/yaml/v2 v2.4.2 // indirect
	go.yaml.in/yaml/v3 v3.0.4 // indirect
	golang.org/x/sys v0.35.0 // indirect
	golang.org/x/text v0.28.0 // indirect
	google.golang.org/protobuf v1.36.8 // indirect
)
