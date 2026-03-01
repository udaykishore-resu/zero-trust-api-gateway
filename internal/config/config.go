package config

import (
	"fmt"
	"strings"
	"time"

	"github.com/spf13/viper"
)

// Config is the root configuration struct. All fields map directly to
// gateway.yaml or environment variables (prefix: ZTG_).
type Config struct {
	Server     ServerConfig    `mapstructure:"server"`
	Auth       AuthConfig      `mapstructure:"auth"`
	Redis      RedisConfig     `mapstructure:"redis"`
	RateLimit  RateLimitConfig `mapstructure:"rate_limit"`
	Audit      AuditConfig     `mapstructure:"audit"`
	Telemetry  TelemetryConfig `mapstructure:"telemetry"`
	Routes     []RouteConfig   `mapstructure:"routes"`
	PolicyFile string          `mapstructure:"policy_file"`
	MTLS       MTLSConfig      `mapstructure:"mtls"`
}

type ServerConfig struct {
	Port            int    `mapstructure:"port"`
	Env             string `mapstructure:"env"`
	TLS             bool   `mapstructure:"tls"`
	CertFile        string `mapstructure:"cert_file"`
	KeyFile         string `mapstructure:"key_file"`
	ShutdownTimeout int    `mapstructure:"shutdown_timeout_seconds"`
}

type AuthConfig struct {
	JWKSEndpoint         string        `mapstructure:"jwks_endpoint"`
	RefreshInterval      time.Duration `mapstructure:"jwks_refresh_interval"`
	RequireDeviceBinding bool          `mapstructure:"require_device_binding"`
	AllowedIssuers       []string      `mapstructure:"allowed_issuers"`
	AllowedAudiences     []string      `mapstructure:"allowed_audiences"`
	SkipAuthPaths        []string      `mapstructure:"skip_auth_paths"`
}

type RedisConfig struct {
	Addr     string `mapstructure:"addr"`
	Password string `mapstructure:"password"`
	DB       int    `mapstructure:"db"`
	PoolSize int    `mapstructure:"pool_size"`
}

type RateLimitConfig struct {
	DefaultRPM   int            `mapstructure:"default_rpm"`
	DefaultBurst int            `mapstructure:"default_burst"`
	PerTenantRPM map[string]int `mapstructure:"per_tenant_rpm"`
}

type AuditConfig struct {
	BufferSize int    `mapstructure:"buffer_size"`
	OutputFile string `mapstructure:"output_file"` // "" = stdout only
	FlushEvery int    `mapstructure:"flush_every_seconds"`
}

type TelemetryConfig struct {
	ServiceName    string `mapstructure:"service_name"`
	ServiceVersion string `mapstructure:"service_version"`
	MetricsPath    string `mapstructure:"metrics_path"`
}

type RouteConfig struct {
	Prefix      string   `mapstructure:"prefix"`
	Upstream    string   `mapstructure:"upstream"`
	Roles       []string `mapstructure:"allowed_roles"` // empty = allow any authenticated user
	Methods     []string `mapstructure:"methods"`       // empty = all methods
	StripPrefix bool     `mapstructure:"strip_prefix"`
}

type MTLSConfig struct {
	Enabled    bool   `mapstructure:"enabled"`
	CACert     string `mapstructure:"ca_cert"`
	ClientCert string `mapstructure:"client_cert"`
	ClientKey  string `mapstructure:"client_key"`
}

// Load reads configuration from file + environment variables.
// Environment variables take precedence: ZTG_SERVER_PORT=9090 overrides server.port.
func Load() (*Config, error) {
	v := viper.New()

	// Defaults
	v.SetDefault("server.port", 8443)
	v.SetDefault("server.env", "production")
	v.SetDefault("server.tls", false)
	v.SetDefault("server.shutdown_timeout_seconds", 30)
	v.SetDefault("auth.jwks_refresh_interval", "5m")
	v.SetDefault("auth.require_device_binding", false)
	v.SetDefault("redis.addr", "localhost:6379")
	v.SetDefault("redis.pool_size", 10)
	v.SetDefault("rate_limit.default_rpm", 600)
	v.SetDefault("rate_limit.default_burst", 50)
	v.SetDefault("audit.buffer_size", 10000)
	v.SetDefault("audit.flush_every_seconds", 5)
	v.SetDefault("telemetry.service_name", "zt-gateway")
	v.SetDefault("telemetry.service_version", "1.0.0")
	v.SetDefault("telemetry.metrics_path", "/metrics")
	v.SetDefault("policy_file", "configs/policies.yaml")

	// Config file
	v.SetConfigName("gateway")
	v.SetConfigType("yaml")
	v.AddConfigPath("configs/")
	v.AddConfigPath(".")
	v.AddConfigPath("/etc/zt-gateway/")

	if err := v.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); !ok {
			return nil, fmt.Errorf("read config: %w", err)
		}
		// Config file not found — relying entirely on env vars is fine
	}

	// Environment variable override: ZTG_SERVER_PORT, ZTG_REDIS_ADDR, etc.
	v.SetEnvPrefix("ZTG")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()

	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("unmarshal config: %w", err)
	}

	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	return &cfg, nil
}

func (c *Config) validate() error {
	if c.Auth.JWKSEndpoint == "" {
		return fmt.Errorf("auth.jwks_endpoint is required")
	}
	if len(c.Routes) == 0 {
		return fmt.Errorf("at least one route must be configured")
	}
	for i, r := range c.Routes {
		if r.Upstream == "" {
			return fmt.Errorf("route[%d].upstream is required", i)
		}
		if r.Prefix == "" {
			return fmt.Errorf("route[%d].prefix is required", i)
		}
	}
	return nil
}

// GetMTLS returns the mTLS config.
func (c *Config) GetMTLS() MTLSConfig { return c.MTLS }
