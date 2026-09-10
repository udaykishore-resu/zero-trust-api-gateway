package ratelimit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/udaykishore-resu/zero-trust-api-gateway/internal/config"
)

// Limiter implements a per-identity sliding window rate limiter backed by Redis.
// Uses a Lua script for atomic check-and-increment — no race conditions possible.
type Limiter struct {
	rdb          *redis.Client
	script       *redis.Script
	defaultRPM   int
	defaultBurst int
	perTenant    map[string]int
}

// slidingWindowLua atomically:
//  1. Removes entries older than the window
//  2. Counts remaining entries
//  3. If under limit, adds current request and returns allowed=1
//  4. If over limit, returns allowed=0
const slidingWindowLua = `
local key        = KEYS[1]
local now        = tonumber(ARGV[1])
local window_ms  = tonumber(ARGV[2])
local limit      = tonumber(ARGV[3])
local req_id     = ARGV[4]

-- Remove entries older than the window
redis.call("ZREMRANGEBYSCORE", key, 0, now - window_ms)

-- Count current requests in window
local count = redis.call("ZCARD", key)

if count >= limit then
    local oldest = redis.call("ZRANGE", key, 0, 0, "WITHSCORES")
    local reset_at = 0
    if #oldest > 0 then
        reset_at = tonumber(oldest[2]) + window_ms
    end
    return {0, count, reset_at}
end

-- Add this request (score = timestamp, member = unique ID)
redis.call("ZADD", key, now, req_id)
redis.call("PEXPIRE", key, window_ms + 1000)

return {1, count + 1, 0}
`

// Result is the outcome of a rate limit check.
type Result struct {
	Allowed   bool
	Remaining int
	Limit     int
	ResetAt   time.Time // when the oldest request falls out of the window
}

func New(redisCfg config.RedisConfig) (*Limiter, error) {
	rdb := redis.NewClient(&redis.Options{
		Addr:     redisCfg.Addr,
		Password: redisCfg.Password,
		DB:       redisCfg.DB,
		PoolSize: redisCfg.PoolSize,

		// CVE-2025-29923 belt-and-suspenders workaround (GHSA-92cp-5422-2mw7).
		// When CLIENT SETINFO times out during connection setup, the partial response
		// stays in the read buffer and causes subsequent commands to receive
		// out-of-order replies. Setting DisableIdentity=true prevents the gateway
		// from sending CLIENT SETINFO at all, fully eliminating the attack surface.
		// Primary fix: upgrading to go-redis v9.7.3 (see go.mod).
		// This flag remains as defense-in-depth and incurs zero runtime cost.
		DisableIdentity: true,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := rdb.Ping(ctx).Err(); err != nil {
		return nil, fmt.Errorf("redis ping failed: %w", err)
	}

	return &Limiter{
		rdb:          rdb,
		script:       redis.NewScript(slidingWindowLua),
		defaultRPM:   600,
		defaultBurst: 50,
		perTenant:    make(map[string]int),
	}, nil
}

// Configure applies rate limit settings from config. Call after New().
func (l *Limiter) Configure(cfg config.RateLimitConfig) {
	if cfg.DefaultRPM > 0 {
		l.defaultRPM = cfg.DefaultRPM
	}
	if cfg.DefaultBurst > 0 {
		l.defaultBurst = cfg.DefaultBurst
	}
	for tenantID, rpm := range cfg.PerTenantRPM {
		l.perTenant[tenantID] = rpm
	}
}

// Check evaluates the rate limit for the given identity (tenantID:clientID).
// If Redis is unavailable, we fail open (allow the request) to prevent the
// rate limiter from becoming a single point of failure.
func (l *Limiter) Check(ctx context.Context, tenantID, clientID string) (*Result, error) {
	limit := l.limitForTenant(tenantID)
	key := fmt.Sprintf("rl:gw:%s:%s", tenantID, clientID)
	now := time.Now().UnixMilli()
	windowMs := int64(60000) // 1 minute sliding window
	reqID := strconv.FormatInt(now, 10) + ":" + randomSuffix()

	results, err := l.script.Run(ctx, l.rdb,
		[]string{key},
		strconv.FormatInt(now, 10),
		strconv.FormatInt(windowMs, 10),
		strconv.Itoa(limit),
		reqID,
	).Int64Slice()

	if err != nil {
		// Redis unavailable — fail open, don't block traffic
		return &Result{Allowed: true, Remaining: limit, Limit: limit}, nil
	}

	allowed := results[0] == 1
	current := int(results[1])
	var resetAt time.Time
	if results[2] > 0 {
		resetAt = time.UnixMilli(results[2])
	}

	return &Result{
		Allowed:   allowed,
		Remaining: max(0, limit-current),
		Limit:     limit,
		ResetAt:   resetAt,
	}, nil
}

func (l *Limiter) limitForTenant(tenantID string) int {
	if rpm, ok := l.perTenant[tenantID]; ok {
		return rpm
	}
	return l.defaultRPM
}

// Healthy checks if Redis is reachable.
func (l *Limiter) Healthy() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	return l.rdb.Ping(ctx).Err() == nil
}

func randomSuffix() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(b[:])
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
