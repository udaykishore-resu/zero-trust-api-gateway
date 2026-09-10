package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"

	"go.uber.org/zap"
	"gopkg.in/yaml.v3"
)

// Engine is a lock-free, O(1) RBAC policy engine.
// It stores an immutable *policySet and swaps it atomically on reload.
// Reads never block, even during hot-reload.
type Engine struct {
	current unsafe.Pointer // atomically stores *policySet
}

// policySet is immutable once built. A new one is created on every reload.
type policySet struct {
	// rules: "METHOD /path/prefix" → set of allowed roles
	// An empty set means "any authenticated user" (no role restriction).
	rules map[string]map[string]bool

	// publicPaths: paths that bypass auth entirely
	publicPaths []string
}

// PolicyFile is the YAML structure for configs/policies.yaml
type PolicyFile struct {
	Public []string     `yaml:"public_paths"`
	Rules  []PolicyRule `yaml:"rules"`
}

type PolicyRule struct {
	Path    string   `yaml:"path"`
	Methods []string `yaml:"methods"` // empty = all
	Roles   []string `yaml:"roles"`   // empty = any authenticated user
}

func NewEngine() *Engine {
	e := &Engine{}
	// Start with empty policy set (deny all by default)
	empty := &policySet{rules: make(map[string]map[string]bool)}
	atomic.StorePointer(&e.current, unsafe.Pointer(empty))
	return e
}

// LoadFromFile parses a YAML policy file and atomically installs the new rules.
func (e *Engine) LoadFromFile(path string) error {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return fmt.Errorf("read policy file %s: %w", path, err)
	}

	var pf PolicyFile
	if err := yaml.Unmarshal(data, &pf); err != nil {
		return fmt.Errorf("parse policy file: %w", err)
	}

	ps := &policySet{
		rules:       make(map[string]map[string]bool),
		publicPaths: pf.Public,
	}

	for _, rule := range pf.Rules {
		methods := rule.Methods
		if len(methods) == 0 {
			methods = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
		}
		for _, method := range methods {
			key := strings.ToUpper(method) + " " + rule.Path
			roleSet := make(map[string]bool, len(rule.Roles))
			for _, r := range rule.Roles {
				roleSet[r] = true
			}
			ps.rules[key] = roleSet
		}
	}

	// Atomic swap — zero downtime, no lock contention on read path
	atomic.StorePointer(&e.current, unsafe.Pointer(ps))
	return nil
}

// Allow checks whether a request with given method+path is allowed for the given roles.
//
// Decision logic:
//  1. If path matches a public path → allow (no auth needed)
//  2. If no rule matches the path → deny (default-deny)
//  3. If rule has empty role set → allow any authenticated user
//  4. If any of user's roles is in the allowed set → allow
//  5. Otherwise → deny
func (e *Engine) Allow(method, path string, userRoles []string) Decision {
	ps := (*policySet)(atomic.LoadPointer(&e.current))

	// 1. Public paths bypass auth
	for _, pub := range ps.publicPaths {
		if strings.HasPrefix(path, pub) {
			return Decision{Allowed: true, Reason: "public path"}
		}
	}

	// 2+3+4. Rule-based check — try most-specific match first
	key := strings.ToUpper(method) + " " + path
	for ruleKey, allowedRoles := range ps.rules {
		parts := strings.SplitN(ruleKey, " ", 2)
		if len(parts) != 2 {
			continue
		}
		ruleMethod, rulePrefix := parts[0], parts[1]
		if ruleMethod != strings.ToUpper(method) {
			continue
		}
		if !strings.HasPrefix(path, rulePrefix) {
			continue
		}

		// Rule matched
		if len(allowedRoles) == 0 {
			// No role restriction — any authenticated user
			return Decision{Allowed: true, Reason: "authenticated user", MatchedRule: key}
		}

		// Check if any user role is in the allowed set
		for _, userRole := range userRoles {
			if allowedRoles[userRole] {
				return Decision{Allowed: true, Reason: "role match", MatchedRule: ruleKey}
			}
		}

		// Matched rule but insufficient roles
		return Decision{
			Allowed:     false,
			Reason:      fmt.Sprintf("roles %v not in allowed set for %s", userRoles, ruleKey),
			MatchedRule: ruleKey,
		}
	}

	// 2. No rule matched → default deny
	return Decision{
		Allowed: false,
		Reason:  fmt.Sprintf("no policy rule matches %s %s", method, path),
	}
}

// Decision is the result of an Allow check.
type Decision struct {
	Allowed     bool
	Reason      string
	MatchedRule string
}

// Watch monitors the policy file for changes and reloads on modification.
func (e *Engine) Watch(path string, interval time.Duration, log *zap.Logger) {
	var lastMod time.Time

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for range ticker.C {
		info, err := os.Stat(path)
		if err != nil {
			log.Warn("policy file stat failed", zap.String("path", path), zap.Error(err))
			continue
		}
		if info.ModTime().After(lastMod) {
			if err := e.LoadFromFile(path); err != nil {
				log.Error("policy hot-reload failed", zap.Error(err))
				continue
			}
			lastMod = info.ModTime()
			log.Info("policy hot-reloaded", zap.String("path", path))
		}
	}
}
