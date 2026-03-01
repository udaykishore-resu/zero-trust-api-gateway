package audit

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"time"

	"go.uber.org/zap"
	"github.com/google/uuid"
	"github.com/yourname/zt-gateway/internal/config"
)

// Event is the structured record written for every proxied request.
// Designed to be parsed by log aggregators (ELK, Loki, Splunk).
type Event struct {
	ID           string    `json:"id"`
	Timestamp    time.Time `json:"timestamp"`
	RequestID    string    `json:"request_id"`
	UserID       string    `json:"user_id"`
	Email        string    `json:"email"`
	TenantID     string    `json:"tenant_id"`
	Roles        []string  `json:"roles"`
	Method       string    `json:"method"`
	Path         string    `json:"path"`
	Upstream     string    `json:"upstream"`
	ClientIP     string    `json:"client_ip"`
	StatusCode   int       `json:"status_code"`
	LatencyMs    int64     `json:"latency_ms"`
	Decision     string    `json:"decision"`     // "allow" | "deny"
	DenyReason   string    `json:"deny_reason,omitempty"`
	PolicyRule   string    `json:"policy_rule,omitempty"`
	DeviceHash   string    `json:"device_hash,omitempty"`
	UserAgent    string    `json:"user_agent"`
}

// Logger buffers audit events and writes them asynchronously.
// The main request path calls Enqueue() which never blocks.
// A background goroutine drains the buffer and writes to outputs.
type Logger struct {
	ch     chan Event
	log    *zap.Logger
	cfg    config.AuditConfig
	file   *os.File
}

func NewLogger(cfg config.AuditConfig, log *zap.Logger) *Logger {
	return &Logger{
		ch:  make(chan Event, cfg.BufferSize),
		log: log,
		cfg: cfg,
	}
}

// Run drains the event channel and writes to configured outputs.
// Must be called in a goroutine. Exits when the channel is closed.
func (l *Logger) Run() {
	// Open output file if configured
	if l.cfg.OutputFile != "" {
		f, err := os.OpenFile(l.cfg.OutputFile,
			os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			l.log.Error("failed to open audit log file", zap.Error(err))
		} else {
			l.file = f
			defer f.Close()
		}
	}

	ticker := time.NewTicker(time.Duration(l.cfg.FlushEvery) * time.Second)
	defer ticker.Stop()

	var batch []Event
	flush := func() {
		for _, e := range batch {
			l.write(e)
		}
		batch = batch[:0]
	}

	for {
		select {
		case e, ok := <-l.ch:
			if !ok {
				flush()
				return
			}
			batch = append(batch, e)
			if len(batch) >= 100 {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

// Enqueue adds an event to the buffer. Non-blocking: drops if buffer full.
// Dropping audit events is preferable to blocking the request path.
func (l *Logger) Enqueue(e Event) {
	select {
	case l.ch <- e:
	default:
		// Buffer full — emit a warning metric but don't block
		l.log.Warn("audit buffer full, event dropped",
			zap.String("request_id", e.RequestID))
	}
}

// EnqueueRequest is a convenience wrapper that builds an Event from an http.Request.
func (l *Logger) EnqueueRequest(
	r *http.Request,
	requestID, userID, email, tenantID string,
	roles []string,
	statusCode int,
	latency time.Duration,
	decision, denyReason, policyRule, upstream, deviceHash string,
) {
	l.Enqueue(Event{
		ID:         uuid.New().String(),
		Timestamp:  time.Now().UTC(),
		RequestID:  requestID,
		UserID:     userID,
		Email:      email,
		TenantID:   tenantID,
		Roles:      roles,
		Method:     r.Method,
		Path:       r.URL.Path,
		Upstream:   upstream,
		ClientIP:   r.RemoteAddr,
		StatusCode: statusCode,
		LatencyMs:  latency.Milliseconds(),
		Decision:   decision,
		DenyReason: denyReason,
		PolicyRule: policyRule,
		DeviceHash: deviceHash,
		UserAgent:  r.UserAgent(),
	})
}

func (l *Logger) write(e Event) {
	data, err := json.Marshal(e)
	if err != nil {
		l.log.Error("audit marshal failed", zap.Error(err))
		return
	}
	line := string(data) + "\n"

	// Always write to zap logger (captured by container runtime → log aggregator)
	l.log.Info("audit", zap.String("event", string(data)))

	// Optionally write to file as well
	if l.file != nil {
		fmt.Fprint(l.file, line)
	}
}

func (l *Logger) Close() {
	close(l.ch)
}
