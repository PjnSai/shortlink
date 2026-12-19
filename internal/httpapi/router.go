// Package httpapi holds the HTTP routes, handlers and middleware.
package httpapi

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/PjnSai/shortlink/internal/codegen"
	"github.com/PjnSai/shortlink/internal/store"
	"github.com/PjnSai/shortlink/internal/validate"
)

// Pinger is the part of the database pool the health checks need.
type Pinger interface {
	Ping(ctx context.Context) error
}

// LinkStore is the part of the store the link handlers need.
type LinkStore interface {
	NextID(ctx context.Context) (int64, error)
	Insert(ctx context.Context, l store.NewLink) (store.Link, error)
	ByCode(ctx context.Context, code string) (store.Link, error)
	IsBlocked(ctx context.Context, domains []string) (bool, error)
}

// ClickRecorder counts a redirect without blocking it.
type ClickRecorder interface {
	Record(r *http.Request, linkID int64)
}

// LinkLookup finds a link for a redirect. In production it's the cache;
// without one, the store itself.
type LinkLookup interface {
	ByCode(ctx context.Context, code string) (store.Link, error)
}

type Deps struct {
	Logger *slog.Logger
	DB     Pinger
	Links  LinkStore
	// Lookup is used by redirects. Left nil, redirects read Links directly.
	Lookup LinkLookup
	// Clicks counts redirects. Left nil, nothing is counted.
	Clicks ClickRecorder
	// Metrics serves /metrics. It's never routed in production until the
	// endpoint has its own access control.
	Metrics        http.Handler
	Codes          *codegen.Generator
	URLs           *validate.Validator
	BaseURL        string
	Production     bool
	ReadyTimeout   time.Duration
	MaxBodyBytes   int64
	CreateAttempts int
	// Now is swapped out in tests that need a fixed clock.
	Now func() time.Time
}

func NewRouter(d Deps) http.Handler {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Lookup == nil {
		d.Lookup = d.Links
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", handleHealth)
	mux.Handle("GET /readyz", handleReady(d.Logger, d.DB, d.ReadyTimeout))
	mux.Handle("POST /api/v1/links", handleCreate(d))
	if d.Metrics != nil && !d.Production {
		mux.Handle("GET /metrics", d.Metrics)
	}
	// Any other /api/ path gets a JSON 404 rather than the plain text one.
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "There's nothing at this address.")
	})
	// GET patterns match HEAD too. Exact paths above win over this one.
	mux.Handle("GET /{code}", handleRedirect(d))

	var h http.Handler = mux
	h = limitBody(h, d.MaxBodyBytes)
	h = securityHeaders(h, d.Production)
	h = recoverPanics(h, d.Logger)
	return h
}

// handleHealth only says the process is up. It never touches the database,
// so a hosting health check that calls it won't keep the database awake.
func handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func handleReady(logger *slog.Logger, db Pinger, timeout time.Duration) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()

		if err := db.Ping(ctx); err != nil {
			// The reason goes to the log, not to the caller.
			logger.Warn("readiness check failed", "err", err)
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

type errorBody struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

// writeError is the only way errors reach API clients: a fixed code and a
// plain message, never internal details.
func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, errorBody{Error: code, Message: message})
}
