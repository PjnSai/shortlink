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
	Insert(ctx context.Context, l store.NewLink, c store.Caps) (store.Link, error)
	ByCode(ctx context.Context, code string) (store.Link, error)
	IsBlocked(ctx context.Context, domains []string) (bool, error)
	ByIdempotencyKey(ctx context.Context, keyHash []byte, maxAge time.Duration) (store.FirstLink, error)
	ByToken(ctx context.Context, code string, tokenHash []byte) (store.Link, error)
	Stats(ctx context.Context, linkID int64, from time.Time, topReferrers int) (store.Stats, error)
	RotateToken(ctx context.Context, code string, oldHash, newHash []byte) error
	LinkDeleter
}

// LinkDeleter deletes a link for whoever holds its manage token. In
// production it's the cache, which clears its copies too.
type LinkDeleter interface {
	Delete(ctx context.Context, code string, tokenHash []byte) error
}

// InviteMode says whether creating a link needs an invite code.
// invites.Mode implements it.
type InviteMode interface {
	Required(ctx context.Context) (bool, error)
}

// PauseSwitch says whether creating links is paused. store.Settings
// implements it.
type PauseSwitch interface {
	CreationPaused(ctx context.Context) (bool, error)
}

// KeyChecker confirms CODEGEN_KEY is the key stored codes were made with.
// codegen.KeyCheck implements it.
type KeyChecker interface {
	Confirm(ctx context.Context) error
}

// ClickRecorder counts a redirect without blocking it.
type ClickRecorder interface {
	Record(r *http.Request, linkID int64)
}

// RateLimiter is a per-visitor token bucket. limits.Limiter implements it.
type RateLimiter interface {
	Allow(key string) (bool, time.Duration)
}

// Counters feeds /metrics. metrics.Metrics implements it.
type Counters interface {
	RateLimit(route string)
	CreateRefused(reason string)
	NeverIssuedCode()
	AdminLogin(result string)
}

// LinkCaps are the site-wide limits on creating links.
type LinkCaps struct {
	Daily  int64
	Stored int64
	// ExpireAfter of zero means links never expire.
	ExpireAfter time.Duration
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
	// Deleter is used by the manage route. Left nil, links are deleted from
	// Links directly, which is only right without a cache.
	Deleter LinkDeleter
	// Invites is required, so a missing setting can't leave creating open.
	Invites InviteMode
	// Paused is only for telling the create page. Creating a link checks for
	// itself. Required.
	Paused PauseSwitch
	// Key is required. No link is created until it confirms the key.
	Key KeyChecker
	// KeyWait is how long a create waits for that.
	KeyWait time.Duration
	// CreateTimeout is the longest a create may take once it's been read.
	CreateTimeout time.Duration
	// IdempotencyRetention is how long an Idempotency-Key is remembered.
	IdempotencyRetention time.Duration
	// Issued refuses codes that were never given out. Left nil, every
	// well-formed code is looked up.
	Issued *codegen.Issued
	// Clicks counts redirects. Left nil, nothing is counted.
	Clicks ClickRecorder
	// Metrics serves /metrics. It's never routed in production until the
	// endpoint has its own access control.
	Metrics http.Handler
	// Counters counts refused requests. Left nil, nothing is counted.
	Counters Counters
	// TrustProxyHops is how many proxies in front add to X-Forwarded-For.
	TrustProxyHops int
	// The limiters are required: NewRouter refuses to build a router
	// without them rather than run unlimited.
	CreateLimit   RateLimiter
	RedirectLimit RateLimiter
	ManageLimit   RateLimiter
	// Admin is required, and so is everything in it.
	Admin AdminDeps
	// StatsDays and TopReferrers bound what the manage route returns.
	StatsDays    int
	TopReferrers int
	// DisabledRetention is how long a disabled link is kept without a hold.
	DisabledRetention time.Duration
	// CreatorKey keys the creator IP hash and the one for failed admin
	// logins. Required.
	CreatorKey     []byte
	Caps           LinkCaps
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
	if d.CreateLimit == nil || d.RedirectLimit == nil || d.ManageLimit == nil {
		panic("httpapi: rate limits are required")
	}
	if len(d.CreatorKey) == 0 || d.Caps.Daily < 1 || d.Caps.Stored < 1 || d.Invites == nil || d.StatsDays < 1 || d.TopReferrers < 1 {
		panic("httpapi: caps, the creator key, invite mode and stats limits are required")
	}
	if d.Paused == nil || d.DisabledRetention <= 0 {
		panic("httpapi: the pause switch and the disabled link retention are required")
	}
	if d.Key == nil || d.KeyWait <= 0 {
		panic("httpapi: the key check is required")
	}
	if d.CreateTimeout <= 0 || d.IdempotencyRetention <= 0 {
		panic("httpapi: the create timeout and the idempotency key retention are required")
	}
	if !d.Admin.complete() {
		panic("httpapi: the admin settings are required")
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Lookup == nil {
		d.Lookup = d.Links
	}
	if d.Deleter == nil {
		d.Deleter = d.Links
	}
	if d.Admin.Cache == nil {
		d.Admin.Cache = noCache{}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", handleHealth)
	mux.Handle("GET /readyz", handleReady(d.Logger, d.DB, d.ReadyTimeout))
	mux.Handle("POST /api/v1/links", rateLimited(d, "create", d.CreateLimit, tooManyJSON, handleCreate(d)))
	mux.Handle("GET /api/v1/manage/{code}", rateLimited(d, "manage", d.ManageLimit, tooManyJSON, handleManage(d)))
	mux.Handle("DELETE /api/v1/manage/{code}", rateLimited(d, "manage", d.ManageLimit, tooManyJSON, handleDelete(d)))
	mux.Handle("POST /api/v1/manage/{code}/rotate", rateLimited(d, "manage", d.ManageLimit, tooManyJSON, handleRotate(d)))
	// Reads the database, so it shares the redirect limit.
	mux.Handle("GET /api/v1/config", rateLimited(d, "config", d.RedirectLimit, tooManyJSON, handleConfig(d)))
	addAdminRoutes(mux, d)
	if d.Metrics != nil && !d.Production {
		mux.Handle("GET /metrics", d.Metrics)
	}
	// Any other /api/ path gets a JSON 404 rather than the plain text one.
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "There's nothing at this address.")
	})
	// GET patterns match HEAD too. Exact paths above win over this one.
	// The limit comes before the code check, so scanning random codes is
	// slowed down too.
	mux.Handle("GET /{code}", rateLimited(d, "redirect", d.RedirectLimit, tooManyPage(d), handleRedirect(d)))

	var h http.Handler = mux
	h = withClientIP(h, d.TrustProxyHops)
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

// writeUnavailable is for a dependency being down, which usually passes.
func writeUnavailable(w http.ResponseWriter) {
	w.Header().Set("Retry-After", unavailableRetry)
	writeError(w, http.StatusServiceUnavailable, "unavailable", "This isn't available right now. Please try again shortly.")
}

func writeInternal(w http.ResponseWriter) {
	writeError(w, http.StatusInternalServerError, "internal", "Something went wrong. Please try again.")
}

// unavailableRetry is a guess in seconds.
const unavailableRetry = "30"
