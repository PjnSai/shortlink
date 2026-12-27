package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/PjnSai/shortlink/internal/auth"
	"github.com/PjnSai/shortlink/internal/limits"
	"github.com/PjnSai/shortlink/internal/store"
)

const (
	adminPath = "/api/v1/admin/"
	// The __Host- prefix makes browsers refuse the cookie unless it's Secure,
	// for the whole site and set by this exact host.
	sessionCookie = "__Host-session"
	// maxAuditPage keeps a made-up page number from asking for a huge offset.
	maxAuditPage = 10000
)

// AdminStore is the part of store.Admin the admin routes need.
type AdminStore interface {
	Account(ctx context.Context) (store.AdminAccount, error)
	MayTryAt(ctx context.Context, visitor []byte, now time.Time) (time.Time, error)
	FinishLogin(ctx context.Context, try store.LoginTry) (store.LoginResult, error)
	Session(ctx context.Context, tokenHash []byte, now time.Time) (store.AdminSession, error)
	EndSession(ctx context.Context, tokenHash []byte) error
	AuditPage(ctx context.Context, page int) ([]store.AuditEntry, bool, error)
}

// AdminDeps are the admin area's own settings. All are required.
type AdminDeps struct {
	Store AdminStore
	Keys  *auth.Keys
	Limit RateLimiter
	// NoAccountHash is checked when there's no account, so that takes as
	// long as a wrong password.
	NoAccountHash string
	// MaxPasswordChecks is how many run at once. Each uses a lot of memory.
	MaxPasswordChecks int
	SaveTimeout       time.Duration

	Links    ControlStore
	Invites  InviteStore
	Switches SwitchStore
	// Cache runs changes to links. Left nil, there's nothing to clear, which
	// is only right without a cache.
	Cache LinkChanger
	// InviteUses and InviteLife are for an invite made without saying.
	InviteUses int
	InviteLife time.Duration
	// ReferrerCap is only shown, next to how much of it today has used.
	ReferrerCap  int64
	ListPageSize int
}

func (a AdminDeps) complete() bool {
	return a.Store != nil && a.Keys != nil && a.Limit != nil && a.NoAccountHash != "" &&
		a.MaxPasswordChecks >= 1 && a.SaveTimeout > 0 &&
		a.Links != nil && a.Invites != nil && a.Switches != nil &&
		a.InviteUses >= 1 && a.InviteLife > 0 && a.ReferrerCap >= 1 && a.ListPageSize >= 1
}

// adminHandler is a route that needs a session, which it's given.
type adminHandler func(w http.ResponseWriter, r *http.Request, s adminSession)

type adminSession struct {
	store.AdminSession
	tokenHash []byte
}

// adminRoutes lists every admin route except login. They're only reachable
// through requireAdmin, so a new one can't be left open by mistake.
func adminRoutes(d Deps) map[string]adminHandler {
	routes := map[string]adminHandler{
		"POST " + adminPath + "logout": handleLogout(d),
		"GET " + adminPath + "me":      handleMe,
		"GET " + adminPath + "audit":   handleAudit(d),
	}
	addControls(routes, d)
	return routes
}

func addAdminRoutes(mux *http.ServeMux, d Deps) {
	limited := func(h http.Handler) http.Handler {
		return rateLimited(d, "admin", d.Admin.Limit, tooManyJSON, sameSiteOnly(h))
	}
	mux.Handle("POST "+adminPath+"login", limited(handleLogin(d)))
	// Everything else under the prefix needs a session, unknown paths too.
	mux.Handle(adminPath, limited(requireAdmin(d, adminRoutes(d))))
}

// sameSiteOnly stops another website using the admin's browser to change
// something. The header can't be added by a form or a plain cross-site
// request, which covers clients that send no Origin or Sec-Fetch-Site.
func sameSiteOnly(next http.Handler) http.Handler {
	var origin http.CrossOriginProtection
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reading := r.Method == http.MethodGet || r.Method == http.MethodHead
		if !reading && (origin.Check(r) != nil || r.Header.Get("X-Requested-With") == "") {
			writeError(w, http.StatusForbidden, "cross_site", "This request has to come from the admin pages.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func requireAdmin(d Deps, routes map[string]adminHandler) http.Handler {
	type key struct{}
	mux := http.NewServeMux()
	for pattern, h := range routes {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			s, ok := r.Context().Value(key{}).(adminSession)
			if !ok {
				writeLoginNeeded(w)
				return
			}
			h(w, r, s)
		})
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "There's nothing at this address.")
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(sessionCookie)
		if err != nil {
			writeLoginNeeded(w)
			return
		}
		tokenHash, ok := d.Admin.Keys.SessionHash(cookie.Value)
		if !ok {
			writeLoginNeeded(w)
			return
		}
		session, err := d.Admin.Store.Session(r.Context(), tokenHash, d.Now())
		if errors.Is(err, store.ErrNoSession) {
			writeLoginNeeded(w)
			return
		}
		if err != nil {
			d.Logger.Error("checking admin session", "err", err)
			writeUnavailable(w)
			return
		}
		ctx := context.WithValue(r.Context(), key{}, adminSession{session, tokenHash})
		mux.ServeHTTP(w, r.WithContext(ctx))
	})
}

func writeLoginNeeded(w http.ResponseWriter) {
	writeError(w, http.StatusUnauthorized, "login_required", "Please log in.")
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Code     string `json:"totp"`
}

func handleLogin(d Deps) http.HandlerFunc {
	checks := make(chan struct{}, d.Admin.MaxPasswordChecks)

	// Every refusal looks the same from outside, waits included. The reason
	// goes to the log, without the address or anything that was typed: people
	// sometimes type their password in the username box.
	refuse := func(w http.ResponseWriter, result store.LoginResult) {
		d.Logger.Warn("admin login refused", "reason", string(result))
		d.countLogin(string(result))
		writeError(w, http.StatusUnauthorized, "login_failed",
			"That didn't work. Check the details, or wait a while if you've tried several times.")
	}
	fail := func(w http.ResponseWriter, doing string, err error) {
		d.Logger.Error(doing, "err", err)
		d.countLogin("error")
		writeUnavailable(w)
	}

	return func(w http.ResponseWriter, r *http.Request) {
		var req loginRequest
		if !decodeJSON(w, r, &req) {
			return
		}
		addr, ok := limits.Client(r.Context())
		if !ok {
			fail(w, "admin login", errors.New("no client address"))
			return
		}
		visitor := limits.LoginHash(d.CreatorKey, addr)

		next, err := d.Admin.Store.MayTryAt(r.Context(), visitor, d.Now())
		if err != nil {
			fail(w, "admin login", err)
			return
		}
		if next.After(d.Now()) {
			refuse(w, store.LoginVisitorWaiting)
			return
		}

		select {
		case checks <- struct{}{}:
			defer func() { <-checks }()
		default:
			d.countLogin("busy")
			writeUnavailable(w)
			return
		}

		account, err := d.Admin.Store.Account(r.Context())
		noAccount := errors.Is(err, store.ErrNoAdmin)
		if err != nil && !noAccount {
			fail(w, "admin login", err)
			return
		}
		if noAccount {
			account.PasswordHash = d.Admin.NoAccountHash
		}
		// The password is always checked in full, even if the username is
		// wrong, so the time taken doesn't show which one it was.
		passwordOK, err := auth.VerifyPassword(req.Password, account.PasswordHash)
		if err != nil {
			fail(w, "admin login", err)
			return
		}
		if noAccount {
			refuse(w, "no_account")
			return
		}
		secret, err := d.Admin.Keys.OpenSecret(account.Username, account.SealedSecret)
		if err != nil {
			d.Logger.Error("admin login can't work: run \"shortlink admin reset-2fa\" if ADMIN_KEY was changed", "err", err)
			refuse(w, "wrong_admin_key")
			return
		}
		token, tokenHash, err := d.Admin.Keys.NewSession()
		if err != nil {
			fail(w, "admin login", err)
			return
		}

		// Saved even if the visitor hangs up, so a try can't go uncounted.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), d.Admin.SaveTimeout)
		defer cancel()
		now := d.Now()
		result, err := d.Admin.Store.FinishLogin(ctx, store.LoginTry{
			Checked:     account,
			Visitor:     visitor,
			PasswordOK:  passwordOK && req.Username == account.Username,
			CodeStep:    auth.CheckCode(secret, req.Code, now),
			SessionHash: tokenHash,
			Now:         now,
		})
		if err != nil {
			fail(w, "admin login", err)
			return
		}
		if result != store.LoginOK {
			refuse(w, result)
			return
		}
		d.Logger.Info("admin logged in")
		d.countLogin(string(result))
		// No expiry of its own: the browser forgets it when it closes, and
		// the server decides when it stops working.
		setSessionCookie(w, token, 0)
		writeNoContent(w)
	}
}

// setSessionCookie deletes the cookie if maxAge is below zero.
func setSessionCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

func (d Deps) countLogin(result string) {
	if d.Counters != nil {
		d.Counters.AdminLogin(result)
	}
}

func handleLogout(d Deps) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, s adminSession) {
		if err := d.Admin.Store.EndSession(r.Context(), s.tokenHash); err != nil {
			d.Logger.Error("logging out", "err", err)
			writeUnavailable(w)
			return
		}
		setSessionCookie(w, "", -1)
		writeNoContent(w)
	}
}

type meResponse struct {
	Username         string    `json:"username"`
	SessionExpiresAt time.Time `json:"session_expires_at"`
	// Both are from before this login. Tries the owner doesn't recognise
	// mean someone else has been at it.
	LastLoginAt *time.Time `json:"last_login_at"`
	FailedTries int        `json:"failed_tries"`
}

func handleMe(w http.ResponseWriter, _ *http.Request, s adminSession) {
	writeJSON(w, http.StatusOK, meResponse{
		Username:         s.Username,
		SessionExpiresAt: s.ExpiresAt,
		LastLoginAt:      s.PreviousLogin,
		FailedTries:      s.FailedBefore,
	})
}

type auditResponse struct {
	Entries []store.AuditEntry `json:"entries"`
	Page    int                `json:"page"`
	More    bool               `json:"more"`
}

func handleAudit(d Deps) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, _ adminSession) {
		page := 1
		if raw := r.URL.Query().Get("page"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 || n > maxAuditPage {
				writeError(w, http.StatusBadRequest, "invalid_page", "The page must be a whole number from 1.")
				return
			}
			page = n
		}
		entries, more, err := d.Admin.Store.AuditPage(r.Context(), page)
		if err != nil {
			d.Logger.Error("reading audit log", "err", err)
			writeUnavailable(w)
			return
		}
		writeJSON(w, http.StatusOK, auditResponse{Entries: entries, Page: page, More: more})
	}
}
