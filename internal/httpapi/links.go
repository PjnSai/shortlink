package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"time"

	"github.com/PjnSai/shortlink/internal/codegen"
	"github.com/PjnSai/shortlink/internal/invites"
	"github.com/PjnSai/shortlink/internal/limits"
	"github.com/PjnSai/shortlink/internal/store"
	"github.com/PjnSai/shortlink/internal/validate"
	"github.com/PjnSai/shortlink/internal/web"
)

// A separate struct per endpoint, so a client can't set fields it shouldn't
// (status, code, expiry). Unknown fields are refused, not ignored.
type createRequest struct {
	URL string `json:"url"`
	// InviteCode is ignored unless invite-only mode is on.
	InviteCode string `json:"invite_code"`
}

type createResponse struct {
	Code      string `json:"code"`
	ShortURL  string `json:"short_url"`
	ManageURL string `json:"manage_url"`
	// Status is only ever "disabled" when a create is repeated.
	Status    string     `json:"status"`
	ExpiresAt *time.Time `json:"expires_at"`
}

// created is the reply for a link, without its manage link.
func (d Deps) created(l store.Link) createResponse {
	resp := createResponse{Code: l.Code, ShortURL: d.BaseURL + "/" + l.Code, Status: l.Status}
	if l.ExpiresAt != nil {
		t := l.ExpiresAt.UTC()
		resp.ExpiresAt = &t
	}
	return resp
}

func (d Deps) manageURL(code, token string) string {
	return d.BaseURL + "/manage/" + code + "#" + token
}

func handleCreate(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req createRequest
		if !decodeJSON(w, r, &req) {
			return
		}
		key, ok := idempotencyKey(r)
		if !ok {
			d.countRefused("key_invalid")
			writeError(w, http.StatusBadRequest, "invalid_idempotency_key", "The Idempotency-Key must be one random UUID (version 4).")
			return
		}

		// So a stuck database can't hold on to every connection.
		ctx, cancel := context.WithTimeout(r.Context(), d.CreateTimeout)
		defer cancel()

		var target string
		if key != "" {
			// Without the blocklist: a link made before its domain was added
			// still has to be found.
			t, err := d.URLs.Clean(req.URL)
			if err != nil {
				refuseURL(w, d, err)
				return
			}
			target = t.URL
			if replay(ctx, w, d, key, target) {
				return
			}
		}

		resp, refuse := createLink(ctx, d, req, key)
		if refuse != nil {
			// The same request may have been answered since the first look.
			if key == "" || !replay(ctx, w, d, key, target) {
				refuse(w)
			}
			return
		}
		writeJSON(w, http.StatusCreated, resp)
	}
}

// createLink makes a new link. If it can't, it returns what to answer instead.
func createLink(ctx context.Context, d Deps, req createRequest, key string) (createResponse, func(http.ResponseWriter)) {
	fail := func(refuse func(http.ResponseWriter)) (createResponse, func(http.ResponseWriter)) {
		return createResponse{}, refuse
	}
	unavailable := func(doing string, err error) (createResponse, func(http.ResponseWriter)) {
		d.Logger.Error(doing, "err", err)
		return fail(writeUnavailable)
	}

	inviteHash, refuse := checkInvite(ctx, d, req.InviteCode)
	if refuse != nil {
		return fail(refuse)
	}

	target, err := d.URLs.Check(req.URL)
	if err != nil {
		return fail(func(w http.ResponseWriter) { refuseURL(w, d, err) })
	}
	blocked, err := d.Links.IsBlocked(ctx, target.Domains())
	if err != nil {
		return unavailable("checking blocklist", err)
	}
	if blocked {
		return fail(refuseDomain)
	}

	if err := d.confirmKey(ctx); err != nil {
		return fail(func(w http.ResponseWriter) { refuseKey(w, d, err) })
	}

	client, ok := limits.Client(ctx)
	if !ok {
		d.Logger.Error("creating link: no client address")
		return fail(writeInternal)
	}

	now := d.Now().UTC()
	var expires *time.Time
	if d.Caps.ExpireAfter > 0 {
		// Postgres keeps microseconds, so the reply matches what's stored.
		t := now.Add(d.Caps.ExpireAfter).Truncate(time.Microsecond)
		expires = &t
	}

	l := store.NewLink{
		TargetURL:     target.URL,
		TargetHost:    target.Host,
		Domains:       target.Domains(),
		ExpiresAt:     expires,
		CreatorIPHash: limits.CreatorHash(d.CreatorKey, client),
		InviteHash:    inviteHash,
	}
	if key != "" {
		l.KeyHash, l.KeyMaxAge = hashIdempotencyKey(key), d.IdempotencyRetention
	}
	link, token, err := insertWithFreshCode(ctx, d, l, key, store.Caps{Day: utcDay(now), Daily: d.Caps.Daily, Stored: d.Caps.Stored})
	switch {
	case err == nil:
	case errors.Is(err, store.ErrInviteInvalid):
		return fail(func(w http.ResponseWriter) { refuseInvite(w, d) })
	case errors.Is(err, store.ErrBlocked):
		return fail(refuseDomain)
	case errors.Is(err, store.ErrPaused):
		return fail(func(w http.ResponseWriter) {
			d.countRefused("paused")
			w.Header().Set("Retry-After", strconv.Itoa(pausedRetry))
			writeError(w, http.StatusServiceUnavailable, "creation_paused",
				"Creating new links is paused right now. Existing links still work.")
		})
	case errors.Is(err, store.ErrDailyCap):
		return fail(func(w http.ResponseWriter) {
			d.countRefused("daily_cap")
			tomorrow := utcDay(now).AddDate(0, 0, 1)
			w.Header().Set("Retry-After", retryAfter(tomorrow.Sub(now)))
			writeError(w, http.StatusServiceUnavailable, "daily_cap_reached",
				"The daily limit for new links has been reached. Please try again tomorrow.")
		})
	case errors.Is(err, store.ErrStorageFull):
		return fail(func(w http.ResponseWriter) {
			d.countRefused("storage_full")
			w.Header().Set("Retry-After", strconv.Itoa(storageFullRetry))
			writeError(w, http.StatusServiceUnavailable, "storage_full",
				"No more links can be stored right now. Please try again later.")
		})
	case errors.Is(err, store.ErrKeyUsed):
		// Normally answered by replay instead.
		return fail(writeUnavailable)
	case errors.Is(err, errNoFreeCode), errors.Is(err, codegen.ErrOutOfRange):
		// Trying again wouldn't help.
		d.Logger.Error("creating link", "err", err)
		return fail(writeInternal)
	default:
		return unavailable("creating link", err)
	}

	// The cache may have just answered "not found" for this code.
	if f, ok := d.Lookup.(missingForgetter); ok {
		f.ForgetMissing(link.Code)
	}

	resp := d.created(link)
	resp.ManageURL = d.manageURL(link.Code, token)
	return resp, nil
}

// refuseURL says what's wrong with the URL that was sent.
func refuseURL(w http.ResponseWriter, d Deps, err error) {
	var verr *validate.Error
	if errors.As(err, &verr) {
		writeError(w, http.StatusBadRequest, verr.Code, verr.Message)
		return
	}
	d.Logger.Error("validating url", "err", err)
	writeInternal(w)
}

// confirmKey fails if CODEGEN_KEY is wrong, or can't be checked yet.
func (d Deps) confirmKey(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, d.KeyWait)
	defer cancel()
	return d.Key.Confirm(ctx)
}

func refuseKey(w http.ResponseWriter, d Deps, err error) {
	d.countRefused("key_check")
	d.Logger.Error("creating link: key not confirmed", "err", err)
	writeUnavailable(w)
}

// checkInvite returns the hash to use up along with the insert, or nil when
// no invite is needed. If the mode can't be read, nothing is created.
func checkInvite(ctx context.Context, d Deps, typed string) (hash []byte, refuse func(http.ResponseWriter)) {
	required, err := d.Invites.Required(ctx)
	if err != nil {
		d.Logger.Error("reading invite mode", "err", err)
		return nil, writeUnavailable
	}
	if !required {
		return nil, nil
	}
	hash, ok := invites.Hash(typed)
	if !ok {
		return nil, func(w http.ResponseWriter) { refuseInvite(w, d) }
	}
	return hash, nil
}

// refuseInvite gives one answer for a code that's missing, wrong, expired,
// revoked or used up, so replies can't be used to look for real codes.
func refuseInvite(w http.ResponseWriter, d Deps) {
	d.countRefused("invite")
	writeError(w, http.StatusForbidden, "invite_required", "A valid invite code is needed to create links.")
}

func refuseDomain(w http.ResponseWriter) {
	writeError(w, http.StatusBadRequest, validate.CodeNotAllowed, "Links to this domain can't be shortened.")
}

// pausedRetry is a guess in seconds: only the admin knows when a pause ends.
const pausedRetry = 600

// storageFullRetry is a guess in seconds: room comes back as the cleanup job,
// which runs hourly, deletes expired links.
const storageFullRetry = 3600

func (d Deps) countRefused(reason string) {
	if d.Counters != nil {
		d.Counters.CreateRefused(reason)
	}
}

// utcDay is midnight UTC at the start of t's day. Daily caps reset then.
func utcDay(t time.Time) time.Time {
	y, m, day := t.UTC().Date()
	return time.Date(y, m, day, 0, 0, 0, 0, time.UTC)
}

// missingForgetter is implemented by the cache, which remembers unknown
// codes for a short while.
type missingForgetter interface {
	ForgetMissing(code string)
}

var errNoFreeCode = errors.New("no usable code within the attempt limit")

// insertWithFreshCode takes ids from the sequence until one gives a code
// that isn't reserved and isn't already stored. Codes only clash if
// CODEGEN_KEY was changed after links were made, so this rarely loops. It also
// returns the manage token, which depends on the code when there's a key.
func insertWithFreshCode(ctx context.Context, d Deps, l store.NewLink, key string, c store.Caps) (store.Link, string, error) {
	for range d.CreateAttempts {
		id, err := d.Links.NextID(ctx)
		if err != nil {
			return store.Link{}, "", err
		}
		if d.Issued != nil {
			d.Issued.Saw(id)
		}
		code, err := d.Codes.Code(id)
		if errors.Is(err, codegen.ErrReserved) {
			continue
		}
		if err != nil {
			return store.Link{}, "", err
		}

		var token string
		if key != "" {
			token = d.Codes.ManageToken(key, code)
		} else if token, err = newManageToken(); err != nil {
			return store.Link{}, "", err
		}
		l.ID, l.Code, l.ManageTokenHash = id, code, hashToken(token)
		link, err := d.Links.Insert(ctx, l, c)
		if errors.Is(err, store.ErrCodeTaken) {
			continue
		}
		return link, token, err
	}
	return store.Link{}, "", errNoFreeCode
}

// newManageToken returns a 256-bit random token.
func newManageToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// hashToken is how tokens are stored. A fast hash is fine because they're 256
// bits that can't be guessed.
func hashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// decodeJSON reads exactly one JSON object into dst. It writes the error
// response itself and returns false if the body isn't acceptable.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Send the request as application/json.")
		return false
	}

	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err = dec.Decode(dst)
	if err == nil {
		// Anything after the first object is refused too.
		if extra := dec.Decode(&struct{}{}); !errors.Is(extra, io.EOF) {
			err = extra
			if err == nil {
				err = errors.New("trailing data")
			}
		}
	}
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "body_too_large", "The request is too large.")
			return false
		}
		writeError(w, http.StatusBadRequest, "invalid_json", "The request body isn't valid JSON for this endpoint.")
		return false
	}
	return true
}

func handleRedirect(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		code := r.PathValue("code")
		// Anything that can't be a code is answered without a database query.
		if !d.possibleCode(code) {
			writePage(d, w, http.StatusNotFound, web.NotFound)
			return
		}

		link, err := d.Lookup.ByCode(r.Context(), code)
		switch {
		case errors.Is(err, store.ErrNotFound):
			writePage(d, w, http.StatusNotFound, web.NotFound)
		case err != nil:
			d.Logger.Error("looking up link", "err", err)
			w.Header().Set("Retry-After", unavailableRetry)
			writePage(d, w, http.StatusServiceUnavailable, web.Unavailable)
		case link.Status != store.StatusActive:
			writePage(d, w, http.StatusGone, web.Disabled)
		case link.ExpiresAt != nil && !d.Now().Before(*link.ExpiresAt):
			writePage(d, w, http.StatusGone, web.Expired)
		default:
			// no-store stops browsers remembering the redirect, so every
			// click reaches the server and disabling a link works at once.
			w.Header().Set("Cache-Control", "private, no-store")
			http.Redirect(w, r, link.TargetURL, http.StatusFound)
			// HEAD is used by link checkers and previews that only want
			// headers, so it isn't a visit.
			if d.Clicks != nil && r.Method == http.MethodGet {
				d.Clicks.Record(r, link.ID)
			}
		}
	}
}

// possibleCode is false for anything that can't be a stored link's code:
// the wrong shape, or never given out.
func (d Deps) possibleCode(code string) bool {
	if !codegen.Valid(code) {
		return false
	}
	if d.Issued != nil && !d.Issued.Possible(code) {
		if d.Counters != nil {
			d.Counters.NeverIssuedCode()
		}
		return false
	}
	return true
}

func writePage(d Deps, w http.ResponseWriter, status int, p web.Page) {
	if err := web.WritePage(w, status, p); err != nil {
		d.Logger.Error("writing page", "err", err)
	}
}
