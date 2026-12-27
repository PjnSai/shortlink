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
	Code      string     `json:"code"`
	ShortURL  string     `json:"short_url"`
	ManageURL string     `json:"manage_url"`
	ExpiresAt *time.Time `json:"expires_at"`
}

func handleCreate(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req createRequest
		if !decodeJSON(w, r, &req) {
			return
		}

		inviteHash, ok := checkInvite(w, r, d, req.InviteCode)
		if !ok {
			return
		}

		target, err := d.URLs.Check(req.URL)
		if err != nil {
			var verr *validate.Error
			if errors.As(err, &verr) {
				writeError(w, http.StatusBadRequest, verr.Code, verr.Message)
				return
			}
			d.Logger.Error("validating url", "err", err)
			writeError(w, http.StatusInternalServerError, "internal", "Something went wrong. Please try again.")
			return
		}

		blocked, err := d.Links.IsBlocked(r.Context(), target.Domains())
		if err != nil {
			d.Logger.Error("checking blocklist", "err", err)
			writeError(w, http.StatusInternalServerError, "internal", "Something went wrong. Please try again.")
			return
		}
		if blocked {
			refuseDomain(w)
			return
		}

		if !keyConfirmed(w, r, d) {
			return
		}

		token, tokenHash, err := newManageToken()
		if err != nil {
			d.Logger.Error("making manage token", "err", err)
			writeError(w, http.StatusInternalServerError, "internal", "Something went wrong. Please try again.")
			return
		}

		client, ok := limits.Client(r.Context())
		if !ok {
			d.Logger.Error("creating link: no client address")
			writeError(w, http.StatusInternalServerError, "internal", "Something went wrong. Please try again.")
			return
		}

		now := d.Now().UTC()
		var expires *time.Time
		if d.Caps.ExpireAfter > 0 {
			// Postgres keeps microseconds, so the reply matches what's stored.
			t := now.Add(d.Caps.ExpireAfter).Truncate(time.Microsecond)
			expires = &t
		}

		link, err := insertWithFreshCode(r, d, store.NewLink{
			TargetURL:       target.URL,
			TargetHost:      target.Host,
			Domains:         target.Domains(),
			ManageTokenHash: tokenHash,
			ExpiresAt:       expires,
			CreatorIPHash:   limits.CreatorHash(d.CreatorKey, client),
			InviteHash:      inviteHash,
		}, store.Caps{Day: utcDay(now), Daily: d.Caps.Daily, Stored: d.Caps.Stored})
		switch {
		case errors.Is(err, store.ErrInviteInvalid):
			refuseInvite(w, d)
			return
		case errors.Is(err, store.ErrBlocked):
			refuseDomain(w)
			return
		case errors.Is(err, store.ErrPaused):
			d.countRefused("paused")
			w.Header().Set("Retry-After", strconv.Itoa(pausedRetry))
			writeError(w, http.StatusServiceUnavailable, "creation_paused",
				"Creating new links is paused right now. Existing links still work.")
			return
		case errors.Is(err, store.ErrDailyCap):
			d.countRefused("daily_cap")
			tomorrow := utcDay(now).AddDate(0, 0, 1)
			w.Header().Set("Retry-After", retryAfter(tomorrow.Sub(now)))
			writeError(w, http.StatusServiceUnavailable, "daily_cap_reached",
				"The daily limit for new links has been reached. Please try again tomorrow.")
			return
		case errors.Is(err, store.ErrStorageFull):
			d.countRefused("storage_full")
			w.Header().Set("Retry-After", strconv.Itoa(storageFullRetry))
			writeError(w, http.StatusServiceUnavailable, "storage_full",
				"No more links can be stored right now. Please try again later.")
			return
		}
		if err != nil {
			d.Logger.Error("creating link", "err", err)
			writeError(w, http.StatusInternalServerError, "internal", "Something went wrong. Please try again.")
			return
		}

		// The cache may have just answered "not found" for this code.
		if f, ok := d.Lookup.(missingForgetter); ok {
			f.ForgetMissing(link.Code)
		}

		writeJSON(w, http.StatusCreated, createResponse{
			Code:      link.Code,
			ShortURL:  d.BaseURL + "/" + link.Code,
			ManageURL: d.BaseURL + "/manage/" + link.Code + "#" + token,
			ExpiresAt: link.ExpiresAt,
		})
	}
}

// keyConfirmed refuses to create links with a key that's wrong, or that
// can't be checked yet.
func keyConfirmed(w http.ResponseWriter, r *http.Request, d Deps) bool {
	ctx, cancel := context.WithTimeout(r.Context(), d.KeyWait)
	defer cancel()
	if err := d.Key.Confirm(ctx); err != nil {
		d.countRefused("key_check")
		d.Logger.Error("creating link: key not confirmed", "err", err)
		writeUnavailable(w)
		return false
	}
	return true
}

// checkInvite returns the hash to use up along with the insert, or nil when
// no invite is needed. If the mode can't be read, nothing is created.
func checkInvite(w http.ResponseWriter, r *http.Request, d Deps, typed string) (hash []byte, ok bool) {
	required, err := d.Invites.Required(r.Context())
	if err != nil {
		d.Logger.Error("reading invite mode", "err", err)
		writeUnavailable(w)
		return nil, false
	}
	if !required {
		return nil, true
	}
	hash, ok = invites.Hash(typed)
	if !ok {
		refuseInvite(w, d)
	}
	return hash, ok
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
// CODEGEN_KEY was changed after links were made, so this rarely loops.
func insertWithFreshCode(r *http.Request, d Deps, l store.NewLink, c store.Caps) (store.Link, error) {
	for range d.CreateAttempts {
		id, err := d.Links.NextID(r.Context())
		if err != nil {
			return store.Link{}, err
		}
		if d.Issued != nil {
			d.Issued.Saw(id)
		}
		code, err := d.Codes.Code(id)
		if errors.Is(err, codegen.ErrReserved) {
			continue
		}
		if err != nil {
			return store.Link{}, err
		}

		l.ID, l.Code = id, code
		link, err := d.Links.Insert(r.Context(), l, c)
		if errors.Is(err, store.ErrCodeTaken) {
			continue
		}
		return link, err
	}
	return store.Link{}, errNoFreeCode
}

// newManageToken returns a 256-bit random token and its SHA-256 hash. Only
// the hash is stored. A fast hash is fine because the token is fully random,
// so there's nothing to guess.
func newManageToken() (token string, hash []byte, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	token = base64.RawURLEncoding.EncodeToString(b)
	return token, hashToken(token), nil
}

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
