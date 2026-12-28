package httpapi

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/PjnSai/shortlink/internal/cache"
	"github.com/PjnSai/shortlink/internal/store"
)

type manageResponse struct {
	Code      string          `json:"code"`
	ShortURL  string          `json:"short_url"`
	TargetURL string          `json:"target_url"`
	Status    string          `json:"status"`
	CreatedAt time.Time       `json:"created_at"`
	ExpiresAt *time.Time      `json:"expires_at"`
	EraseAt   *time.Time      `json:"erase_at"`
	Clicks    int64           `json:"total_clicks"`
	Previews  int64           `json:"total_previews"`
	Days      []dayCount      `json:"days"`
	Referrers []referrerCount `json:"referrers"`
}

type dayCount struct {
	Day      string `json:"day"`
	Clicks   int64  `json:"clicks"`
	Previews int64  `json:"previews"`
}

type referrerCount struct {
	Host   string `json:"host"`
	Clicks int64  `json:"clicks"`
}

func handleManage(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		code, tokenHash, ok := manageKey(w, r, d)
		if !ok {
			return
		}
		link, err := d.Links.ByToken(r.Context(), code, tokenHash)
		if err != nil {
			manageError(w, d, "finding link to manage", err)
			return
		}

		// Today and the days before it, in UTC like the stored totals.
		from := utcDay(d.Now()).AddDate(0, 0, 1-d.StatsDays)
		stats, err := d.Links.Stats(r.Context(), link.ID, from, d.TopReferrers)
		if err != nil {
			manageError(w, d, "reading stats", err)
			return
		}

		resp := manageResponse{
			Code:      link.Code,
			ShortURL:  d.BaseURL + "/" + link.Code,
			TargetURL: link.TargetURL,
			Status:    link.Status,
			CreatedAt: link.CreatedAt,
			ExpiresAt: link.ExpiresAt,
			EraseAt:   d.eraseAt(link.DisabledAt, link.HoldUntil),
			Clicks:    stats.Clicks,
			Previews:  stats.Previews,
			Days:      everyDay(from, d.StatsDays, stats.Days),
			Referrers: make([]referrerCount, 0, len(stats.Referrers)),
		}
		for _, ref := range stats.Referrers {
			resp.Referrers = append(resp.Referrers, referrerCount(ref))
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

// everyDay fills in the days nobody clicked, so a chart has no gaps.
func everyDay(from time.Time, n int, stored []store.DayTotal) []dayCount {
	byDay := make(map[string]store.DayTotal, len(stored))
	for _, s := range stored {
		byDay[s.Day.Format(time.DateOnly)] = s
	}
	out := make([]dayCount, n)
	for i := range out {
		day := from.AddDate(0, 0, i).Format(time.DateOnly)
		out[i] = dayCount{Day: day, Clicks: byDay[day].Clicks, Previews: byDay[day].Previews}
	}
	return out
}

func handleDelete(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		code, tokenHash, ok := manageKey(w, r, d)
		if !ok {
			return
		}
		// Checked before the delete, which starts by clearing the cache:
		// without the token nobody should be able to do that.
		link, err := d.Links.ByToken(r.Context(), code, tokenHash)
		if err == nil && link.Status == store.StatusDisabled {
			err = store.ErrDisabled
		}
		if err == nil {
			err = d.Deleter.Delete(r.Context(), code, tokenHash)
			if errors.Is(err, store.ErrDisabled) {
				// Disabled since it was read, so read when.
				if now, readErr := d.Links.ByToken(r.Context(), code, tokenHash); readErr == nil {
					link = now
				}
			}
		}
		if errors.Is(err, store.ErrDisabled) {
			writeDisabled(w, d.eraseAt(link.DisabledAt, link.HoldUntil))
			return
		}
		if err != nil {
			manageError(w, d, "deleting link", err)
			return
		}
		writeNoContent(w)
	}
}

type disabledBody struct {
	errorBody
	EraseAt *time.Time `json:"erase_at"`
}

// writeDisabled refuses a delete and says when the link will go anyway.
func writeDisabled(w http.ResponseWriter, eraseAt *time.Time) {
	message := "This link has been disabled, so it can't be deleted."
	if eraseAt != nil {
		message += " It will be erased after " + eraseAt.UTC().Format("2 January 2006") + "."
	}
	writeJSON(w, http.StatusConflict, disabledBody{errorBody{"link_disabled", message}, eraseAt})
}

type rotateRequest struct {
	NewToken string `json:"new_token"`
}

// handleRotate takes the new token from the browser, which has already shown
// it to the user. If the reply gets lost, they still have the working link.
func handleRotate(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		code, tokenHash, ok := manageKey(w, r, d)
		if !ok {
			return
		}
		var req rotateRequest
		if !decodeJSON(w, r, &req) {
			return
		}
		if !validToken(req.NewToken) {
			writeError(w, http.StatusBadRequest, "invalid_token", "The new key must be 32 random bytes in base64url.")
			return
		}
		newHash := hashToken(req.NewToken)
		if bytes.Equal(newHash, tokenHash) {
			writeError(w, http.StatusBadRequest, "invalid_token", "The new key must be different from the old one.")
			return
		}
		if err := d.Links.RotateToken(r.Context(), code, tokenHash, newHash); err != nil {
			manageError(w, d, "rotating manage token", err)
			return
		}
		writeNoContent(w)
	}
}

// manageKey reads the code and token from a request. Anything that can't
// match a link gets the same 404 as a wrong token, without a database query.
func manageKey(w http.ResponseWriter, r *http.Request, d Deps) (code string, tokenHash []byte, ok bool) {
	code = r.PathValue("code")
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") || !validToken(token) || !d.possibleCode(code) {
		writeNoSuchLink(w)
		return "", nil, false
	}
	return code, hashToken(token), true
}

// validToken checks for exactly what newManageToken makes.
func validToken(s string) bool {
	if len(s) != base64.RawURLEncoding.EncodedLen(32) {
		return false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == 32
}

func manageError(w http.ResponseWriter, d Deps, doing string, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeNoSuchLink(w)
	case errors.Is(err, cache.ErrNotCleared):
		d.Logger.Warn(doing, "err", err)
		writeUnavailable(w)
	default:
		d.Logger.Error(doing, "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "Something went wrong. Please try again.")
	}
}

func writeNoSuchLink(w http.ResponseWriter) {
	writeError(w, http.StatusNotFound, "not_found", "There's no link with this code and key.")
}

func writeNoContent(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

type configResponse struct {
	InviteRequired bool `json:"invite_required"`
	CreationPaused bool `json:"creation_paused"`
}

// handleConfig tells the frontend which fields the create form needs, and
// whether to show it at all.
func handleConfig(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		required, err := d.Invites.Required(r.Context())
		if err != nil {
			d.Logger.Error("reading invite mode", "err", err)
			writeUnavailable(w)
			return
		}
		paused, err := d.Paused.CreationPaused(r.Context())
		if err != nil {
			d.Logger.Error("reading creation pause", "err", err)
			writeUnavailable(w)
			return
		}
		writeJSON(w, http.StatusOK, configResponse{InviteRequired: required, CreationPaused: paused})
	}
}
