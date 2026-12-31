package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"strings"

	"github.com/PjnSai/shortlink/internal/store"
)

// idempotencyKey reads the optional Idempotency-Key header: a version 4 UUID,
// with or without quotes. It returns "" when there's no header. Anything else
// is refused rather than ignored, because the client would think it was safe
// to repeat the request, and because a key that can be guessed would let a
// stranger fetch the manage link.
func idempotencyKey(r *http.Request) (key string, ok bool) {
	values := r.Header.Values("Idempotency-Key")
	if len(values) == 0 {
		return "", true
	}
	if len(values) > 1 {
		return "", false
	}
	key = strings.TrimSpace(values[0])
	if len(key) >= 2 && key[0] == '"' && key[len(key)-1] == '"' {
		key = key[1 : len(key)-1]
	}
	// One UUID can be written in either case, so they have to match.
	key = strings.ToLower(key)
	return key, isUUIDv4(key)
}

// isUUIDv4 expects lower case.
func isUUIDv4(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		case 14: // version
			if c != '4' {
				return false
			}
		case 19: // variant
			if c != '8' && c != '9' && c != 'a' && c != 'b' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

func hashIdempotencyKey(key string) []byte {
	sum := sha256.Sum256([]byte(key))
	return sum[:]
}

// rotatedResponse is for a link whose manage key has been changed since: the
// first manage link no longer works, and only its owner has the new one.
type rotatedResponse struct {
	createResponse
	ManageURL *string `json:"manage_url"`
}

// replay answers a create whose idempotency key has been used already. It
// returns false, having written nothing, if the key is new.
func replay(ctx context.Context, w http.ResponseWriter, d Deps, key, target string) bool {
	first, err := d.Links.ByIdempotencyKey(ctx, hashIdempotencyKey(key), d.IdempotencyRetention)
	if errors.Is(err, store.ErrNotFound) {
		return false
	}
	if err != nil {
		d.Logger.Error("looking up idempotency key", "err", err)
		writeUnavailable(w)
		return true
	}
	// The URL of a deleted link is gone once its record has been erased.
	if first.TargetURL != target && first.TargetURL != "" {
		d.countRefused("key_reused")
		writeError(w, http.StatusUnprocessableEntity, "idempotency_key_reused",
			"This Idempotency-Key was used for a different link. Send a new one.")
		return true
	}
	if first.Deleted {
		d.countRefused("link_deleted")
		writeError(w, http.StatusGone, "link_deleted",
			"This link was made and has been deleted since. To make a new one, send a new Idempotency-Key.")
		return true
	}
	// With the wrong CODEGEN_KEY the token would come out wrong, and it would
	// look as if the creator had changed it.
	if err := d.confirmKey(ctx); err != nil {
		refuseKey(w, d, err)
		return true
	}

	resp := d.created(first.Link)
	token := d.Codes.ManageToken(key, first.Code)
	w.Header().Set("Idempotency-Replayed", "true")
	if !bytes.Equal(hashToken(token), first.ManageTokenHash) {
		writeJSON(w, http.StatusCreated, rotatedResponse{createResponse: resp})
		return true
	}
	resp.ManageURL = d.manageURL(first.Code, token)
	writeJSON(w, http.StatusCreated, resp)
	return true
}
