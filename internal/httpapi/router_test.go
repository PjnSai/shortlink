package httpapi

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fakeDB struct {
	err   error
	block bool
	calls int
}

func (f *fakeDB) Ping(ctx context.Context) error {
	f.calls++
	if f.block {
		<-ctx.Done()
		return ctx.Err()
	}
	return f.err
}

func newTestRouter(db Pinger) http.Handler {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return NewRouter(logger, db, 50*time.Millisecond)
}

func get(t *testing.T, h http.Handler, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestHealthzNeverTouchesDatabase(t *testing.T) {
	db := &fakeDB{err: errors.New("down")}
	rec := get(t, newTestRouter(db), http.MethodGet, "/healthz")

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
	if got := strings.TrimSpace(rec.Body.String()); got != `{"status":"ok"}` {
		t.Errorf("body = %s", got)
	}
	if db.calls != 0 {
		t.Errorf("database pinged %d times, want 0", db.calls)
	}
}

func TestReadyzWhenDatabaseIsUp(t *testing.T) {
	rec := get(t, newTestRouter(&fakeDB{}), http.MethodGet, "/readyz")
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
}

func TestReadyzHidesTheReason(t *testing.T) {
	db := &fakeDB{err: errors.New("password authentication failed for user shortlink_app")}
	rec := get(t, newTestRouter(db), http.MethodGet, "/readyz")

	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "password") || strings.Contains(rec.Body.String(), "shortlink_app") {
		t.Errorf("response leaks the database error: %s", rec.Body.String())
	}
}

func TestReadyzGivesUpOnASlowDatabase(t *testing.T) {
	start := time.Now()
	rec := get(t, newTestRouter(&fakeDB{block: true}), http.MethodGet, "/readyz")

	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", rec.Code)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("took %v, want it to stop after the 50ms timeout", elapsed)
	}
}

func TestHealthResponsesAreNotCached(t *testing.T) {
	for _, path := range []string{"/healthz", "/readyz"} {
		rec := get(t, newTestRouter(&fakeDB{}), http.MethodGet, path)
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s Cache-Control = %q, want no-store", path, got)
		}
		if got := rec.Header().Get("Content-Type"); got != "application/json" {
			t.Errorf("%s Content-Type = %q, want application/json", path, got)
		}
	}
}

func TestWrongMethodIsRejected(t *testing.T) {
	rec := get(t, newTestRouter(&fakeDB{}), http.MethodPost, "/healthz")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", rec.Code)
	}
}

func TestUnknownPathIs404(t *testing.T) {
	rec := get(t, newTestRouter(&fakeDB{}), http.MethodGet, "/nope")
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}
