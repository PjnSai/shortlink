package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PjnSai/shortlink/internal/codegen"
	"github.com/PjnSai/shortlink/internal/limits"
	"github.com/PjnSai/shortlink/internal/store"
	"github.com/PjnSai/shortlink/internal/validate"
)

const (
	uuidA = "8e03978e-40d5-43e8-bc93-6894a57f9324"
	uuidB = "1b4e28ba-2fa1-41d2-883f-0016d3cca427"
)

func (f *fakeLinks) ByIdempotencyKey(ctx context.Context, keyHash []byte, _ time.Duration) (store.FirstLink, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return store.FirstLink{}, f.err
	}
	first, ok := f.keys[string(keyHash)]
	if !ok {
		return store.FirstLink{}, store.ErrNotFound
	}
	// Changes made since, as the database would show them.
	if l, ok := f.links[first.Code]; ok {
		first.Link, first.ManageTokenHash = l, f.hashes[first.Code]
	}
	return first, ctx.Err()
}

// createWith sends a create with any number of Idempotency-Key headers.
func createWith(h http.Handler, body string, keys ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/links", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for _, k := range keys {
		req.Header.Add("Idempotency-Key", k)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func wantCreated(t *testing.T, rec *httptest.ResponseRecorder, replayed bool) rotatedResponse {
	t.Helper()
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Idempotency-Replayed") == "true"; got != replayed {
		t.Errorf("Idempotency-Replayed = %q, want replayed %v", rec.Header().Get("Idempotency-Replayed"), replayed)
	}
	var resp rotatedResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func wantRefused(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d: %s", rec.Code, status, rec.Body.String())
	}
	if e := decodeError(t, rec); e.Error != code {
		t.Errorf("error = %q, want %q", e.Error, code)
	}
}

func TestRepeatedCreateGivesTheFirstLink(t *testing.T) {
	links := newFakeLinks()
	d := testDeps(nil, links)
	d.Caps.ExpireAfter = 30 * 24 * time.Hour
	h := NewRouter(d)

	first := createWith(h, createJSON("https://example.com/page"), uuidA)
	made := wantCreated(t, first, false)
	if made.ManageURL == nil || made.Status != store.StatusActive {
		t.Fatalf("first reply = %s", first.Body.String())
	}
	for _, tt := range []struct{ name, url, key string }{
		{"same", "https://example.com/page", uuidA},
		{"quoted", "https://example.com/page", `"` + uuidA + `"`},
		{"upper case", "https://example.com/page", strings.ToUpper(uuidA)},
		{"same URL once it's cleaned up", " https://EXAMPLE.com/page ", uuidA},
	} {
		t.Run(tt.name, func(t *testing.T) {
			again := createWith(h, createJSON(tt.url), tt.key)
			wantCreated(t, again, true)
			if again.Body.String() != first.Body.String() {
				t.Errorf("repeat = %s\nfirst  = %s", again.Body.String(), first.Body.String())
			}
		})
	}
	if links.inserts != 1 || links.nextID != 1 {
		t.Errorf("inserts = %d, ids used = %d, want 1 and 1", links.inserts, links.nextID)
	}

	other := wantCreated(t, createWith(h, createJSON("https://example.com/page"), uuidB), false)
	if other.Code == made.Code || *other.ManageURL == *made.ManageURL {
		t.Error("another key got the same link")
	}
}

func TestManageLinkFromARepeatWorks(t *testing.T) {
	links := newFakeLinks()
	h := NewRouter(testDeps(nil, links))
	createWith(h, createJSON("https://example.com/"), uuidA)
	resp := wantCreated(t, createWith(h, createJSON("https://example.com/"), uuidA), true)

	_, token, _ := strings.Cut(*resp.ManageURL, "#")
	if rec := manage(h, http.MethodGet, resp.Code, token, ""); rec.Code != http.StatusOK {
		t.Fatalf("managing with the repeated token: status %d", rec.Code)
	}

	t.Run("not after its key has been changed", func(t *testing.T) {
		if rec := manage(h, http.MethodPost, resp.Code+"/rotate", token, rotateJSON(testToken(7))); rec.Code != http.StatusNoContent {
			t.Fatalf("rotate: status %d", rec.Code)
		}
		rec := createWith(h, createJSON("https://example.com/"), uuidA)
		if got := wantCreated(t, rec, true); got.ManageURL != nil || got.Code != resp.Code {
			t.Errorf("reply after a rotation = %s", rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), `"manage_url":null`) {
			t.Errorf("manage_url should be null: %s", rec.Body.String())
		}
	})
}

func TestBadIdempotencyKeysAreRefused(t *testing.T) {
	for name, keys := range map[string][]string{
		"empty":              {""},
		"empty quotes":       {`""`},
		"a word":             {"order-5"},
		"version 1":          {"8e03978e-40d5-11e8-bc93-6894a57f9324"},
		"version 7":          {"01a264fe-c81e-7629-95b0-3dcfb3ff2630"},
		"wrong variant":      {"8e03978e-40d5-43e8-cc93-6894a57f9324"},
		"nil uuid":           {"00000000-0000-0000-0000-000000000000"},
		"no hyphens":         {"8e03978e40d543e8bc936894a57f9324"},
		"not hex":            {"8e03978g-40d5-43e8-bc93-6894a57f9324"},
		"one quote":          {`"` + uuidA},
		"braces":             {"{" + uuidA + "}"},
		"too long":           {uuidA + "0"},
		"sent twice":         {uuidA, uuidA},
		"two in one":         {uuidA + ", " + uuidB},
		"look-alike letters": {"8e03978е-40d5-43e8-bc93-6894a57f932"},
	} {
		t.Run(name, func(t *testing.T) {
			links := newFakeLinks()
			counters := newFakeCounters()
			d := testDeps(nil, links)
			d.Counters = counters
			rec := createWith(NewRouter(d), createJSON("https://example.com/"), keys...)
			wantRefused(t, rec, http.StatusBadRequest, "invalid_idempotency_key")
			if len(counters.refused) != 1 || counters.refused["key_invalid"] != 1 {
				t.Errorf("counted as %v, want one key_invalid", counters.refused)
			}
			if links.inserts != 0 || links.nextID != 0 {
				t.Error("a link was made")
			}
		})
	}
}

func TestKeyForAnotherURLIsRefused(t *testing.T) {
	links := newFakeLinks()
	counters := newFakeCounters()
	d := testDeps(nil, links)
	d.Counters = counters
	h := NewRouter(d)
	made := wantCreated(t, createWith(h, createJSON("https://example.com/private-page"), uuidA), false)
	wantCreated(t, createWith(h, createJSON("https://example.com/private-page"), uuidA), true)
	if len(counters.refused) != 0 {
		t.Errorf("a repeat that worked was counted: %v", counters.refused)
	}

	rec := createWith(h, createJSON("https://example.org/"), uuidA)
	wantRefused(t, rec, http.StatusUnprocessableEntity, "idempotency_key_reused")
	if strings.Contains(rec.Body.String(), made.Code) || strings.Contains(rec.Body.String(), "private-page") {
		t.Errorf("the refusal shows the first link: %s", rec.Body.String())
	}
	if len(counters.refused) != 1 || counters.refused["key_reused"] != 1 {
		t.Errorf("counted as %v, want one key_reused", counters.refused)
	}
	if links.inserts != 1 {
		t.Errorf("inserts = %d, want 1", links.inserts)
	}
}

// Whatever would stop a new link now, a repeat still gets the one it made.
func TestRepeatIsAnsweredBeforeTheOtherChecks(t *testing.T) {
	for name, change := range map[string]func(*Deps, *fakeLinks){
		"paused":            func(_ *Deps, l *fakeLinks) { l.insertErr = store.ErrPaused },
		"daily cap":         func(_ *Deps, l *fakeLinks) { l.insertErr = store.ErrDailyCap },
		"storage full":      func(_ *Deps, l *fakeLinks) { l.insertErr = store.ErrStorageFull },
		"domain blocked":    func(_ *Deps, l *fakeLinks) { l.blocked["example.com"] = true },
		"invite needed now": func(d *Deps, _ *fakeLinks) { d.Invites = &fakeInviteMode{on: true} },
		"invite mode unreadable": func(d *Deps, _ *fakeLinks) {
			d.Invites = &fakeInviteMode{err: errors.New("down")}
		},
		"blocklist file changed": func(d *Deps, _ *fakeLinks) {
			urls, err := validate.New(2048, "sho.rt", []string{"example.com"})
			if err != nil {
				panic(err)
			}
			d.URLs = urls
		},
	} {
		t.Run(name, func(t *testing.T) {
			links := newFakeLinks()
			d := testDeps(nil, links)
			first := createWith(NewRouter(d), createJSON("https://example.com/"), uuidA)
			wantCreated(t, first, false)

			change(&d, links)
			h := NewRouter(d)
			again := createWith(h, createJSON("https://example.com/"), uuidA)
			wantCreated(t, again, true)
			if again.Body.String() != first.Body.String() {
				t.Errorf("repeat = %s", again.Body.String())
			}
			if rec := createWith(h, createJSON("https://example.com/"), uuidB); rec.Code < 400 {
				t.Errorf("a new link got through: status %d", rec.Code)
			}
		})
	}
}

func TestRepeatSaysTheLinkIsDisabled(t *testing.T) {
	links := newFakeLinks()
	h := NewRouter(testDeps(nil, links))
	made := wantCreated(t, createWith(h, createJSON("https://example.com/"), uuidA), false)
	l := links.links[made.Code]
	l.Status = store.StatusDisabled
	links.links[made.Code] = l

	if got := wantCreated(t, createWith(h, createJSON("https://example.com/"), uuidA), true); got.Status != store.StatusDisabled {
		t.Errorf("status = %q, want disabled", got.Status)
	}
}

func TestRepeatAfterADelete(t *testing.T) {
	links := newFakeLinks()
	counters := newFakeCounters()
	d := testDeps(nil, links)
	d.Counters = counters
	h := NewRouter(d)
	hash := string(hashIdempotencyKey(uuidA))

	links.keys[hash] = store.FirstLink{Deleted: true, Link: store.Link{TargetURL: "https://example.com/gone"}}
	rec := createWith(h, createJSON("https://example.com/gone"), uuidA)
	wantRefused(t, rec, http.StatusGone, "link_deleted")
	wantRefused(t, createWith(h, createJSON("https://example.org/"), uuidA), http.StatusUnprocessableEntity, "idempotency_key_reused")

	// Its record has been erased, so there's no URL left to compare.
	links.keys[hash] = store.FirstLink{Deleted: true}
	wantRefused(t, createWith(h, createJSON("https://example.com/gone"), uuidA), http.StatusGone, "link_deleted")
	wantRefused(t, createWith(h, createJSON("https://example.org/"), uuidA), http.StatusGone, "link_deleted")
	if links.inserts != 0 {
		t.Errorf("%d links made", links.inserts)
	}
	if len(counters.refused) != 2 || counters.refused["link_deleted"] != 3 || counters.refused["key_reused"] != 1 {
		t.Errorf("counted as %v, want three link_deleted and one key_reused", counters.refused)
	}
}

func TestRepeatWithTheWrongCodegenKey(t *testing.T) {
	links := newFakeLinks()
	d := testDeps(nil, links)
	wantCreated(t, createWith(NewRouter(d), createJSON("https://example.com/"), uuidA), false)

	for _, err := range []error{codegen.ErrKeyMismatch, errors.New("database down")} {
		d.Key = &fakeKeyCheck{err: err}
		rec := createWith(NewRouter(d), createJSON("https://example.com/"), uuidA)
		wantRefused(t, rec, http.StatusServiceUnavailable, "unavailable")
		if rec.Header().Get("Retry-After") == "" || strings.Contains(rec.Body.String(), "manage_url") {
			t.Errorf("reply with the key check failing (%v): %s", err, rec.Body.String())
		}
	}

	d.Key = &fakeKeyCheck{}
	if got := wantCreated(t, createWith(NewRouter(d), createJSON("https://example.com/"), uuidA), true); got.ManageURL == nil {
		t.Error("no manage link once the right key is back")
	}
}

func TestFailuresArentRemembered(t *testing.T) {
	links := newFakeLinks()
	h := NewRouter(testDeps(nil, links))
	links.insertErr = errors.New("connection reset")
	if rec := createWith(h, createJSON("https://example.com/"), uuidA); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	links.insertErr = nil
	wantCreated(t, createWith(h, createJSON("https://example.com/"), uuidA), false)
}

// lateWinner is a store where the same request finishes between this one's
// first look and its insert.
type lateWinner struct {
	*fakeLinks
	refuse error
	looks  int
	first  store.FirstLink
}

func (s *lateWinner) ByIdempotencyKey(context.Context, []byte, time.Duration) (store.FirstLink, error) {
	s.looks++
	if s.looks == 1 {
		return store.FirstLink{}, store.ErrNotFound
	}
	return s.first, nil
}

func (s *lateWinner) Insert(context.Context, store.NewLink, store.Caps) (store.Link, error) {
	return store.Link{}, s.refuse
}

func TestKeyIsLookedUpAgainBeforeRefusing(t *testing.T) {
	first := store.FirstLink{Link: store.Link{Code: "abc1234", TargetURL: "https://example.com/", Status: store.StatusActive}}
	for name, change := range map[string]func(*Deps, *lateWinner){
		"same key":       func(_ *Deps, s *lateWinner) { s.refuse = store.ErrKeyUsed },
		"invite used up": func(_ *Deps, s *lateWinner) { s.refuse = store.ErrInviteInvalid },
		"no invite":      func(d *Deps, _ *lateWinner) { d.Invites = &fakeInviteMode{on: true} },
		"domain blocked": func(_ *Deps, s *lateWinner) { s.blocked["example.com"] = true },
	} {
		t.Run(name, func(t *testing.T) {
			s := &lateWinner{fakeLinks: newFakeLinks(), first: first}
			d := testDeps(nil, s.fakeLinks)
			d.Links = s
			change(&d, s)
			if got := wantCreated(t, createWith(NewRouter(d), createJSON("https://example.com/"), uuidA), true); got.Code != "abc1234" {
				t.Errorf("code = %q", got.Code)
			}
		})
	}
}

func TestRepeatsCountTowardsTheRateLimit(t *testing.T) {
	d := testDeps(nil, newFakeLinks())
	d.CreateLimit = limits.NewLimiter(2, time.Hour, time.Hour, 100)
	h := NewRouter(d)
	createWith(h, createJSON("https://example.com/"), uuidA)
	createWith(h, createJSON("https://example.com/"), uuidA)
	rec := createWith(h, createJSON("https://example.com/"), uuidA)
	wantRefused(t, rec, http.StatusTooManyRequests, "rate_limited")
}

func TestIdempotencyKeyNeverReachesTheLogs(t *testing.T) {
	var logs bytes.Buffer
	links := newFakeLinks()
	d := testDeps(&logs, links)
	d.Key = &fakeKeyCheck{}
	h := NewRouter(d)
	resp := wantCreated(t, createWith(h, createJSON("https://example.com/"), uuidA), false)
	createWith(h, createJSON("https://example.org/"), uuidA)
	createWith(h, createJSON("https://example.org/"), uuidA+"x")
	links.err = errors.New("connection reset")
	createWith(h, createJSON("https://example.com/"), uuidA)
	links.err = nil
	d.Key = &fakeKeyCheck{err: codegen.ErrKeyMismatch}
	createWith(NewRouter(d), createJSON("https://example.com/"), uuidA)

	_, token, _ := strings.Cut(*resp.ManageURL, "#")
	if logs.Len() == 0 {
		t.Fatal("nothing was logged, so this shows nothing")
	}
	if strings.Contains(logs.String(), uuidA) || strings.Contains(logs.String(), token) {
		t.Errorf("logs hold the key or the token:\n%s", logs.String())
	}
	stored := links.lastNew
	if !bytes.Equal(stored.KeyHash, hashIdempotencyKey(uuidA)) || strings.Contains(string(stored.KeyHash), uuidA) {
		t.Error("the key isn't stored as its hash")
	}
}

func TestSlowCreateIsCutOff(t *testing.T) {
	links := &stuckStore{fakeLinks: newFakeLinks()}
	d := testDeps(nil, links.fakeLinks)
	d.Links = links
	d.CreateTimeout = 30 * time.Millisecond
	h := NewRouter(d)
	for _, keys := range [][]string{nil, {uuidA}} {
		start := time.Now()
		rec := createWith(h, createJSON("https://example.com/"), keys...)
		wantRefused(t, rec, http.StatusServiceUnavailable, "unavailable")
		if rec.Header().Get("Retry-After") == "" {
			t.Error("no Retry-After")
		}
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("took %v", took)
		}
	}
}

// stuckStore never answers an insert until it's told to stop.
type stuckStore struct{ *fakeLinks }

func (s *stuckStore) Insert(ctx context.Context, _ store.NewLink, _ store.Caps) (store.Link, error) {
	select {
	case <-ctx.Done():
		return store.Link{}, ctx.Err()
	case <-time.After(10 * time.Second):
		return store.Link{}, errors.New("nobody stopped it")
	}
}
