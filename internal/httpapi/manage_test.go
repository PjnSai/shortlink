package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PjnSai/shortlink/internal/cache"
	"github.com/PjnSai/shortlink/internal/codegen"
	"github.com/PjnSai/shortlink/internal/invites"
	"github.com/PjnSai/shortlink/internal/limits"
	"github.com/PjnSai/shortlink/internal/store"
)

func (f *fakeLinks) ByToken(_ context.Context, code string, tokenHash []byte) (store.Link, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lookups++
	if f.err != nil {
		return store.Link{}, f.err
	}
	l, ok := f.links[code]
	if !ok || !bytes.Equal(f.hashes[code], tokenHash) {
		return store.Link{}, store.ErrNotFound
	}
	return l, nil
}

func (f *fakeLinks) Stats(_ context.Context, _ int64, from time.Time, top int) (store.Stats, error) {
	return store.Stats{
		Clicks: 40, Previews: 3,
		Days:      []store.DayTotal{{Day: from, Clicks: 1}, {Day: from.AddDate(0, 0, 29), Clicks: 9, Previews: 2}},
		Referrers: []store.RefTotal{{Host: fmt.Sprintf("top%d.example", top), Clicks: 6}},
	}, nil
}

func (f *fakeLinks) RotateToken(ctx context.Context, code string, oldHash, newHash []byte) error {
	if _, err := f.ByToken(ctx, code, oldHash); err != nil {
		return err
	}
	f.hashes[code] = newHash
	return nil
}

func (f *fakeLinks) Delete(ctx context.Context, code string, tokenHash []byte) error {
	if _, err := f.ByToken(ctx, code, tokenHash); err != nil {
		return err
	}
	delete(f.links, code)
	return nil
}

type fakeInviteMode struct {
	on  bool
	err error
}

func (f *fakeInviteMode) Required(context.Context) (bool, error) { return f.on, f.err }

// testToken is a well-formed manage token made of one repeated byte.
func testToken(b byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
}

func (f *fakeLinks) addManaged(code, token, status string) {
	f.add(code, "https://example.com/"+code, status, nil)
	f.hashes[code] = hashToken(token)
}

func manage(h http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/api/v1/manage/"+path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func rotateJSON(token string) string { return `{"new_token":"` + token + `"}` }

func TestManageShowsStats(t *testing.T) {
	links := newFakeLinks()
	links.addManaged("abc1234", testToken(1), store.StatusActive)
	rec := manage(NewRouter(testDeps(nil, links)), http.MethodGet, "abc1234", testToken(1), "")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status %d, headers %v", rec.Code, rec.Header())
	}
	var got manageResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.ShortURL != "https://sho.rt/abc1234" || got.TargetURL != "https://example.com/abc1234" || got.Status != "active" || got.Clicks != 40 || got.Previews != 3 {
		t.Errorf("got %+v", got)
	}
	// 30 days ending today, with the empty ones filled in.
	if len(got.Days) != 30 || got.Days[0] != (dayCount{"2026-11-16", 1, 0}) || got.Days[1] != (dayCount{"2026-11-17", 0, 0}) || got.Days[29] != (dayCount{"2026-12-15", 9, 2}) {
		t.Errorf("days = %+v", got.Days)
	}
	if len(got.Referrers) != 1 || got.Referrers[0].Host != "top10.example" {
		t.Errorf("referrers = %+v", got.Referrers)
	}
}

func TestManageNeedsTheRightToken(t *testing.T) {
	links := newFakeLinks()
	links.addManaged("aaa1234", testToken(1), store.StatusActive)
	links.addManaged("bbb1234", testToken(2), store.StatusActive)
	links.addManaged("off1234", testToken(3), store.StatusDisabled)
	h := NewRouter(testDeps(nil, links))
	want := manage(h, http.MethodGet, "nope123", testToken(1), "").Body.String()

	for _, tt := range []struct{ name, code, token string }{
		{"another link's token", "bbb1234", testToken(1)},
		{"wrong token", "aaa1234", testToken(9)},
		{"wrong token on a disabled link", "off1234", testToken(9)},
		{"no token", "aaa1234", ""},
		{"not a token", "aaa1234", "hello"},
		{"not a code", "a-b", testToken(1)},
	} {
		for _, r := range []struct{ method, suffix, body string }{
			{http.MethodGet, "", ""},
			{http.MethodDelete, "", ""},
			{http.MethodPost, "/rotate", rotateJSON(testToken(8))},
		} {
			rec := manage(h, r.method, tt.code+r.suffix, tt.token, r.body)
			if rec.Code != http.StatusNotFound || rec.Body.String() != want {
				t.Errorf("%s, %s%s: %d %s, want the same 404 as an unknown code", tt.name, r.method, r.suffix, rec.Code, rec.Body.String())
			}
		}
	}
	if len(links.links) != 3 || !bytes.Equal(links.hashes["bbb1234"], hashToken(testToken(2))) {
		t.Error("a refused request changed something")
	}
}

func TestMalformedTokensSkipTheDatabase(t *testing.T) {
	links := newFakeLinks()
	h := NewRouter(testDeps(nil, links))
	good := testToken(1)
	for _, token := range []string{"", "x", good + "A", good[:42], good[:42] + "+", good[:42] + "=", good[:42] + "F"} {
		manage(h, http.MethodGet, "abc1234", token, "")
	}
	if links.lookups != 0 {
		t.Errorf("%d lookups for tokens that can't be real", links.lookups)
	}
}

func TestRotate(t *testing.T) {
	links := newFakeLinks()
	links.addManaged("abc1234", testToken(1), store.StatusActive)
	h := NewRouter(testDeps(nil, links))

	for name, body := range map[string]string{
		"too short":    rotateJSON("abc"),
		"not base64":   rotateJSON(strings.Repeat("!", 43)),
		"same as now":  rotateJSON(testToken(1)),
		"missing":      `{}`,
		"extra fields": `{"new_token":"` + testToken(2) + `","code":"zzz1234"}`,
	} {
		if rec := manage(h, http.MethodPost, "abc1234/rotate", testToken(1), body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", name, rec.Code)
		}
	}

	rec := manage(h, http.MethodPost, "abc1234/rotate", testToken(1), rotateJSON(testToken(2)))
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("status %d, body %s", rec.Code, rec.Body.String())
	}
	if rec := manage(h, http.MethodGet, "abc1234", testToken(1), ""); rec.Code != http.StatusNotFound {
		t.Errorf("old token: status %d, want 404", rec.Code)
	}
	if rec := manage(h, http.MethodGet, "abc1234", testToken(2), ""); rec.Code != http.StatusOK {
		t.Errorf("new token: status %d, want 200", rec.Code)
	}
}

type fakeDeleter struct {
	err   error
	calls int
}

func (f *fakeDeleter) Delete(context.Context, string, []byte) error {
	f.calls++
	return f.err
}

func TestDelete(t *testing.T) {
	links := newFakeLinks()
	links.addManaged("abc1234", testToken(1), store.StatusActive)
	h := NewRouter(testDeps(nil, links))
	if rec := manage(h, http.MethodDelete, "abc1234", testToken(1), ""); rec.Code != http.StatusNoContent {
		t.Fatalf("status %d", rec.Code)
	}
	if rec := get(t, h, http.MethodGet, "/abc1234"); rec.Code != http.StatusNotFound {
		t.Errorf("redirect after deleting: status %d, want 404", rec.Code)
	}
}

func TestDeleteRefusals(t *testing.T) {
	tests := []struct {
		name, status, token string
		deleteErr           error
		want                int
		code                string
		calls               int
	}{
		{"disabled link", store.StatusDisabled, testToken(1), nil, http.StatusConflict, "link_disabled", 0},
		{"disabled during the delete", store.StatusActive, testToken(1), store.ErrDisabled, http.StatusConflict, "link_disabled", 1},
		{"redis can't be cleared", store.StatusActive, testToken(1), fmt.Errorf("%w: dial tcp 10.0.0.9", cache.ErrNotCleared), http.StatusServiceUnavailable, "unavailable", 1},
		{"database error", store.StatusActive, testToken(1), errors.New("dial tcp 10.0.0.9"), http.StatusInternalServerError, "internal", 1},
		// The deleter starts by clearing the cache, so it mustn't run.
		{"wrong token", store.StatusActive, testToken(2), nil, http.StatusNotFound, "not_found", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			links := newFakeLinks()
			links.addManaged("abc1234", testToken(1), tt.status)
			d := testDeps(nil, links)
			del := &fakeDeleter{err: tt.deleteErr}
			d.Deleter = del
			rec := manage(NewRouter(d), http.MethodDelete, "abc1234", tt.token, "")
			if rec.Code != tt.want || decodeError(t, rec).Error != tt.code {
				t.Errorf("got %d %s, want %d %s", rec.Code, rec.Body.String(), tt.want, tt.code)
			}
			if strings.Contains(rec.Body.String(), "10.0.0.9") {
				t.Error("the reply leaks the internal error")
			}
			if tt.want == http.StatusServiceUnavailable {
				wantRetryAfter(t, rec, 1, 60)
			}
			if del.calls != tt.calls {
				t.Errorf("deleter called %d times, want %d", del.calls, tt.calls)
			}
		})
	}
}

func TestManageIsRateLimited(t *testing.T) {
	links := newFakeLinks()
	links.addManaged("abc1234", testToken(1), store.StatusActive)
	d := testDeps(nil, links)
	d.ManageLimit = limits.NewLimiter(3, time.Hour, time.Hour, 100)
	counters := newFakeCounters()
	d.Counters = counters
	h := NewRouter(d)

	// All three routes share the bucket, so guesses can't be spread out.
	manage(h, http.MethodGet, "abc1234", testToken(9), "")
	manage(h, http.MethodDelete, "abc1234", testToken(9), "")
	manage(h, http.MethodPost, "abc1234/rotate", testToken(9), rotateJSON(testToken(8)))
	rec := manage(h, http.MethodGet, "abc1234", testToken(1), "")
	if rec.Code != http.StatusTooManyRequests || counters.limited["manage"] != 1 {
		t.Errorf("status %d, metric %v; want 429", rec.Code, counters.limited)
	}
	wantRetryAfter(t, rec, 3500, 3600)
}

func TestTokensAndInvitesNeverReachTheLogs(t *testing.T) {
	const code = "ABCD-EFGH-IJKL-MNOP-QRST-2345"
	var logs bytes.Buffer
	links := newFakeLinks()
	links.addManaged("abc1234", testToken(1), store.StatusActive)
	d := testDeps(&logs, links)
	d.Invites = &fakeInviteMode{on: true}
	h := NewRouter(d)

	links.insertErr = store.ErrInviteInvalid
	post(t, h, "application/json", inviteJSON(code))
	links.err = errors.New("connection refused")
	post(t, h, "application/json", inviteJSON(code))
	manage(h, http.MethodGet, "abc1234", testToken(1), "")
	manage(h, http.MethodDelete, "abc1234", testToken(1), "")
	manage(h, http.MethodPost, "abc1234/rotate", testToken(1), rotateJSON(testToken(2)))

	if !strings.Contains(logs.String(), "connection refused") {
		t.Fatal("nothing was logged, so this test proves nothing")
	}
	for _, secret := range []string{testToken(1), testToken(2), code, strings.ReplaceAll(code, "-", "")} {
		if strings.Contains(logs.String(), secret) {
			t.Errorf("logs contain %q", secret)
		}
	}
}

func inviteJSON(code string) string {
	b, _ := json.Marshal(map[string]string{"url": "https://example.com/", "invite_code": code})
	return string(b)
}

func TestCreateWithInviteMode(t *testing.T) {
	const code = "ABCD-EFGH-IJKL-MNOP-QRST-2345"
	hash, _ := invites.Hash(code)

	t.Run("on, good code", func(t *testing.T) {
		links := newFakeLinks()
		d := testDeps(nil, links)
		d.Invites = &fakeInviteMode{on: true}
		if rec := post(t, NewRouter(d), "application/json", inviteJSON(strings.ToLower(code))); rec.Code != http.StatusCreated {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		if !bytes.Equal(links.lastNew.InviteHash, hash) {
			t.Error("the store wasn't given the code's hash to check")
		}
	})

	t.Run("on, every refusal looks the same", func(t *testing.T) {
		var replies []string
		for _, body := range []string{createJSON("https://example.com/"), inviteJSON(""), inviteJSON("nonsense"), inviteJSON(code)} {
			links := newFakeLinks()
			links.insertErr = store.ErrInviteInvalid // what the store says for a wrong, expired, revoked or used-up code
			d := testDeps(nil, links)
			d.Invites = &fakeInviteMode{on: true}
			counters := newFakeCounters()
			d.Counters = counters
			rec := post(t, NewRouter(d), "application/json", body)
			if rec.Code != http.StatusForbidden || len(links.links) != 0 || counters.refused["invite"] != 1 {
				t.Errorf("%s: status %d, refused %v", body, rec.Code, counters.refused)
			}
			replies = append(replies, rec.Body.String())
		}
		for _, r := range replies {
			if r != replies[0] {
				t.Errorf("replies differ: %q", replies)
			}
		}
	})

	t.Run("off, the code is ignored", func(t *testing.T) {
		links := newFakeLinks()
		if rec := post(t, NewRouter(testDeps(nil, links)), "application/json", inviteJSON(code)); rec.Code != http.StatusCreated {
			t.Fatalf("status %d", rec.Code)
		}
		if links.lastNew.InviteHash != nil {
			t.Error("a use would be counted while invite mode is off")
		}
	})

	t.Run("unreadable, nothing is created", func(t *testing.T) {
		links := newFakeLinks()
		d := testDeps(nil, links)
		d.Invites = &fakeInviteMode{err: errors.New("database down")}
		rec := post(t, NewRouter(d), "application/json", inviteJSON(code))
		if rec.Code != http.StatusServiceUnavailable || links.inserts != 0 || links.nextID != 0 {
			t.Errorf("status %d, %d inserts", rec.Code, links.inserts)
		}
		wantRetryAfter(t, rec, 1, 60)
	})
}

func TestConfigRoute(t *testing.T) {
	mode := &fakeInviteMode{on: true}
	d := testDeps(nil, newFakeLinks())
	d.Invites = mode
	pause := &fakeControls{}
	d.Paused = pause
	d.RedirectLimit = limits.NewLimiter(4, time.Hour, time.Hour, 100)
	h := NewRouter(d)
	rec := get(t, h, http.MethodGet, "/api/v1/config")
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"invite_required":true,"creation_paused":false}` {
		t.Errorf("got %d %s", rec.Code, rec.Body.String())
	}
	pause.paused = true
	if rec := get(t, h, http.MethodGet, "/api/v1/config"); !strings.Contains(rec.Body.String(), `"creation_paused":true`) {
		t.Errorf("paused: %s", rec.Body.String())
	}
	pause.err = errors.New("database down")
	if rec := get(t, h, http.MethodGet, "/api/v1/config"); rec.Code != http.StatusServiceUnavailable || strings.Contains(rec.Body.String(), "database") {
		t.Errorf("unreadable pause: %d %s", rec.Code, rec.Body.String())
	}
	mode.err = errors.New("database down")
	if rec := get(t, h, http.MethodGet, "/api/v1/config"); rec.Code != http.StatusServiceUnavailable || strings.Contains(rec.Body.String(), "database") {
		t.Errorf("unreadable mode: %d %s", rec.Code, rec.Body.String())
	}
	if rec := get(t, h, http.MethodGet, "/api/v1/config"); rec.Code != http.StatusTooManyRequests {
		t.Errorf("past the limit: status %d, want 429", rec.Code)
	}
}

func TestNeverIssuedCodesSkipTheDatabase(t *testing.T) {
	links := newFakeLinks()
	links.nextID = 50
	d := testDeps(nil, links)
	d.Issued = codegen.NewIssued(d.Codes, 100)
	d.Issued.Start(50)
	counters := newFakeCounters()
	d.Counters = counters
	h := NewRouter(d)
	codeFor := func(id int64) string {
		code, err := d.Codes.Code(id)
		if err != nil {
			t.Fatal(err)
		}
		return code
	}

	if rec := get(t, h, http.MethodGet, "/"+codeFor(5000)); rec.Code != http.StatusNotFound {
		t.Errorf("status %d, want 404", rec.Code)
	}
	manage(h, http.MethodGet, codeFor(5000), testToken(1), "")
	if links.lookups != 0 || counters.neverIssued != 2 {
		t.Errorf("%d lookups, metric %d; want 0 and 2", links.lookups, counters.neverIssued)
	}
	get(t, h, http.MethodGet, "/"+codeFor(150))
	if links.lookups != 1 {
		t.Errorf("a code inside the margin wasn't looked up")
	}

	// Ids can jump well past the margin while the server runs.
	links.nextID = 3000
	rec := post(t, h, "application/json", createJSON("https://example.com/new"))
	var made createResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &made); err != nil {
		t.Fatal(err)
	}
	if rec := get(t, h, http.MethodGet, "/"+made.Code); rec.Code != http.StatusFound {
		t.Errorf("a link this server just made: status %d, want 302", rec.Code)
	}
}

type fakeKeyCheck struct {
	err  error
	hang bool
}

func (f *fakeKeyCheck) Confirm(ctx context.Context) error {
	if f.hang {
		<-ctx.Done()
		return ctx.Err()
	}
	return f.err
}

func TestNoLinksAreMadeUntilTheKeyIsConfirmed(t *testing.T) {
	for name, key := range map[string]*fakeKeyCheck{
		"wrong key":        {err: codegen.ErrKeyMismatch},
		"database down":    {err: errors.New("connection refused")},
		"check still busy": {hang: true},
	} {
		t.Run(name, func(t *testing.T) {
			links := newFakeLinks()
			counters := newFakeCounters()
			d := testDeps(nil, links)
			d.Key, d.Counters = key, counters
			h := NewRouter(d)

			started := time.Now()
			rec := post(t, h, "application/json", `{"url":"https://example.com/a"}`)
			if took := time.Since(started); took > time.Second {
				t.Errorf("took %v, want about 50ms", took)
			}
			if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
				t.Errorf("status %d, Retry-After %q; want 503 with a retry time", rec.Code, rec.Header().Get("Retry-After"))
			}
			if strings.Contains(rec.Body.String(), "KEY") {
				t.Errorf("the reply gives away the reason: %s", rec.Body)
			}
			if len(links.links) != 0 {
				t.Error("a link was made")
			}
			if counters.refused["key_check"] != 1 {
				t.Errorf("refused = %v", counters.refused)
			}
		})
	}
}
