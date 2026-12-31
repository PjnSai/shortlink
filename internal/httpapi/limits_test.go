package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PjnSai/shortlink/internal/limits"
	"github.com/PjnSai/shortlink/internal/store"
)

type fakeCounters struct {
	mu      sync.Mutex
	limited map[string]int
	refused map[string]int
	// neverIssued counts codes refused without a lookup.
	neverIssued int
	logins      map[string]int
}

func newFakeCounters() *fakeCounters {
	return &fakeCounters{limited: map[string]int{}, refused: map[string]int{}, logins: map[string]int{}}
}

func (c *fakeCounters) RateLimit(route string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.limited[route]++
}

func (c *fakeCounters) CreateRefused(reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.refused[reason]++
}

func (c *fakeCounters) NeverIssuedCode() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.neverIssued++
}

func (c *fakeCounters) AdminLogin(result string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.logins[result]++
}

// send makes a request as if from the given address.
func send(h http.Handler, method, path, from, body string, forwarded ...string) *httptest.ResponseRecorder {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	req.RemoteAddr = from
	for _, f := range forwarded {
		req.Header.Add("X-Forwarded-For", f)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func wantRetryAfter(t *testing.T, rec *httptest.ResponseRecorder, min, max int) {
	t.Helper()
	n, err := strconv.Atoi(rec.Header().Get("Retry-After"))
	if err != nil || n < min || n > max {
		t.Errorf("Retry-After = %q, want a whole number from %d to %d", rec.Header().Get("Retry-After"), min, max)
	}
}

func TestCreateIsRateLimited(t *testing.T) {
	d := testDeps(nil, newFakeLinks())
	d.CreateLimit = limits.NewLimiter(2, time.Hour, time.Hour, 100)
	counters := newFakeCounters()
	d.Counters = counters
	h := NewRouter(d)

	for i := range 2 {
		if rec := send(h, http.MethodPost, "/api/v1/links", "203.0.113.9:5000", createJSON("https://example.com/a")); rec.Code != http.StatusCreated {
			t.Fatalf("create %d inside the burst: status %d", i+1, rec.Code)
		}
	}
	rec := send(h, http.MethodPost, "/api/v1/links", "203.0.113.9:5000", createJSON("https://example.com/a"))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rec.Code)
	}
	if e := decodeError(t, rec); e.Error != "rate_limited" {
		t.Errorf("error = %q, want rate_limited", e.Error)
	}
	wantRetryAfter(t, rec, 3500, 3600)
	if counters.limited["create"] != 1 {
		t.Errorf("rate limit metric = %v", counters.limited)
	}

	// Someone else still gets through.
	if rec := send(h, http.MethodPost, "/api/v1/links", "198.51.100.4:5000", createJSON("https://example.com/b")); rec.Code != http.StatusCreated {
		t.Errorf("another visitor: status %d, want 201", rec.Code)
	}
}

func TestRedirectIsRateLimited(t *testing.T) {
	links := newFakeLinks()
	links.add("abc1234", "https://example.com/", store.StatusActive, nil)
	d := testDeps(nil, links)
	d.RedirectLimit = limits.NewLimiter(2, time.Minute, time.Hour, 100)
	counters := newFakeCounters()
	d.Counters = counters
	h := NewRouter(d)

	// Codes that can't exist use up tokens too, so scanning is slowed down.
	send(h, http.MethodGet, "/abc1234", "203.0.113.9:5000", "")
	send(h, http.MethodGet, "/not-a-code", "203.0.113.9:5000", "")
	lookups := links.lookups
	rec := send(h, http.MethodGet, "/abc1234", "203.0.113.9:5000", "")

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rec.Code)
	}
	if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") || !strings.Contains(rec.Body.String(), "Too many requests") {
		t.Errorf("want the HTML too-many-requests page, got %q", rec.Body.String())
	}
	if rec.Header().Get("Location") != "" {
		t.Error("a limited request still redirected")
	}
	wantRetryAfter(t, rec, 1, 60)
	if links.lookups != lookups {
		t.Error("a limited request still looked the link up")
	}
	if counters.limited["redirect"] != 1 {
		t.Errorf("rate limit metric = %v", counters.limited)
	}
}

func TestSpoofedForwardedForCantDodgeTheLimit(t *testing.T) {
	links := newFakeLinks()
	links.add("abc1234", "https://example.com/", store.StatusActive, nil)

	t.Run("no proxy: the header is ignored", func(t *testing.T) {
		d := testDeps(nil, links)
		d.RedirectLimit = limits.NewLimiter(1, time.Hour, time.Hour, 100)
		h := NewRouter(d)
		send(h, http.MethodGet, "/abc1234", "203.0.113.9:5000", "", "198.51.100.1")
		if rec := send(h, http.MethodGet, "/abc1234", "203.0.113.9:5000", "", "198.51.100.2"); rec.Code != http.StatusTooManyRequests {
			t.Errorf("a new faked header got a fresh bucket: status %d", rec.Code)
		}
	})

	t.Run("one proxy: only the entry it added counts", func(t *testing.T) {
		d := testDeps(nil, links)
		d.TrustProxyHops = 1
		d.RedirectLimit = limits.NewLimiter(1, time.Hour, time.Hour, 100)
		h := NewRouter(d)
		send(h, http.MethodGet, "/abc1234", "10.0.0.5:41000", "", "198.51.100.1, 203.0.113.9")
		if rec := send(h, http.MethodGet, "/abc1234", "10.0.0.5:41000", "", "198.51.100.2, 203.0.113.9"); rec.Code != http.StatusTooManyRequests {
			t.Errorf("a new faked entry got a fresh bucket: status %d", rec.Code)
		}
		// A different real visitor behind the same proxy isn't affected.
		if rec := send(h, http.MethodGet, "/abc1234", "10.0.0.5:41000", "", "203.0.113.10"); rec.Code != http.StatusFound {
			t.Errorf("another visitor behind the proxy: status %d, want 302", rec.Code)
		}
	})
}

// A used-up cap pauses creating links and nothing else (threat D1 follow-up).
func TestCapsOnlyPauseCreation(t *testing.T) {
	tests := []struct {
		err    error
		code   string
		metric string
		wait   int
	}{
		// fixedNow is 12:00 UTC, so the daily cap resets in 12 hours.
		{store.ErrDailyCap, "daily_cap_reached", "daily_cap", 43200},
		{store.ErrStorageFull, "storage_full", "storage_full", 3600},
	}
	for _, tt := range tests {
		t.Run(tt.code, func(t *testing.T) {
			links := newFakeLinks()
			links.add("abc1234", "https://example.com/", store.StatusActive, nil)
			links.insertErr = tt.err
			d := testDeps(nil, links)
			counters := newFakeCounters()
			d.Counters = counters
			h := NewRouter(d)

			rec := send(h, http.MethodPost, "/api/v1/links", "203.0.113.9:5000", createJSON("https://example.com/new"))
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503", rec.Code)
			}
			if e := decodeError(t, rec); e.Error != tt.code {
				t.Errorf("error = %q, want %q", e.Error, tt.code)
			}
			wantRetryAfter(t, rec, tt.wait, tt.wait)
			if counters.refused[tt.metric] != 1 || len(counters.refused) != 1 {
				t.Errorf("refused metric = %v, want %s once", counters.refused, tt.metric)
			}

			if rec := send(h, http.MethodGet, "/abc1234", "203.0.113.9:5000", ""); rec.Code != http.StatusFound {
				t.Errorf("redirect while creation is capped: status %d, want 302", rec.Code)
			}
		})
	}
}

func TestCreatePassesTheCapsAndTheUTCDay(t *testing.T) {
	links := newFakeLinks()
	d := testDeps(nil, links)
	d.Caps = LinkCaps{Daily: 200, Stored: 20000}
	// 23:30 in UTC-5 is already the next day in UTC.
	d.Now = func() time.Time { return time.Date(2026, 12, 15, 23, 30, 0, 0, time.FixedZone("EST", -5*3600)) }

	if rec := send(NewRouter(d), http.MethodPost, "/api/v1/links", "203.0.113.9:5000", createJSON("https://example.com/a")); rec.Code != http.StatusCreated {
		t.Fatalf("status %d", rec.Code)
	}
	want := store.Caps{Day: time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC), Daily: 200, Stored: 20000}
	if links.lastCaps != want {
		t.Errorf("caps = %+v, want %+v", links.lastCaps, want)
	}
}

func TestExpiry(t *testing.T) {
	t.Run("off", func(t *testing.T) {
		links := newFakeLinks()
		rec := send(NewRouter(testDeps(nil, links)), http.MethodPost, "/api/v1/links", "203.0.113.9:5000", createJSON("https://example.com/a"))
		var resp createResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if resp.ExpiresAt != nil || links.lastNew.ExpiresAt != nil {
			t.Errorf("expiry set while turned off: %v", resp.ExpiresAt)
		}
	})

	t.Run("on", func(t *testing.T) {
		links := newFakeLinks()
		d := testDeps(nil, links)
		d.Caps.ExpireAfter = 30 * 24 * time.Hour
		rec := send(NewRouter(d), http.MethodPost, "/api/v1/links", "203.0.113.9:5000", createJSON("https://example.com/a"))
		var resp createResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		want := fixedNow.Add(30 * 24 * time.Hour)
		if resp.ExpiresAt == nil || !resp.ExpiresAt.Equal(want) {
			t.Errorf("expires_at = %v, want %v", resp.ExpiresAt, want)
		}
		if links.lastNew.ExpiresAt == nil || !links.lastNew.ExpiresAt.Equal(want) {
			t.Errorf("stored expiry = %v, want %v", links.lastNew.ExpiresAt, want)
		}
	})
}

func TestCreatorHashIsStoredNotTheAddress(t *testing.T) {
	links := newFakeLinks()
	d := testDeps(nil, links)
	d.TrustProxyHops = 1
	h := NewRouter(d)

	send(h, http.MethodPost, "/api/v1/links", "10.0.0.5:41000", createJSON("https://example.com/a"), "198.51.100.1, 203.0.113.9")

	want := limits.CreatorHash(testCreatorKey, netip.MustParseAddr("203.0.113.9"))
	if !bytes.Equal(links.lastNew.CreatorIPHash, want) {
		t.Errorf("creator hash isn't the keyed hash of the real visitor")
	}
	// Not the proxy's address, and not the one the client made up.
	for _, other := range []string{"10.0.0.5", "198.51.100.1"} {
		if bytes.Equal(links.lastNew.CreatorIPHash, limits.CreatorHash(testCreatorKey, netip.MustParseAddr(other))) {
			t.Errorf("creator hash was made from %s", other)
		}
	}
}

// Raw addresses are only used in memory: never stored, never logged.
func TestNoRawAddressInStoreOrLogs(t *testing.T) {
	const ip = "203.0.113.77"
	var logs bytes.Buffer
	links := newFakeLinks()
	d := testDeps(&logs, links)
	h := NewRouter(d)

	send(h, http.MethodPost, "/api/v1/links", ip+":5000", createJSON("https://example.com/a"))
	stored := links.lastNew
	send(h, http.MethodPost, "/api/v1/links", ip+":5000", createJSON("http://127.0.0.1/"))
	send(h, http.MethodGet, "/abc1234", ip+":5000", "")
	links.err = errors.New("connection refused")
	send(h, http.MethodPost, "/api/v1/links", ip+":5000", createJSON("https://example.com/b"))
	send(h, http.MethodGet, "/zzz9999", ip+":5000", "")

	if strings.Contains(logs.String(), ip) {
		t.Errorf("logs contain the address:\n%s", logs.String())
	}
	fields := strings.Join([]string{stored.Code, stored.TargetURL, stored.TargetHost}, " ")
	if strings.Contains(fields, ip) {
		t.Errorf("stored link fields contain the address: %s", fields)
	}
	for _, raw := range [][]byte{[]byte(ip), netip.MustParseAddr(ip).AsSlice()} {
		if bytes.Contains(stored.CreatorIPHash, raw) || bytes.Contains(stored.ManageTokenHash, raw) {
			t.Error("stored hashes contain the address")
		}
	}
}

func TestRouterRefusesToRunWithoutLimits(t *testing.T) {
	for name, change := range map[string]func(*Deps){
		"no create limit":   func(d *Deps) { d.CreateLimit = nil },
		"no redirect limit": func(d *Deps) { d.RedirectLimit = nil },
		"no manage limit":   func(d *Deps) { d.ManageLimit = nil },
		"no invite mode":    func(d *Deps) { d.Invites = nil },
		"no stats limits":   func(d *Deps) { d.StatsDays, d.TopReferrers = 0, 0 },
		"no creator key":    func(d *Deps) { d.CreatorKey = nil },
		"no daily cap":      func(d *Deps) { d.Caps.Daily = 0 },
		"no stored cap":     func(d *Deps) { d.Caps.Stored = 0 },
		"no admin limit":    func(d *Deps) { d.Admin.Limit = nil },
		"no admin keys":     func(d *Deps) { d.Admin.Keys = nil },
		"no admin store":    func(d *Deps) { d.Admin.Store = nil },
		"no create timeout": func(d *Deps) { d.CreateTimeout = 0 },
		"no key retention":  func(d *Deps) { d.IdempotencyRetention = 0 },
		"no pause switch":   func(d *Deps) { d.Paused = nil },
		"no retention":      func(d *Deps) { d.DisabledRetention = 0 },
		"no admin links":    func(d *Deps) { d.Admin.Links = nil },
		"no admin invites":  func(d *Deps) { d.Admin.Invites = nil },
		"no admin switches": func(d *Deps) { d.Admin.Switches = nil },
		"no admin settings": func(d *Deps) { d.Admin.MaxPasswordChecks = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			d := testDeps(nil, newFakeLinks())
			change(&d)
			defer func() {
				if recover() == nil {
					t.Error("NewRouter built a router anyway")
				}
			}()
			NewRouter(d)
		})
	}
}

func TestRetryAfter(t *testing.T) {
	tests := map[time.Duration]string{
		0:                       "1",
		time.Nanosecond:         "1",
		time.Second:             "1",
		time.Second + 1:         "2",
		6 * time.Minute:         "360",
		12 * time.Hour:          "43200",
		-5 * time.Second:        "1",
		1500 * time.Millisecond: "2",
	}
	for wait, want := range tests {
		if got := retryAfter(wait); got != want {
			t.Errorf("retryAfter(%v) = %s, want %s", wait, got, want)
		}
	}
}
