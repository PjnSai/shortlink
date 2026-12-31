package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PjnSai/shortlink/internal/codegen"
	"github.com/PjnSai/shortlink/internal/limits"
	"github.com/PjnSai/shortlink/internal/store"
	"github.com/PjnSai/shortlink/internal/validate"
)

// fakeLinks keeps links in memory and can be told to fail in set ways.
type fakeLinks struct {
	mu        sync.Mutex
	nextID    int64
	links     map[string]store.Link
	hashes    map[string][]byte
	blocked   map[string]bool
	takenFor  int // this many inserts report the code as taken first
	inserts   int
	lookups   int
	err       error
	panicking bool
	// insertErr is returned by Insert, for the cap errors.
	insertErr error
	// keys is what each idempotency key made, by its hash.
	keys     map[string]store.FirstLink
	lastNew  store.NewLink
	lastCaps store.Caps
}

func newFakeLinks() *fakeLinks {
	return &fakeLinks{links: map[string]store.Link{}, hashes: map[string][]byte{}, blocked: map[string]bool{},
		keys: map[string]store.FirstLink{}}
}

func (f *fakeLinks) NextID(context.Context) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return 0, f.err
	}
	f.nextID++
	return f.nextID, nil
}

func (f *fakeLinks) Insert(_ context.Context, l store.NewLink, c store.Caps) (store.Link, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inserts++
	f.lastNew, f.lastCaps = l, c
	if f.insertErr != nil {
		return store.Link{}, f.insertErr
	}
	if f.takenFor > 0 {
		f.takenFor--
		return store.Link{}, store.ErrCodeTaken
	}
	link := store.Link{ID: l.ID, Code: l.Code, TargetURL: l.TargetURL, TargetHost: l.TargetHost,
		Status: store.StatusActive, CreatedAt: time.Now(), ExpiresAt: l.ExpiresAt}
	if l.KeyHash != nil {
		if _, ok := f.keys[string(l.KeyHash)]; ok {
			return store.Link{}, store.ErrKeyUsed
		}
		f.keys[string(l.KeyHash)] = store.FirstLink{Link: link, ManageTokenHash: l.ManageTokenHash}
	}
	f.links[l.Code] = link
	f.hashes[l.Code] = l.ManageTokenHash
	return link, nil
}

func (f *fakeLinks) ByCode(_ context.Context, code string) (store.Link, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lookups++
	if f.panicking {
		panic("store exploded")
	}
	if f.err != nil {
		return store.Link{}, f.err
	}
	l, ok := f.links[code]
	if !ok {
		return store.Link{}, store.ErrNotFound
	}
	return l, nil
}

func (f *fakeLinks) IsBlocked(_ context.Context, domains []string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return false, f.err
	}
	for _, d := range domains {
		if f.blocked[d] {
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeLinks) add(code, target, status string, expires *time.Time) {
	f.links[code] = store.Link{Code: code, TargetURL: target, Status: status, ExpiresAt: expires}
}

var fixedNow = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

var testCreatorKey = bytes.Repeat([]byte{5}, 32)

func testDeps(logs io.Writer, links *fakeLinks) Deps {
	if logs == nil {
		logs = io.Discard
	}
	gen, err := codegen.New(bytes.Repeat([]byte{9}, codegen.MinKeyLength))
	if err != nil {
		panic(err)
	}
	urls, err := validate.New(2048, "sho.rt", []string{"bit.ly"})
	if err != nil {
		panic(err)
	}
	return Deps{
		Logger: slog.New(slog.NewTextHandler(logs, nil)),
		DB:     &fakeDB{},
		Links:  links,
		// Roomy enough that tests about other things never hit them.
		CreateLimit:          limits.NewLimiter(1000, time.Millisecond, time.Hour, 1000),
		RedirectLimit:        limits.NewLimiter(1000, time.Millisecond, time.Hour, 1000),
		ManageLimit:          limits.NewLimiter(1000, time.Millisecond, time.Hour, 1000),
		Admin:                testAdminDeps(),
		StatsDays:            30,
		Paused:               &fakeControls{},
		DisabledRetention:    90 * 24 * time.Hour,
		TopReferrers:         10,
		Invites:              &fakeInviteMode{},
		Key:                  &fakeKeyCheck{},
		KeyWait:              50 * time.Millisecond,
		CreateTimeout:        5 * time.Second,
		IdempotencyRetention: 24 * time.Hour,
		CreatorKey:           testCreatorKey,
		Caps:                 LinkCaps{Daily: 1000, Stored: 1000},
		Codes:                gen,
		URLs:                 urls,
		BaseURL:              "https://sho.rt",
		ReadyTimeout:         50 * time.Millisecond,
		MaxBodyBytes:         4096,
		CreateAttempts:       5,
		Now:                  func() time.Time { return fixedNow },
	}
}

func post(t *testing.T, h http.Handler, contentType, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/links", strings.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func createJSON(url string) string {
	b, _ := json.Marshal(map[string]string{"url": url})
	return string(b)
}

func decodeError(t *testing.T, rec *httptest.ResponseRecorder) errorBody {
	t.Helper()
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json (body %s)", ct, rec.Body.String())
	}
	var e errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatalf("error body isn't JSON: %s", rec.Body.String())
	}
	if e.Error == "" || e.Message == "" {
		t.Errorf("error body missing fields: %s", rec.Body.String())
	}
	return e
}

func TestCreateLink(t *testing.T) {
	links := newFakeLinks()
	h := NewRouter(testDeps(nil, links))
	rec := post(t, h, "application/json", createJSON("https://Example.com/page?x=1"))

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	if !strings.Contains(rec.Body.String(), `"expires_at":null`) {
		t.Errorf("expires_at should be null locally: %s", rec.Body.String())
	}

	var got createResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !codegen.Valid(got.Code) {
		t.Errorf("code %q isn't valid", got.Code)
	}
	if got.ShortURL != "https://sho.rt/"+got.Code {
		t.Errorf("short_url = %q", got.ShortURL)
	}

	prefix := "https://sho.rt/manage/" + got.Code + "#"
	if !strings.HasPrefix(got.ManageURL, prefix) {
		t.Fatalf("manage_url = %q, want prefix %q", got.ManageURL, prefix)
	}
	token := strings.TrimPrefix(got.ManageURL, prefix)
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != 32 {
		t.Errorf("token %q isn't 32 random bytes in base64url", token)
	}

	stored := links.links[got.Code]
	if stored.TargetURL != "https://example.com/page?x=1" || stored.TargetHost != "example.com" {
		t.Errorf("stored %+v", stored)
	}
	want := sha256.Sum256([]byte(token))
	if !bytes.Equal(links.hashes[got.Code], want[:]) {
		t.Error("stored hash isn't SHA-256 of the token")
	}
	if bytes.Contains(links.hashes[got.Code], []byte(token)) {
		t.Error("the token itself was stored")
	}
}

func TestTokensAreUniquePerLink(t *testing.T) {
	h := NewRouter(testDeps(nil, newFakeLinks()))
	seen := map[string]bool{}
	for range 50 {
		rec := post(t, h, "application/json", createJSON("https://example.com/"))
		var got createResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &got)
		if seen[got.ManageURL] {
			t.Fatal("two links got the same manage URL")
		}
		seen[got.ManageURL] = true
	}
}

func TestCreateThenRedirect(t *testing.T) {
	h := NewRouter(testDeps(nil, newFakeLinks()))
	rec := post(t, h, "application/json", createJSON("https://example.com/landing"))
	var got createResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}

	rec = get(t, h, http.MethodGet, "/"+got.Code)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "https://example.com/landing" {
		t.Errorf("status %d Location %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestCreateRefusesBadURLs(t *testing.T) {
	tests := []struct {
		name, url, code string
	}{
		{"not a url", "not a link", validate.CodeInvalid},
		{"javascript", "javascript:alert(1)", validate.CodeInvalid},
		{"empty", "", validate.CodeInvalid},
		{"private ip", "http://192.168.1.1/", validate.CodeNotAllowed},
		{"localhost", "http://localhost:8530/abc1234", validate.CodeNotAllowed},
		{"this site", "https://sho.rt/abc1234", validate.CodeNotAllowed},
		{"file blocklist", "https://bit.ly/x", validate.CodeNotAllowed},
		{"database blocklist", "https://www.evil.example/", validate.CodeNotAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			links := newFakeLinks()
			links.blocked["evil.example"] = true
			rec := post(t, NewRouter(testDeps(nil, links)), "application/json", createJSON(tt.url))

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", rec.Code)
			}
			if e := decodeError(t, rec); e.Error != tt.code {
				t.Errorf("error = %q, want %q", e.Error, tt.code)
			}
			if links.inserts != 0 {
				t.Errorf("%d links stored", links.inserts)
			}
		})
	}
}

func TestCreateRejectsBadBodies(t *testing.T) {
	tests := []struct {
		name, contentType, body string
		status                  int
		code                    string
	}{
		{"no content type", "", createJSON("https://example.com"), http.StatusUnsupportedMediaType, "unsupported_media_type"},
		{"form post", "application/x-www-form-urlencoded", "url=https://example.com", http.StatusUnsupportedMediaType, "unsupported_media_type"},
		{"empty body", "application/json", "", http.StatusBadRequest, "invalid_json"},
		{"not json", "application/json", "url=https://example.com", http.StatusBadRequest, "invalid_json"},
		{"array", "application/json", `["https://example.com"]`, http.StatusBadRequest, "invalid_json"},
		{"wrong type", "application/json", `{"url": 42}`, http.StatusBadRequest, "invalid_json"},
		{"extra status field", "application/json", `{"url":"https://example.com","status":"disabled"}`, http.StatusBadRequest, "invalid_json"},
		{"extra code field", "application/json", `{"url":"https://example.com","code":"mine123"}`, http.StatusBadRequest, "invalid_json"},
		{"two objects", "application/json", createJSON("https://example.com") + createJSON("https://example.org"), http.StatusBadRequest, "invalid_json"},
		{"trailing junk", "application/json", createJSON("https://example.com") + "x", http.StatusBadRequest, "invalid_json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			links := newFakeLinks()
			rec := post(t, NewRouter(testDeps(nil, links)), tt.contentType, tt.body)
			if rec.Code != tt.status {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, tt.status, rec.Body.String())
			}
			if e := decodeError(t, rec); e.Error != tt.code {
				t.Errorf("error = %q, want %q", e.Error, tt.code)
			}
			if links.inserts != 0 {
				t.Errorf("%d links stored", links.inserts)
			}
		})
	}
}

func TestCharsetInContentTypeIsFine(t *testing.T) {
	rec := post(t, NewRouter(testDeps(nil, newFakeLinks())), "application/json; charset=utf-8", createJSON("https://example.com"))
	if rec.Code != http.StatusCreated {
		t.Errorf("status = %d", rec.Code)
	}
}

func TestOversizedBodyIs413(t *testing.T) {
	big := createJSON("https://example.com/" + strings.Repeat("a", 5000))

	t.Run("with Content-Length", func(t *testing.T) {
		links := newFakeLinks()
		rec := post(t, NewRouter(testDeps(nil, links)), "application/json", big)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413", rec.Code)
		}
		if e := decodeError(t, rec); e.Error != "body_too_large" {
			t.Errorf("error = %q", e.Error)
		}
	})

	t.Run("without Content-Length", func(t *testing.T) {
		links := newFakeLinks()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/links", strings.NewReader(big))
		req.Header.Set("Content-Type", "application/json")
		req.ContentLength = -1 // as with a chunked upload
		rec := httptest.NewRecorder()
		NewRouter(testDeps(nil, links)).ServeHTTP(rec, req)

		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413", rec.Code)
		}
		if links.inserts != 0 {
			t.Errorf("%d links stored", links.inserts)
		}
	})

	t.Run("exactly at the limit is read", func(t *testing.T) {
		body := `{"url":"https://example.com/` + strings.Repeat("a", 4096) + `"}`
		body = body[:4096-2] + `"}`
		if len(body) != 4096 {
			t.Fatalf("test body is %d bytes", len(body))
		}
		rec := post(t, NewRouter(testDeps(nil, newFakeLinks())), "application/json", body)
		// Read in full, then refused for being too long a link, not too big a body.
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
		if e := decodeError(t, rec); e.Error != validate.CodeInvalid {
			t.Errorf("error = %q", e.Error)
		}
	})
}

func TestCreateRetriesWhenCodeTaken(t *testing.T) {
	links := newFakeLinks()
	links.takenFor = 2
	rec := post(t, NewRouter(testDeps(nil, links)), "application/json", createJSON("https://example.com"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d", rec.Code)
	}
	if links.inserts != 3 || links.nextID != 3 {
		t.Errorf("inserts = %d, ids used = %d, want 3 and 3", links.inserts, links.nextID)
	}
}

func TestCreateGivesUpAfterAttemptLimit(t *testing.T) {
	links := newFakeLinks()
	links.takenFor = 1000
	var logs bytes.Buffer
	rec := post(t, NewRouter(testDeps(&logs, links)), "application/json", createJSON("https://example.com"))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if e := decodeError(t, rec); e.Error != "internal" {
		t.Errorf("error = %q", e.Error)
	}
	if links.inserts != 5 {
		t.Errorf("inserts = %d, want the limit of 5", links.inserts)
	}
	if !strings.Contains(logs.String(), errNoFreeCode.Error()) {
		t.Errorf("log doesn't say why: %s", logs.String())
	}
}

func TestStoreErrorsAreHidden(t *testing.T) {
	links := newFakeLinks()
	links.err = errors.New(`password authentication failed for user "shortlink_app"`)
	h := NewRouter(testDeps(nil, links))

	rec := post(t, h, "application/json", createJSON("https://example.com"))
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "30" {
		t.Errorf("create status = %d, Retry-After %q; want 503 and 30", rec.Code, rec.Header().Get("Retry-After"))
	}
	if strings.Contains(rec.Body.String(), "shortlink_app") || strings.Contains(rec.Body.String(), "password") {
		t.Errorf("create leaks the error: %s", rec.Body.String())
	}

	rec = get(t, h, http.MethodGet, "/abc1234")
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "30" {
		t.Errorf("redirect status = %d, Retry-After %q; want 503 and 30", rec.Code, rec.Header().Get("Retry-After"))
	}
	if !strings.Contains(rec.Body.String(), "Temporarily unavailable") {
		t.Errorf("redirect page = %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "shortlink_app") || strings.Contains(rec.Body.String(), "password") {
		t.Errorf("redirect leaks the error: %s", rec.Body.String())
	}
}

func TestRedirect(t *testing.T) {
	links := newFakeLinks()
	links.add("abc1234", "https://example.com/target", store.StatusActive, nil)
	h := NewRouter(testDeps(nil, links))

	for _, method := range []string{http.MethodGet, http.MethodHead} {
		t.Run(method, func(t *testing.T) {
			rec := get(t, h, method, "/abc1234")
			if rec.Code != http.StatusFound {
				t.Fatalf("status = %d, want 302", rec.Code)
			}
			if got := rec.Header().Get("Location"); got != "https://example.com/target" {
				t.Errorf("Location = %q", got)
			}
			if got := rec.Header().Get("Cache-Control"); got != "private, no-store" {
				t.Errorf("Cache-Control = %q, want private, no-store", got)
			}
		})
	}

	t.Run("query string can't change the target", func(t *testing.T) {
		rec := get(t, h, http.MethodGet, "/abc1234?url=https://evil.example/&next=https://evil.example/")
		if got := rec.Header().Get("Location"); got != "https://example.com/target" {
			t.Errorf("Location = %q", got)
		}
	})
}

func TestRedirectPages(t *testing.T) {
	past := fixedNow.Add(-time.Minute)
	future := fixedNow.Add(time.Minute)
	links := newFakeLinks()
	links.add("disab12", "https://example.com/", store.StatusDisabled, nil)
	links.add("expir12", "https://example.com/", store.StatusActive, &past)
	links.add("expnow1", "https://example.com/", store.StatusActive, &fixedNow)
	links.add("later12", "https://example.com/", store.StatusActive, &future)
	h := NewRouter(testDeps(nil, links))

	tests := []struct {
		path   string
		status int
		text   string
	}{
		{"/unknown", http.StatusNotFound, "Link not found"},
		{"/disab12", http.StatusGone, "Link disabled"},
		{"/expir12", http.StatusGone, "Link expired"},
		{"/expnow1", http.StatusGone, "Link expired"},
		{"/later12", http.StatusFound, ""},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			rec := get(t, h, http.MethodGet, tt.path)
			if rec.Code != tt.status {
				t.Fatalf("status = %d, want %d", rec.Code, tt.status)
			}
			if tt.text == "" {
				return
			}
			if !strings.Contains(rec.Body.String(), tt.text) {
				t.Errorf("body doesn't say %q", tt.text)
			}
			if ct := rec.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
				t.Errorf("Content-Type = %q", ct)
			}
			if rec.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
			}
			if rec.Header().Get("Location") != "" {
				t.Error("an error page must not redirect")
			}
		})
	}
}

func TestMalformedCodesSkipTheDatabase(t *testing.T) {
	links := newFakeLinks()
	h := NewRouter(testDeps(nil, links))
	for _, path := range []string{"/abc", "/abcdefgh", "/abc-123", "/abc%20123", "/%2e%2e%2f%2e%2e", "/abc1234.php"} {
		rec := get(t, h, http.MethodGet, path)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: status = %d, want 404", path, rec.Code)
		}
	}
	if links.lookups != 0 {
		t.Errorf("database queried %d times for codes that can't exist", links.lookups)
	}
}

func TestPagesEscapeNothingFromTheRequest(t *testing.T) {
	h := NewRouter(testDeps(nil, newFakeLinks()))
	rec := get(t, h, http.MethodGet, "/%3Cscript%3E")
	if strings.Contains(rec.Body.String(), "<script>") {
		t.Error("request path reflected into the page")
	}
}

func TestSecurityHeaders(t *testing.T) {
	links := newFakeLinks()
	links.add("abc1234", "https://example.com/", store.StatusActive, nil)

	requests := []struct{ method, path string }{
		{http.MethodGet, "/healthz"},
		{http.MethodGet, "/abc1234"},
		{http.MethodGet, "/nothere"},
		{http.MethodPost, "/api/v1/links"},
		{http.MethodGet, "/api/v1/nope"},
	}
	for _, production := range []bool{false, true} {
		d := testDeps(nil, links)
		d.Production = production
		h := NewRouter(d)
		for _, r := range requests {
			rec := get(t, h, r.method, r.path)
			hdr := rec.Header()
			if !strings.Contains(hdr.Get("Content-Security-Policy"), "default-src 'self'") ||
				!strings.Contains(hdr.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
				t.Errorf("%s %s: CSP = %q", r.method, r.path, hdr.Get("Content-Security-Policy"))
			}
			if hdr.Get("X-Content-Type-Options") != "nosniff" {
				t.Errorf("%s %s: missing nosniff", r.method, r.path)
			}
			if hdr.Get("Referrer-Policy") != "no-referrer" {
				t.Errorf("%s %s: Referrer-Policy = %q", r.method, r.path, hdr.Get("Referrer-Policy"))
			}
			if hdr.Get("Cross-Origin-Opener-Policy") != "same-origin" {
				t.Errorf("%s %s: missing COOP", r.method, r.path)
			}
			hsts := hdr.Get("Strict-Transport-Security")
			if production && !strings.Contains(hsts, "max-age=") {
				t.Errorf("%s %s: no HSTS in production", r.method, r.path)
			}
			if !production && hsts != "" {
				t.Errorf("%s %s: HSTS set locally", r.method, r.path)
			}
		}
	}
}

func TestPanicsBecome500(t *testing.T) {
	links := newFakeLinks()
	links.panicking = true
	var logs bytes.Buffer
	rec := get(t, NewRouter(testDeps(&logs, links)), http.MethodGet, "/abc1234")

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "exploded") {
		t.Errorf("panic message reached the client: %s", rec.Body.String())
	}
	if !strings.Contains(logs.String(), "exploded") {
		t.Error("panic wasn't logged")
	}
}

func TestUnknownAPIPathIsJSON(t *testing.T) {
	rec := get(t, NewRouter(testDeps(nil, newFakeLinks())), http.MethodGet, "/api/v1/nope")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d", rec.Code)
	}
	if e := decodeError(t, rec); e.Error != "not_found" {
		t.Errorf("error = %q", e.Error)
	}
}

// There is no way to change where a link points (threat T5).
func TestNoRouteChangesATarget(t *testing.T) {
	links := newFakeLinks()
	links.add("abc1234", "https://example.com/", store.StatusActive, nil)
	h := NewRouter(testDeps(nil, links))
	for _, method := range []string{http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodPost} {
		for _, path := range []string{"/abc1234", "/api/v1/links/abc1234"} {
			req := httptest.NewRequest(method, path, strings.NewReader(createJSON("https://evil.example/")))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code < 400 {
				t.Errorf("%s %s: status %d", method, path, rec.Code)
			}
		}
	}
	if links.links["abc1234"].TargetURL != "https://example.com/" {
		t.Error("target changed")
	}
	if links.inserts != 0 {
		t.Errorf("%d links created", links.inserts)
	}
}

type stubLookup struct {
	calls     int
	link      store.Link
	forgotten []string
}

func (s *stubLookup) ByCode(context.Context, string) (store.Link, error) {
	s.calls++
	return s.link, nil
}

func (s *stubLookup) ForgetMissing(code string) {
	s.forgotten = append(s.forgotten, code)
}

func TestCreateClearsTheNotFoundCache(t *testing.T) {
	d := testDeps(nil, newFakeLinks())
	lookup := &stubLookup{}
	d.Lookup = lookup

	rec := post(t, NewRouter(d), "application/json", createJSON("https://example.com/new"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var got createResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(lookup.forgotten) != 1 || lookup.forgotten[0] != got.Code {
		t.Errorf("forgotten = %v, want [%s]", lookup.forgotten, got.Code)
	}
}

func TestRedirectReadsThroughTheCache(t *testing.T) {
	links := newFakeLinks()
	d := testDeps(nil, links)
	lookup := &stubLookup{link: store.Link{ID: 1, Code: "abc1234", TargetURL: "https://example.com/cached", Status: store.StatusActive}}
	d.Lookup = lookup

	rec := get(t, NewRouter(d), http.MethodGet, "/abc1234")
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "https://example.com/cached" {
		t.Fatalf("status %d, Location %q", rec.Code, rec.Header().Get("Location"))
	}
	if lookup.calls != 1 || links.lookups != 0 {
		t.Errorf("cache calls = %d, store lookups = %d; want 1 and 0", lookup.calls, links.lookups)
	}
}

func TestMetricsOnlyOutsideProduction(t *testing.T) {
	page := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("shortlink_db_link_lookups_total 3"))
	})
	d := testDeps(nil, newFakeLinks())
	d.Metrics = page

	rec := get(t, NewRouter(d), http.MethodGet, "/metrics")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "lookups_total") {
		t.Fatalf("local: status %d, body %q", rec.Code, rec.Body.String())
	}

	d.Production = true
	rec = get(t, NewRouter(d), http.MethodGet, "/metrics")
	if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "lookups_total") {
		t.Errorf("production: status %d, body %q; want a plain 404", rec.Code, rec.Body.String())
	}
}

type fakeRecorder struct {
	linkIDs []int64
}

func (f *fakeRecorder) Record(_ *http.Request, linkID int64) {
	f.linkIDs = append(f.linkIDs, linkID)
}

func TestOnlyRedirectsThatGoSomewhereAreCounted(t *testing.T) {
	links := newFakeLinks()
	links.links["abc1234"] = store.Link{ID: 41, Code: "abc1234", TargetURL: "https://example.com/", Status: store.StatusActive}
	links.links["off1234"] = store.Link{ID: 42, Code: "off1234", TargetURL: "https://example.com/", Status: store.StatusDisabled}
	past := fixedNow.Add(-time.Hour)
	links.links["old1234"] = store.Link{ID: 43, Code: "old1234", TargetURL: "https://example.com/", Status: store.StatusActive, ExpiresAt: &past}

	d := testDeps(nil, links)
	rec := &fakeRecorder{}
	d.Clicks = rec
	h := NewRouter(d)

	tests := []struct {
		method, path string
		status       int
	}{
		{http.MethodGet, "/abc1234", http.StatusFound},
		{http.MethodHead, "/abc1234", http.StatusFound},
		{http.MethodGet, "/off1234", http.StatusGone},
		{http.MethodGet, "/old1234", http.StatusGone},
		{http.MethodGet, "/nope123", http.StatusNotFound},
		{http.MethodGet, "/bad", http.StatusNotFound},
	}
	for _, tt := range tests {
		if got := get(t, h, tt.method, tt.path); got.Code != tt.status {
			t.Errorf("%s %s = %d, want %d", tt.method, tt.path, got.Code, tt.status)
		}
	}
	if len(rec.linkIDs) != 1 || rec.linkIDs[0] != 41 {
		t.Errorf("recorded %v, want only [41] from the GET of the active link", rec.linkIDs)
	}
}

func TestRedirectWorksWithoutAClickCounter(t *testing.T) {
	links := newFakeLinks()
	links.add("abc1234", "https://example.com/", store.StatusActive, nil)
	rec := get(t, NewRouter(testDeps(nil, links)), http.MethodGet, "/abc1234")
	if rec.Code != http.StatusFound {
		t.Errorf("status = %d, want 302", rec.Code)
	}
}
