package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/PjnSai/shortlink/internal/auth"
	"github.com/PjnSai/shortlink/internal/config"
	"github.com/PjnSai/shortlink/internal/limits"
	"github.com/PjnSai/shortlink/internal/store"
)

const (
	ownerName   = "owner"
	ownerPhrase = "a long phrase for tests"
)

var (
	adminSeed, _, _ = auth.NewTOTP(ownerName)
	adminTestKeys   = mustKeys(3)
	ownerHash       = mustHash(ownerPhrase)
)

func mustKeys(b byte) *auth.Keys {
	k, err := auth.NewKeys(bytes.Repeat([]byte{b}, 32))
	if err != nil {
		panic(err)
	}
	return k
}

func mustHash(text string) string {
	h, err := auth.HashPassword(text, config.AdminLimits{Argon2MemoryKiB: config.MinArgon2MemoryKiB, Argon2Passes: config.MinArgon2Passes, Argon2Lanes: 1})
	if err != nil {
		panic(err)
	}
	return h
}

// fakeAdmin stands in for the database. What a login leads to is tested in
// the store; here it's enough to know what it was asked.
type fakeAdmin struct {
	mu       sync.Mutex
	account  store.AdminAccount
	noAdmin  bool
	next     time.Time
	result   store.LoginResult // forced, if set
	err      error
	finished []store.LoginTry
	// duringSave runs while a checked login is being saved.
	duringSave func(ctx context.Context)
	calls      int
	sessions   map[string]store.AdminSession
	pages      []int
}

func newFakeAdmin() *fakeAdmin {
	return &fakeAdmin{
		account:  store.AdminAccount{Username: ownerName, PasswordHash: ownerHash, SealedSecret: adminTestKeys.SealSecret(ownerName, adminSeed)},
		sessions: map[string]store.AdminSession{},
	}
}

func (f *fakeAdmin) Account(context.Context) (store.AdminAccount, error) {
	if f.noAdmin {
		return store.AdminAccount{}, store.ErrNoAdmin
	}
	return f.account, f.err
}

func (f *fakeAdmin) MayTryAt(_ context.Context, _ []byte, now time.Time) (time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.next.After(now) {
		return f.next, f.err
	}
	return now, f.err
}

func (f *fakeAdmin) FinishLogin(ctx context.Context, try store.LoginTry) (store.LoginResult, error) {
	if f.duringSave != nil {
		f.duringSave(ctx)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.finished = append(f.finished, try)
	switch {
	case f.err != nil:
		return "", f.err
	case f.result != "":
		return f.result, nil
	case !try.PasswordOK:
		return store.LoginWrongPassword, nil
	case try.CodeStep == 0:
		return store.LoginWrongCode, nil
	}
	f.sessions[string(try.SessionHash)] = store.AdminSession{Username: ownerName, ExpiresAt: try.Now.Add(8 * time.Hour), FailedBefore: 4}
	return store.LoginOK, nil
}

func (f *fakeAdmin) Session(_ context.Context, tokenHash []byte, _ time.Time) (store.AdminSession, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return store.AdminSession{}, f.err
	}
	s, ok := f.sessions[string(tokenHash)]
	if !ok {
		return store.AdminSession{}, store.ErrNoSession
	}
	return s, nil
}

func (f *fakeAdmin) EndSession(_ context.Context, tokenHash []byte) error {
	delete(f.sessions, string(tokenHash))
	return nil
}

func (f *fakeAdmin) AuditPage(_ context.Context, page int) ([]store.AuditEntry, bool, error) {
	f.pages = append(f.pages, page)
	return []store.AuditEntry{{ID: 1, Action: "login", Details: json.RawMessage(`{}`)}}, true, nil
}

func testAdminDeps() AdminDeps {
	return AdminDeps{
		Store:             newFakeAdmin(),
		Keys:              adminTestKeys,
		Limit:             limits.NewLimiter(1000, time.Millisecond, time.Hour, 1000),
		NoAccountHash:     ownerHash,
		MaxPasswordChecks: 2,
		SaveTimeout:       time.Second,
		Links:             &fakeControls{},
		Invites:           fakeInvites{&fakeControls{}},
		Switches:          &fakeControls{},
		InviteUses:        20,
		InviteLife:        720 * time.Hour,
		ReferrerCap:       50000,
		ListPageSize:      50,
	}
}

// adminRouter returns a router, its fake database and where it logs.
func adminRouter(change func(*Deps)) (http.Handler, *fakeAdmin, *bytes.Buffer) {
	var logs bytes.Buffer
	d := testDeps(&logs, newFakeLinks())
	f := newFakeAdmin()
	d.Admin.Store = f
	if change != nil {
		change(&d)
	}
	return NewRouter(d), f, &logs
}

type header map[string]string

func adminCall(h http.Handler, method, path, body, token string, extra header) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, adminPath+path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Requested-With", "shortlink")
	if token != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	}
	for k, v := range extra {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func loginJSON(username, phrase, code string) string {
	b, _ := json.Marshal(map[string]string{"username": username, "password": phrase, "totp": code})
	return string(b)
}

func goodCode() string {
	code, err := totp.GenerateCode(adminSeed, fixedNow)
	if err != nil {
		panic(err)
	}
	return code
}

// badCode is six digits that aren't right at any step allowed.
func badCode() string {
	for _, c := range []string{"000000", "111111", "222222", "333333"} {
		if auth.CheckCode(adminSeed, c, fixedNow) == 0 {
			return c
		}
	}
	panic("no wrong code found")
}

func logIn(t *testing.T, h http.Handler) *http.Cookie {
	t.Helper()
	rec := adminCall(h, http.MethodPost, "login", loginJSON(ownerName, ownerPhrase, goodCode()), "", nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("login: %d %s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookies = %v", cookies)
	}
	return cookies[0]
}

func TestAdminRoutesNeedASession(t *testing.T) {
	d := testDeps(nil, newFakeLinks())
	h := NewRouter(d)
	unknown, _, err := mustKeys(9).NewSession()
	if err != nil {
		t.Fatal(err)
	}

	routes := []string{"GET " + adminPath, "GET " + adminPath + "nothing-here", "DELETE " + adminPath + "links/abc1234", "GET " + adminPath + "login"}
	for pattern := range adminRoutes(d) {
		routes = append(routes, pattern)
	}
	if len(routes) < 26 {
		t.Fatalf("only %d routes to check", len(routes))
	}
	for _, route := range routes {
		method, path, _ := strings.Cut(route, " ")
		for name, token := range map[string]string{"no cookie": "", "not a token": "hello", "made with another key": unknown} {
			rec := adminCall(h, method, strings.TrimPrefix(path, adminPath), "", token, nil)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s with %s: status %d, want 401", route, name, rec.Code)
				continue
			}
			if e := decodeError(t, rec); e.Error != "login_required" {
				t.Errorf("%s with %s: %s", route, name, e.Error)
			}
		}
	}
}

func TestLoginThenLogout(t *testing.T) {
	h, f, _ := adminRouter(nil)
	c := logIn(t, h)
	if c.Name != "__Host-session" || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" {
		t.Errorf("cookie = %+v", c)
	}
	if _, ok := f.sessions[c.Value]; ok {
		t.Error("the token itself was stored")
	}

	rec := adminCall(h, http.MethodGet, "me", "", c.Value, nil)
	var me meResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil || rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("me: %d %s", rec.Code, rec.Body.String())
	}
	if me.Username != ownerName || me.FailedTries != 4 || !me.SessionExpiresAt.Equal(fixedNow.Add(8*time.Hour)) || !strings.Contains(rec.Body.String(), `"last_login_at":null`) {
		t.Errorf("me = %s", rec.Body.String())
	}
	if rec := adminCall(h, http.MethodGet, "nothing-here", "", c.Value, nil); rec.Code != http.StatusNotFound || decodeError(t, rec).Error != "not_found" {
		t.Errorf("unknown path when logged in: %d", rec.Code)
	}

	rec = adminCall(h, http.MethodPost, "logout", "", c.Value, nil)
	if rec.Code != http.StatusNoContent || len(rec.Result().Cookies()) != 1 || rec.Result().Cookies()[0].MaxAge >= 0 {
		t.Errorf("logout: %d, cookies %v", rec.Code, rec.Result().Cookies())
	}
	if rec := adminCall(h, http.MethodGet, "me", "", c.Value, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("after logging out: %d, want 401", rec.Code)
	}
}

// A token planted in the browser before login must not become the session.
func TestLoginMakesANewToken(t *testing.T) {
	h, _, _ := adminRouter(nil)
	planted, _, err := adminTestKeys.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	rec := adminCall(h, http.MethodPost, "login", loginJSON(ownerName, ownerPhrase, goodCode()), planted, nil)
	if rec.Code != http.StatusNoContent || rec.Result().Cookies()[0].Value == planted {
		t.Fatalf("status %d, or the planted token was kept", rec.Code)
	}
	if rec := adminCall(h, http.MethodGet, "me", "", planted, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("the planted token works: %d", rec.Code)
	}
}

func TestEveryLoginFailureLooksTheSame(t *testing.T) {
	good, bad := goodCode(), badCode()
	tests := []struct {
		name, body string
		setup      func(*fakeAdmin)
		reason     string
	}{
		{"wrong password", loginJSON(ownerName, "not the right phrase", good), nil, "wrong_password"},
		{"wrong username", loginJSON("somebody", ownerPhrase, good), nil, "wrong_password"},
		{"wrong code", loginJSON(ownerName, ownerPhrase, bad), nil, "wrong_code"},
		{"no code", loginJSON(ownerName, ownerPhrase, ""), nil, "wrong_code"},
		{"address waiting", loginJSON(ownerName, ownerPhrase, good), func(f *fakeAdmin) { f.next = fixedNow.Add(time.Hour) }, "visitor_waiting"},
		{"closed", loginJSON(ownerName, ownerPhrase, good), func(f *fakeAdmin) { f.result = store.LoginClosed }, "closed"},
		{"no account", loginJSON(ownerName, ownerPhrase, good), func(f *fakeAdmin) { f.noAdmin = true }, "no_account"},
		{"ADMIN_KEY changed", loginJSON(ownerName, ownerPhrase, good), func(f *fakeAdmin) { f.account.SealedSecret = mustKeys(9).SealSecret(ownerName, adminSeed) }, "wrong_admin_key"},
	}
	var want string
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			counters := newFakeCounters()
			h, f, logs := adminRouter(func(d *Deps) { d.Counters = counters })
			if tt.setup != nil {
				tt.setup(f)
			}
			rec := adminCall(h, http.MethodPost, "login", tt.body, "", nil)
			got := rec.Body.String()
			for _, name := range []string{"Retry-After", "Set-Cookie", "Content-Type", "Cache-Control"} {
				got += "|" + strings.Join(rec.Header().Values(name), ",")
			}
			if want == "" {
				want = got
			}
			if rec.Code != http.StatusUnauthorized || got != want || len(f.sessions) != 0 {
				t.Errorf("status %d, reply %s\nwant 401, %s", rec.Code, got, want)
			}
			if !strings.Contains(logs.String(), "reason="+tt.reason) || counters.logins[tt.reason] != 1 {
				t.Errorf("reason isn't logged and counted as %q: %s %v", tt.reason, logs.String(), counters.logins)
			}
		})
	}
}

func TestNothingTypedAtLoginIsLogged(t *testing.T) {
	h, f, logs := adminRouter(nil)
	good := goodCode()
	c := logIn(t, h)
	// The password typed in the username box is a common slip.
	adminCall(h, http.MethodPost, "login", loginJSON(ownerPhrase, "another long phrase", good), "", nil)
	f.err = errors.New("connection refused")
	adminCall(h, http.MethodPost, "login", loginJSON(ownerName, ownerPhrase, good), "", nil)
	adminCall(h, http.MethodGet, "me", "", c.Value, nil)
	if !strings.Contains(logs.String(), "connection refused") {
		t.Fatal("nothing was logged, so this test proves nothing")
	}
	for name, private := range map[string]string{"password": ownerPhrase, "wrong password": "another long phrase", "code": good, "token": c.Value, "address": "192.0.2.1", "seed": adminSeed} {
		if strings.Contains(logs.String(), private) {
			t.Errorf("the %s is in the logs: %s", name, logs.String())
		}
	}
}

func TestWaitingVisitorsCostNothing(t *testing.T) {
	h, f, _ := adminRouter(nil)
	f.next = fixedNow.Add(time.Minute)
	start := time.Now()
	for range 200 {
		adminCall(h, http.MethodPost, "login", loginJSON(ownerName, ownerPhrase, goodCode()), "", nil)
	}
	if len(f.finished) != 0 {
		t.Error("a try during a wait was checked")
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("200 refusals took %v, so passwords are still being hashed", took)
	}
}

// Not exact, since timing never is, but skipping the hash would be tens of
// times faster.
func TestUnknownUsernameTakesAsLong(t *testing.T) {
	h, f, _ := adminRouter(nil)
	median := func(username string) time.Duration {
		var took []time.Duration
		for range 9 {
			start := time.Now()
			adminCall(h, http.MethodPost, "login", loginJSON(username, "not the right phrase", badCode()), "", nil)
			took = append(took, time.Since(start))
		}
		slices.Sort(took)
		return took[len(took)/2]
	}
	known, unknown := median(ownerName), median("somebody")
	f.noAdmin = true
	none := median(ownerName)
	for name, got := range map[string]time.Duration{"unknown username": unknown, "no account": none} {
		if got < known/3 || got > known*3 {
			t.Errorf("%s took %v, a known one %v", name, got, known)
		}
	}
}

func TestOnlySoManyPasswordChecksAtOnce(t *testing.T) {
	counters := newFakeCounters()
	h, f, _ := adminRouter(func(d *Deps) {
		d.Counters = counters
		d.Admin.MaxPasswordChecks = 1
	})
	c := logIn(t, h)
	entered, release := make(chan struct{}), make(chan struct{})
	f.duringSave = func(context.Context) {
		close(entered)
		<-release
	}
	body := loginJSON(ownerName, "not the right phrase", "000000")
	done := make(chan int)
	go func() { done <- adminCall(h, http.MethodPost, "login", body, "", nil).Code }()
	<-entered

	rec := adminCall(h, http.MethodPost, "login", body, "", nil)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" || counters.logins["busy"] != 1 {
		t.Errorf("a second check at once: %d, %v", rec.Code, counters.logins)
	}
	if rec := adminCall(h, http.MethodGet, "me", "", c.Value, nil); rec.Code != http.StatusOK {
		t.Errorf("someone already logged in: %d, want 200", rec.Code)
	}
	close(release)
	if code := <-done; code != http.StatusUnauthorized {
		t.Errorf("the first check: %d", code)
	}
	f.duringSave = nil
	if rec := adminCall(h, http.MethodPost, "login", body, "", nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("after it finished: %d, want its place free again", rec.Code)
	}
}

func TestLoginIsSavedEvenIfTheVisitorLeaves(t *testing.T) {
	h, f, _ := adminRouter(nil)
	ctx, cancel := context.WithCancel(context.Background())
	var saveErr error
	hasDeadline := false
	f.duringSave = func(ctx context.Context) {
		cancel()
		saveErr = ctx.Err()
		_, hasDeadline = ctx.Deadline()
	}
	req := httptest.NewRequest(http.MethodPost, adminPath+"login", strings.NewReader(loginJSON(ownerName, "not the right phrase", "000000"))).WithContext(ctx)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "shortlink")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if len(f.finished) != 1 || saveErr != nil || !hasDeadline {
		t.Errorf("saved %d, context error %v, has a time limit: %v", len(f.finished), saveErr, hasDeadline)
	}
}

func TestAdminChangesFromOtherSitesAreRefused(t *testing.T) {
	h, f, _ := adminRouter(nil)
	c := logIn(t, h)
	refused := []struct {
		name  string
		extra header
	}{
		{"no X-Requested-With", header{"X-Requested-With": ""}},
		{"cross-site", header{"Sec-Fetch-Site": "cross-site"}},
		{"another subdomain", header{"Sec-Fetch-Site": "same-site"}},
		{"foreign Origin in an old browser", header{"Origin": "https://evil.example"}},
		{"null Origin", header{"Origin": "null"}},
	}
	for _, tt := range refused {
		for _, path := range []string{"login", "logout"} {
			rec := adminCall(h, http.MethodPost, path, loginJSON(ownerName, ownerPhrase, goodCode()), c.Value, tt.extra)
			if rec.Code != http.StatusForbidden || decodeError(t, rec).Error != "cross_site" {
				t.Errorf("%s to %s: %d, want 403", tt.name, path, rec.Code)
			}
		}
	}
	if len(f.sessions) != 1 || len(f.finished) != 1 {
		t.Error("a refused request did something")
	}
	for name, extra := range map[string]header{"same origin": {"Sec-Fetch-Site": "same-origin"}, "own Origin": {"Origin": "http://example.com"}} {
		if rec := adminCall(h, http.MethodPost, "login", loginJSON(ownerName, ownerPhrase, goodCode()), "", extra); rec.Code != http.StatusNoContent {
			t.Errorf("%s: %d, want it allowed", name, rec.Code)
		}
	}
}

func TestAdminIsRateLimitedBeforeTheDatabase(t *testing.T) {
	counters := newFakeCounters()
	h, f, _ := adminRouter(func(d *Deps) {
		d.Admin.Limit = limits.NewLimiter(3, time.Hour, time.Hour, 100)
		d.Counters = counters
	})
	token, _, err := adminTestKeys.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	// All admin routes share the visitor's bucket.
	adminCall(h, http.MethodGet, "me", "", token, nil)
	adminCall(h, http.MethodGet, "audit", "", token, nil)
	adminCall(h, http.MethodPost, "login", loginJSON(ownerName, "not the right phrase", "000000"), "", nil)
	before := f.calls
	for _, path := range []string{"me", "audit", "nothing-here"} {
		if rec := adminCall(h, http.MethodGet, path, "", token, nil); rec.Code != http.StatusTooManyRequests {
			t.Errorf("%s: %d, want 429", path, rec.Code)
		}
	}
	if rec := adminCall(h, http.MethodPost, "login", loginJSON(ownerName, ownerPhrase, goodCode()), "", nil); rec.Code != http.StatusTooManyRequests {
		t.Errorf("login: %d, want 429", rec.Code)
	}
	if f.calls != before || counters.limited["admin"] != 4 {
		t.Errorf("database asked %d times, %d counted", f.calls-before, counters.limited["admin"])
	}
}

func TestAdminWithTheDatabaseDown(t *testing.T) {
	h, f, _ := adminRouter(nil)
	c := logIn(t, h)
	f.err = errors.New("password authentication failed for user shortlink_app")
	for _, rec := range []*httptest.ResponseRecorder{
		adminCall(h, http.MethodGet, "me", "", c.Value, nil),
		adminCall(h, http.MethodPost, "logout", "", c.Value, nil),
		adminCall(h, http.MethodPost, "login", loginJSON(ownerName, ownerPhrase, goodCode()), "", nil),
	} {
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" || strings.Contains(rec.Body.String(), "shortlink_app") {
			t.Errorf("%d %s, want a 503 without the reason", rec.Code, rec.Body.String())
		}
	}
}

func TestLoginRefusesOtherShapes(t *testing.T) {
	h, f, _ := adminRouter(nil)
	for name, body := range map[string]string{
		"not json":     "username=owner",
		"extra fields": `{"username":"owner","password":"x","totp":"000000","admin":true}`,
		"wrong type":   `{"username":"owner","password":"x","totp":123456}`,
	} {
		if rec := adminCall(h, http.MethodPost, "login", body, "", nil); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, rec.Code)
		}
	}
	if f.calls != 0 {
		t.Error("a request that isn't a login reached the database")
	}
}

func TestAuditRoute(t *testing.T) {
	h, f, _ := adminRouter(nil)
	c := logIn(t, h)
	rec := adminCall(h, http.MethodGet, "audit", "", c.Value, nil)
	var got auditResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.Page != 1 || !got.More || len(got.Entries) != 1 || got.Entries[0].Action != "login" {
		t.Errorf("%d %s", rec.Code, rec.Body.String())
	}
	adminCall(h, http.MethodGet, "audit?page=7", "", c.Value, nil)
	if !slices.Equal(f.pages, []int{1, 7}) {
		t.Errorf("pages asked for = %v", f.pages)
	}
	for _, bad := range []string{"0", "-1", "10001", "x", "1.5", "99999999999999999999"} {
		if rec := adminCall(h, http.MethodGet, "audit?page="+bad, "", c.Value, nil); rec.Code != http.StatusBadRequest {
			t.Errorf("page %s: %d, want 400", bad, rec.Code)
		}
	}
	if len(f.pages) != 2 {
		t.Error("a bad page reached the database")
	}
}
