package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PjnSai/shortlink/internal/cache"
	"github.com/PjnSai/shortlink/internal/store"
)

// fakeControls records what it's asked to do. What each action does is
// tested in the store.
type fakeControls struct {
	did     []string
	err     error
	links   []store.AdminLink
	filter  store.LinkFilter
	paused  bool
	mode    *bool
	invite  store.NewInvite
	bulkIDs []string
}

func (f *fakeControls) do(format string, args ...any) error {
	f.did = append(f.did, fmt.Sprintf(format, args...))
	return f.err
}

func (f *fakeControls) Search(_ context.Context, filter store.LinkFilter, page, size int) ([]store.AdminLink, bool, error) {
	f.filter = filter
	return f.links, true, f.do("search page %d size %d", page, size)
}

func (f *fakeControls) Totals(_ context.Context, day time.Time) (store.Totals, error) {
	return store.Totals{Links: 1, Disabled: 2, ClicksToday: 3, CreatedToday: 4, ReferrersToday: 5}, f.do("totals %s", day.Format(time.DateOnly))
}
func (f *fakeControls) Disable(_ context.Context, code, reason string) error {
	return f.do("disable %s %s", code, reason)
}
func (f *fakeControls) Enable(_ context.Context, code string) error { return f.do("enable %s", code) }
func (f *fakeControls) Hold(_ context.Context, code string, keepFor time.Duration, reason string) error {
	return f.do("hold %s %v %s", code, keepFor, reason)
}
func (f *fakeControls) ReleaseHold(_ context.Context, code string) error {
	return f.do("release %s", code)
}
func (f *fakeControls) DeleteByAdmin(_ context.Context, code string) error {
	return f.do("delete %s", code)
}
func (f *fakeControls) CountBulk(_ context.Context, t store.BulkTarget) (int, error) {
	return 7, f.do("count %+v", t)
}
func (f *fakeControls) BulkDisable(_ context.Context, t store.BulkTarget, reason string) (int64, []string, error) {
	return 42, f.bulkIDs, f.do("bulk %+v %s", t, reason)
}
func (f *fakeControls) UndoBulk(_ context.Context, id int64) ([]string, int, error) {
	return f.bulkIDs, 1, f.do("undo %d", id)
}
func (f *fakeControls) DeletedPage(_ context.Context, page, size int) ([]store.DeletedLink, bool, error) {
	return []store.DeletedLink{{ID: 5, Code: "abc1234"}}, false, f.do("deleted page %d size %d", page, size)
}
func (f *fakeControls) DeletedCode(context.Context, int64) (string, error) { return "abc1234", f.err }
func (f *fakeControls) EraseDeleted(_ context.Context, id int64) error     { return f.do("erase %d", id) }
func (f *fakeControls) BlockedDomains(context.Context) (blocked, unblocked []store.BlockedDomain, err error) {
	return []store.BlockedDomain{{ID: 1, Domain: "evil.example"}}, []store.BlockedDomain{{ID: 2, Domain: "old.example"}}, f.do("blocked")
}
func (f *fakeControls) EraseUnblocked(_ context.Context, id int64) error {
	return f.do("erase unblocked %d", id)
}
func (f *fakeControls) UnblockDomain(_ context.Context, domain string) error {
	return f.do("unblock %s", domain)
}
func (f *fakeControls) CreationPaused(context.Context) (bool, error) { return f.paused, f.err }
func (f *fakeControls) InviteMode(context.Context) (*bool, error)    { return f.mode, f.err }
func (f *fakeControls) Change(_ context.Context, c store.SwitchChange) error {
	b, _ := json.Marshal(c)
	return f.do("switch %s", b)
}

type fakeInvites struct{ *fakeControls }

func (f fakeInvites) Create(_ context.Context, n store.NewInvite) (store.Invite, error) {
	f.invite = n
	return store.Invite{ID: 3, Label: n.Label, MaxUses: n.MaxUses}, f.do("invite")
}
func (f fakeInvites) List(context.Context) ([]store.Invite, error) { return nil, f.do("invites") }
func (f fakeInvites) Revoke(_ context.Context, id int64) error     { return f.do("revoke %d", id) }
func (f fakeInvites) ClearLabel(_ context.Context, id int64) error { return f.do("label %d", id) }

// fakeChanger is the cache. It notes what it was asked to clear.
type fakeChanger struct {
	f          *fakeControls
	uncleared  bool
	removeFail error
}

func (c *fakeChanger) Change(ctx context.Context, change func(ctx context.Context) ([]string, error)) (bool, error) {
	codes, err := change(ctx)
	c.f.did = append(c.f.did, "clear "+strings.Join(codes, ","))
	return !c.uncleared, err
}

func (c *fakeChanger) Remove(ctx context.Context, code string, remove func(ctx context.Context) error) error {
	c.f.did = append(c.f.did, "clear "+code)
	if c.removeFail != nil {
		return c.removeFail
	}
	return remove(ctx)
}

// controlRouter returns a router with someone logged in, and their cookie.
func controlRouter(t *testing.T) (http.Handler, *fakeControls, *fakeChanger, string) {
	t.Helper()
	f := &fakeControls{bulkIDs: []string{"aaa1111", "bbb2222"}}
	c := &fakeChanger{f: f}
	h, _, _ := adminRouter(func(d *Deps) {
		d.Admin.Links, d.Admin.Invites, d.Admin.Switches, d.Admin.Cache = f, fakeInvites{f}, f, c
	})
	return h, f, c, logIn(t, h).Value
}

func TestAdminControls(t *testing.T) {
	for _, tt := range []struct {
		route, body string
		status      int
		did         string // everything the store and cache were asked, in order
		reply       string // part of the reply
	}{
		{"GET stats", "", 200, "totals 2026-12-15", `"links_created_today":{"used":4,"cap":1000}`},
		{"POST links/abc1234/disable", `{"reason":" phishing "}`, 200, "disable abc1234 phishing|clear abc1234", `{"cache_cleared":true}`},
		{"POST links/abc1234/disable", `{"reason":"  "}`, 400, "", "invalid_request"},
		{"POST links/abc1234/disable", `{"reason":"two\nlines"}`, 400, "", "invalid_request"},
		{"POST links/abc1234/disable", `{"reason":"` + strings.Repeat("x", 501) + `"}`, 400, "", "invalid_request"},
		{"POST links/not-a-code/disable", `{"reason":"x"}`, 404, "", "not_found"},
		{"POST links/abc1234/enable", "", 200, "enable abc1234|clear abc1234", "cache_cleared"},
		{"DELETE links/abc1234", "", 204, "clear abc1234|delete abc1234", ""},
		{"POST links/abc1234/hold", `{"days":365,"reason":"police"}`, 204, "hold abc1234 8760h0m0s police", ""},
		{"POST links/abc1234/hold", `{"days":366,"reason":"police"}`, 400, "", "invalid_request"},
		{"POST links/abc1234/hold", `{"days":90,"reason":"police"}`, 400, "", "from 91 to 365"},
		{"POST links/abc1234/hold", `{"days":200}`, 400, "", "invalid_request"},
		{"DELETE links/abc1234/hold", "", 204, "release abc1234", ""},

		{"POST links/bulk-disable", `{"by":"domain","value":"Evil.example","dry_run":true}`, 200, "count {InviteID:0 Domain:evil.example CreatorOf:}", `"dry_run":true,"links":7`},
		{"POST links/bulk-disable", `{"by":"domain","value":"evil.example","reason":"x"}`, 200, "bulk {InviteID:0 Domain:evil.example CreatorOf:} x|clear aaa1111,bbb2222", `"links":2,"action_id":42,"cache_cleared":true`},
		{"POST links/bulk-disable", `{"by":"domain","value":"evil.example"}`, 400, "", "invalid_request"},
		{"POST links/bulk-disable", `{"by":"domain","value":"github.io","reason":"x"}`, 400, "", "Many separate sites"},
		{"POST links/bulk-disable", `{"by":"domain","value":"co.uk","dry_run":true}`, 400, "", "Many separate sites"},
		{"POST links/bulk-disable", `{"by":"invite","value":"12","reason":"x"}`, 200, "bulk {InviteID:12 Domain: CreatorOf:} x|clear aaa1111,bbb2222", ""},
		{"POST links/bulk-disable", `{"by":"invite","value":"twelve","reason":"x"}`, 404, "", "not_found"},
		{"POST links/bulk-disable", `{"by":"creator","value":"abc1234","reason":"x"}`, 200, "bulk {InviteID:0 Domain: CreatorOf:abc1234} x|clear aaa1111,bbb2222", ""},
		{"POST links/bulk-disable", `{"by":"creator","value":"","reason":"x"}`, 404, "", "not_found"},
		{"POST links/bulk-disable", `{"by":"everything","value":"x","reason":"x"}`, 400, "", "invalid_request"},
		{"POST links/bulk-disable", `{"by":"domain","value":"evil.example","reason":"x","dryrun":true}`, 400, "", "invalid_json"},
		{"POST links/bulk-disable/42/undo", "", 200, "undo 42|clear aaa1111,bbb2222", `{"links":2,"held":1,"cache_cleared":true}`},
		{"POST links/bulk-disable/x/undo", "", 404, "", "not_found"},

		{"GET deleted-links?page=2&page_size=10", "", 200, "deleted page 2 size 10", `"code":"abc1234"`},
		{"DELETE deleted-links/5", "", 204, "clear abc1234|erase 5", ""},
		{"DELETE deleted-links/0", "", 404, "", "not_found"},
		{"GET blocked-domains", "", 200, "blocked", `"unblocked":[{"id":2,"domain":"old.example"`},
		{"DELETE unblocked-domains/2", "", 204, "erase unblocked 2", ""},
		{"DELETE blocked-domains/evil.example", "", 204, "unblock evil.example", ""},

		{"GET invites", "", 200, "invites", `{"invites":[]}`},
		{"POST invites", `{"uses":0}`, 400, "", "invalid_request"},
		{"POST invites", `{"days":366}`, 400, "", "invalid_request"},
		{"POST invites", `{"days":9999999999}`, 400, "", "invalid_request"},
		{"POST invites", `{"label":"` + strings.Repeat("x", 101) + `"}`, 400, "", "invalid_request"},
		{"POST invites/3/revoke", "", 204, "revoke 3", ""},
		{"POST invites/3/clear-label", "", 204, "label 3", ""},
		{"PUT settings", `{"creation_paused":true}`, 204, `switch {"CreationPaused":true,"InviteMode":null}`, ""},
		{"PUT settings", `{}`, 400, "", "invalid_request"},
		{"PUT settings", `{"creation_paused":"yes"}`, 400, "", "invalid_json"},
	} {
		t.Run(tt.route+" "+tt.body[:min(len(tt.body), 70)], func(t *testing.T) {
			h, f, _, token := controlRouter(t)
			method, path, _ := strings.Cut(tt.route, " ")
			rec := adminCall(h, method, path, tt.body, token, nil)
			if rec.Code != tt.status || !strings.Contains(rec.Body.String(), tt.reply) {
				t.Errorf("got %d %s, want %d with %s", rec.Code, rec.Body.String(), tt.status, tt.reply)
			}
			if got := strings.Join(f.did, "|"); got != tt.did {
				t.Errorf("did   %s\nwant  %s", got, tt.did)
			}
		})
	}
}

func TestSearchRoute(t *testing.T) {
	h, f, _, token := controlRouter(t)
	disabled := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	hold := disabled.AddDate(0, 0, 200)
	past := disabled.AddDate(0, 0, 10)
	f.links = []store.AdminLink{{Code: "act0001"}, {Code: "dis0001", DisabledAt: &disabled},
		{Code: "hld0001", DisabledAt: &disabled, HoldUntil: &hold}, {Code: "hld0002", DisabledAt: &disabled, HoldUntil: &past}}

	rec := adminCall(h, http.MethodGet, "links?q=+abc+&status=disabled&domain=Evil.example&invite=3&page=2", "", token, nil)
	if want := (store.LinkFilter{Text: "abc", Status: "disabled", Domain: "evil.example", InviteID: 3}); rec.Code != http.StatusOK || f.filter != want {
		t.Errorf("%d, filter = %+v, want %+v", rec.Code, f.filter, want)
	}
	if !slices.Equal(f.did, []string{"search page 2 size 50"}) {
		t.Errorf("did %v", f.did)
	}
	var got searchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || !got.More || got.Page != 2 || len(got.Links) != 4 {
		t.Fatalf("%v %s", err, rec.Body.String())
	}
	usual := disabled.AddDate(0, 0, 90)
	for i, want := range []*time.Time{nil, &usual, &hold, &usual} {
		if at := got.Links[i].EraseAt; (at == nil) != (want == nil) || (want != nil && !at.Equal(*want)) {
			t.Errorf("%s: erased at %v, want %v", got.Links[i].Code, at, want)
		}
	}

	f.did = nil
	for _, query := range []string{"page=0", "page=x", "page=10001", "page_size=101", "page_size=0", "status=deleted", "domain=co.uk",
		"invite=x", "invite=-1", "q=%00", "q=%ff", "q=" + strings.Repeat("x", 201)} {
		if rec := adminCall(h, http.MethodGet, "links?"+query, "", token, nil); rec.Code != http.StatusBadRequest {
			t.Errorf("%.20s: status %d, want 400", query, rec.Code)
		}
	}
	if len(f.did) != 0 {
		t.Errorf("a refused search reached the store: %v", f.did)
	}
}

func TestInviteFromTheAdminPages(t *testing.T) {
	h, f, _, token := controlRouter(t)
	rec := adminCall(h, http.MethodPost, "invites", `{"label":" for Sam "}`, token, nil)
	var got inviteResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusCreated || len(got.Code) != 29 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	if f.invite.Label != "for Sam" || f.invite.MaxUses != 20 || f.invite.ExpiresIn != 720*time.Hour || len(f.invite.CodeHash) != 32 {
		t.Errorf("left out: %+v, want the usual uses and days", f.invite)
	}
	adminCall(h, http.MethodPost, "invites", `{"uses":1,"days":365}`, token, nil)
	if f.invite.MaxUses != 1 || f.invite.ExpiresIn != 365*24*time.Hour {
		t.Errorf("given: %+v", f.invite)
	}
}

func TestSettingsRoute(t *testing.T) {
	h, f, _, token := controlRouter(t)
	read := func() string {
		return strings.TrimSpace(adminCall(h, http.MethodGet, "settings", "", token, nil).Body.String())
	}
	if got := read(); got != `{"creation_paused":false,"invite_mode":false}` {
		t.Errorf("never set = %s", got)
	}
	on := true
	f.paused, f.mode = true, &on
	if got := read(); got != `{"creation_paused":true,"invite_mode":true}` {
		t.Errorf("both on = %s", got)
	}
}

func TestControlErrors(t *testing.T) {
	for _, tt := range []struct {
		err    error
		status int
		code   string
	}{
		{store.ErrNotFound, 404, "not_found"},
		{store.ErrNotDisabled, 409, "not_disabled"},
		{store.ErrOnHold, 409, "on_hold"},
		{fmt.Errorf("bulk disable: %w", store.ErrNoCreator), 409, "creator_unknown"},
		{fmt.Errorf("bulk disable: %w", store.ErrInviteNotFound), 404, "not_found"},
		{errors.New("dial tcp 10.0.0.9"), 503, "unavailable"},
	} {
		h, f, _, token := controlRouter(t)
		f.err = tt.err
		for _, route := range []string{"DELETE links/abc1234", "POST links/abc1234/enable", "POST links/bulk-disable/42/undo"} {
			method, path, _ := strings.Cut(route, " ")
			rec := adminCall(h, method, path, "", token, nil)
			if rec.Code != tt.status || decodeError(t, rec).Error != tt.code || strings.Contains(rec.Body.String(), "10.0.0.9") {
				t.Errorf("%s with %v: %d %s", route, tt.err, rec.Code, rec.Body.String())
			}
		}
	}
}

func TestControlsWithRedisDown(t *testing.T) {
	h, f, c, token := controlRouter(t)
	c.uncleared = true
	c.removeFail = fmt.Errorf("%w: dial tcp 10.0.0.9", cache.ErrNotCleared)

	// Disabling still works, and says a copy may be left for now.
	rec := adminCall(h, http.MethodPost, "links/abc1234/disable", `{"reason":"x"}`, token, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"cache_cleared":false`) {
		t.Errorf("disable: %d %s", rec.Code, rec.Body.String())
	}
	// Deleting doesn't, because nothing would be left to retry from.
	f.did = nil
	for _, path := range []string{"links/abc1234", "deleted-links/5"} {
		rec := adminCall(h, http.MethodDelete, path, "", token, nil)
		if rec.Code != http.StatusServiceUnavailable || strings.Contains(rec.Body.String(), "10.0.0.9") {
			t.Errorf("%s: %d %s", path, rec.Code, rec.Body.String())
		}
		wantRetryAfter(t, rec, 1, 60)
	}
	if got := strings.Join(f.did, "|"); got != "clear abc1234|clear abc1234" {
		t.Errorf("did %s", got)
	}
}

func TestCreateWhilePausedOrBlocked(t *testing.T) {
	links := newFakeLinks()
	counters := newFakeCounters()
	d := testDeps(nil, links)
	d.Counters = counters
	h := NewRouter(d)

	links.insertErr = store.ErrPaused
	rec := post(t, h, "application/json", createJSON("https://a.example.com/x"))
	if rec.Code != http.StatusServiceUnavailable || decodeError(t, rec).Error != "creation_paused" || counters.refused["paused"] != 1 {
		t.Errorf("paused: %d %s, counted %v", rec.Code, rec.Body.String(), counters.refused)
	}
	wantRetryAfter(t, rec, 60, 3600)
	if want := []string{"a.example.com", "example.com", "com"}; !slices.Equal(links.lastNew.Domains, want) {
		t.Errorf("domains checked with the insert = %v, want %v", links.lastNew.Domains, want)
	}

	links.insertErr = store.ErrBlocked
	rec = post(t, h, "application/json", createJSON("https://example.com/"))
	if rec.Code != http.StatusBadRequest || decodeError(t, rec).Error != "url_not_allowed" {
		t.Errorf("blocked: %d %s", rec.Code, rec.Body.String())
	}
}

func TestDisabledLinkSaysWhenItGoes(t *testing.T) {
	links := newFakeLinks()
	links.addManaged("abc1234", testToken(1), store.StatusDisabled)
	l := links.links["abc1234"]
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	l.DisabledAt = &at
	links.links["abc1234"] = l
	h := NewRouter(testDeps(nil, links))

	rec := manage(h, http.MethodDelete, "abc1234", testToken(1), "")
	if body := rec.Body.String(); rec.Code != http.StatusConflict || !strings.Contains(body, "erased after 1 March 2027") ||
		!strings.Contains(body, `"erase_at":"2027-03-01T00:00:00Z"`) {
		t.Errorf("delete: %d %s", rec.Code, body)
	}
	if rec := manage(h, http.MethodGet, "abc1234", testToken(1), ""); !strings.Contains(rec.Body.String(), `"erase_at":"2027-03-01T00:00:00Z"`) {
		t.Errorf("view: %s", rec.Body.String())
	}
}
