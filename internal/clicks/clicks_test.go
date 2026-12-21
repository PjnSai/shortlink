package clicks

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PjnSai/shortlink/internal/config"
	"github.com/PjnSai/shortlink/internal/limits"
	"github.com/PjnSai/shortlink/internal/store"
)

type fakeWriter struct {
	mu       sync.Mutex
	err      error
	calls    int
	limits   store.RefLimits
	clicks   map[int64]int64
	previews map[int64]int64
	refs     map[string]int64
}

func newFakeWriter() *fakeWriter {
	return &fakeWriter{clicks: map[int64]int64{}, previews: map[int64]int64{}, refs: map[string]int64{}}
}

func (f *fakeWriter) AddClicks(_ context.Context, days []store.DayCount, refs []store.RefCount, limits store.RefLimits) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return f.err
	}
	f.limits = limits
	for _, d := range days {
		f.clicks[d.LinkID] += d.Clicks
		f.previews[d.LinkID] += d.Previews
	}
	for _, r := range refs {
		f.refs[r.Host] += r.Clicks
	}
	return nil
}

func (f *fakeWriter) setErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeWriter) got(linkID int64) (clicks, previews int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.clicks[linkID], f.previews[linkID]
}

type fakeCounters struct {
	mu      sync.Mutex
	events  map[string]int
	dropped map[string]int
	failed  int
}

func newFakeCounters() *fakeCounters {
	return &fakeCounters{events: map[string]int{}, dropped: map[string]int{}}
}

func (c *fakeCounters) ClickEvent(kind string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events[kind]++
}

func (c *fakeCounters) ClickDropped(reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dropped[reason]++
}

func (c *fakeCounters) ClickFlushFailed() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failed++
}

func testLimits() config.ClickLimits {
	return config.ClickLimits{
		Buffer:          100,
		FlushInterval:   10 * time.Millisecond,
		FlushTimeout:    time.Second,
		RetryMaxWait:    40 * time.Millisecond,
		MaxPending:      1000,
		DedupeWindow:    30 * time.Second,
		DedupeEntries:   1000,
		ReferrersPerDay: 50,
		// Set apart from the per-link value so a mix-up shows.
		NewReferrersPerDay: 5000,
	}
}

var testBots = []string{"whatsapp", "slackbot", "facebookexternalhit"}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newTestAggregator(t *testing.T, limits config.ClickLimits) (*Aggregator, *fakeWriter, *fakeCounters, *clock) {
	t.Helper()
	w, c := newFakeWriter(), newFakeCounters()
	a, err := New(w, limits, testBots, slog.New(slog.NewTextHandler(io.Discard, nil)), c)
	if err != nil {
		t.Fatal(err)
	}
	clk := &clock{t: time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)}
	a.now = clk.now
	return a, w, c, clk
}

func visit(addr, userAgent, referer string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/abc1234", nil)
	r.RemoteAddr = addr
	if userAgent != "" {
		r.Header.Set("User-Agent", userAgent)
	}
	if referer != "" {
		r.Header.Set("Referer", referer)
	}
	return r
}

// record sends a visit through Record and the event loop without running
// the timer, so tests decide exactly when to flush.
func record(a *Aggregator, r *http.Request, linkID int64) {
	a.Record(r, linkID)
	a.drain()
}

const browser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/140.0"

func TestCountsAreCorrectAfterAFlush(t *testing.T) {
	a, w, c, _ := newTestAggregator(t, testLimits())

	for i := range 5 {
		record(a, visit("203.0.113."+string(rune('1'+i))+":5000", browser, "https://news.example.org/post?id=7"), 1)
	}
	record(a, visit("203.0.113.9:5000", browser, ""), 1)
	record(a, visit("203.0.113.9:5000", browser, ""), 2)

	if clicks, _ := w.got(1); clicks != 0 {
		t.Fatalf("written before a flush: %d", clicks)
	}
	if !a.flush(context.Background()) {
		t.Fatal("flush failed")
	}
	if clicks, _ := w.got(1); clicks != 6 {
		t.Errorf("link 1 clicks = %d, want 6", clicks)
	}
	if clicks, _ := w.got(2); clicks != 1 {
		t.Errorf("link 2 clicks = %d, want 1", clicks)
	}
	if w.refs["news.example.org"] != 5 || w.refs[HostDirect] != 2 {
		t.Errorf("referrers = %v, want news.example.org 5 and direct 2", w.refs)
	}
	if w.limits != (store.RefLimits{PerLink: 50, NewSites: 5000}) {
		t.Errorf("referrer caps passed to the store = %+v, want 50 per link and 5000 new sites", w.limits)
	}
	if c.events[KindClick] != 7 {
		t.Errorf("click events = %d, want 7", c.events[KindClick])
	}

	// Nothing new, so the second flush doesn't touch the database.
	calls := w.calls
	a.flush(context.Background())
	if w.calls != calls {
		t.Error("an empty flush still called the database")
	}
}

func TestPreviewBotsAreCountedSeparately(t *testing.T) {
	a, w, c, _ := newTestAggregator(t, testLimits())

	record(a, visit("198.51.100.1:1", "WhatsApp/2.24.1 A", ""), 1)
	record(a, visit("198.51.100.1:1", "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)", ""), 1)
	record(a, visit("198.51.100.1:1", "facebookexternalhit/1.1", ""), 1)
	record(a, visit("198.51.100.2:1", browser, ""), 1)
	a.flush(context.Background())

	clicks, previews := w.got(1)
	if clicks != 1 || previews != 3 {
		t.Errorf("clicks = %d, previews = %d; want 1 and 3", clicks, previews)
	}
	if w.refs[HostDirect] != 1 {
		t.Errorf("referrers = %v; previews shouldn't count as referred clicks", w.refs)
	}
	if c.events[KindPreview] != 3 {
		t.Errorf("preview events = %d, want 3", c.events[KindPreview])
	}
}

func TestRepeatClickInsideTheWindowIsNotCounted(t *testing.T) {
	a, w, c, clk := newTestAggregator(t, testLimits())

	record(a, visit("203.0.113.5:4000", browser, ""), 1)
	clk.advance(10 * time.Second)
	// A new port is the same visitor; only the address counts.
	record(a, visit("203.0.113.5:4001", browser, ""), 1)
	// The same visitor on another link is a new click.
	record(a, visit("203.0.113.5:4000", browser, ""), 2)

	clk.advance(21 * time.Second)
	a.forgetOldVisitors()
	record(a, visit("203.0.113.5:4000", browser, ""), 1)
	a.flush(context.Background())

	if clicks, _ := w.got(1); clicks != 2 {
		t.Errorf("link 1 clicks = %d, want 2 (first visit and the one after 30 s)", clicks)
	}
	if clicks, _ := w.got(2); clicks != 1 {
		t.Errorf("link 2 clicks = %d, want 1", clicks)
	}
	if c.events[KindRepeat] != 1 {
		t.Errorf("repeat events = %d, want 1", c.events[KindRepeat])
	}
}

func TestVisitorKeyHidesTheAddress(t *testing.T) {
	a, _, _, _ := newTestAggregator(t, testLimits())
	b, _, _, _ := newTestAggregator(t, testLimits())

	k := a.visitor("203.0.113.5:4000", 1)
	if k != a.visitor("203.0.113.5:9", 1) {
		t.Error("port changed the visitor key")
	}
	if k == a.visitor("203.0.113.6:4000", 1) || k == a.visitor("203.0.113.5:4000", 2) {
		t.Error("different address or link gave the same key")
	}
	if k == b.visitor("203.0.113.5:4000", 1) {
		t.Error("two processes made the same key, so the HMAC key isn't random")
	}
	if strings.Contains(string(k[:]), "203.0.113.5") {
		t.Error("raw address inside the key")
	}
}

func TestIPv6VisitorsAreGroupedBy64(t *testing.T) {
	a, _, _, _ := newTestAggregator(t, testLimits())

	k := a.visitor("[2001:db8:1:2::a]:443", 1)
	if k != a.visitor("[2001:db8:1:2:ffff:ffff:ffff:ffff]:80", 1) {
		t.Error("two addresses in the same /64 gave different keys")
	}
	if k == a.visitor("[2001:db8:1:3::a]:443", 1) {
		t.Error("a different /64 gave the same key")
	}
	if a.visitor("[::ffff:192.0.2.1]:1", 1) != a.visitor("192.0.2.1:1", 1) {
		t.Error("an IPv4-mapped address wasn't treated as IPv4")
	}
	if a.visitor("192.0.2.1:1", 1) == a.visitor("192.0.2.2:1", 1) {
		t.Error("IPv4 addresses were grouped")
	}
}

func TestDedupeCapStillCounts(t *testing.T) {
	limits := testLimits()
	limits.DedupeEntries = 2
	a, w, _, _ := newTestAggregator(t, limits)

	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.3"} {
		record(a, visit(ip+":1", browser, ""), 1)
	}
	a.flush(context.Background())
	if len(a.seen) != 2 {
		t.Errorf("remembered visitors = %d, want the cap of 2", len(a.seen))
	}
	// The third visitor wasn't remembered, so its repeat is counted.
	if clicks, _ := w.got(1); clicks != 4 {
		t.Errorf("clicks = %d, want 4", clicks)
	}
}

func TestFullBufferDropsEventsAndCountsThem(t *testing.T) {
	limits := testLimits()
	limits.Buffer = 3
	a, w, c, _ := newTestAggregator(t, limits)

	// Nothing reads the channel, as if the loop were busy writing.
	for i := range 5 {
		a.Record(visit("192.0.2."+string(rune('1'+i))+":1", browser, ""), 1)
	}
	if c.dropped[DropBufferFull] != 2 {
		t.Errorf("dropped = %d, want 2", c.dropped[DropBufferFull])
	}
	a.drain()
	a.flush(context.Background())
	if clicks, _ := w.got(1); clicks != 3 {
		t.Errorf("clicks = %d, want the 3 that fit", clicks)
	}
}

func TestPendingCapDropsNewKeysOnly(t *testing.T) {
	limits := testLimits()
	limits.MaxPending = 4
	a, w, c, _ := newTestAggregator(t, limits)
	w.setErr(errors.New("database down"))

	// Each link adds two keys: its day and its referrer.
	record(a, visit("192.0.2.1:1", browser, ""), 1)
	record(a, visit("192.0.2.2:1", browser, ""), 2)
	record(a, visit("192.0.2.3:1", browser, ""), 3)
	// Existing keys can still grow.
	record(a, visit("192.0.2.4:1", browser, ""), 1)
	a.flush(context.Background())

	if c.dropped[DropPendingFull] != 1 {
		t.Errorf("dropped = %d, want 1 (link 3)", c.dropped[DropPendingFull])
	}
	if a.pending() != 4 {
		t.Errorf("pending keys = %d, want 4", a.pending())
	}

	w.setErr(nil)
	a.flush(context.Background())
	if clicks, _ := w.got(1); clicks != 2 {
		t.Errorf("link 1 clicks = %d, want 2", clicks)
	}
}

func TestCountsSurviveADatabaseOutage(t *testing.T) {
	a, w, c, _ := newTestAggregator(t, testLimits())
	w.setErr(errors.New("connection refused"))

	record(a, visit("192.0.2.1:1", browser, ""), 1)
	record(a, visit("192.0.2.2:1", browser, ""), 1)
	for range 3 {
		if a.flush(context.Background()) {
			t.Fatal("flush reported success while the database was down")
		}
	}
	record(a, visit("192.0.2.3:1", browser, ""), 1)
	if c.failed != 3 {
		t.Errorf("failed flushes = %d, want 3", c.failed)
	}

	w.setErr(nil)
	if !a.flush(context.Background()) {
		t.Fatal("flush failed after the database came back")
	}
	if clicks, _ := w.got(1); clicks != 3 {
		t.Errorf("clicks = %d, want 3, written once", clicks)
	}
	a.flush(context.Background())
	if clicks, _ := w.got(1); clicks != 3 {
		t.Errorf("clicks = %d after another flush, want still 3", clicks)
	}
}

func TestClicksAreGroupedByUTCDay(t *testing.T) {
	a, _, _, clk := newTestAggregator(t, testLimits())
	clk.t = time.Date(2026, 12, 17, 23, 59, 59, 0, time.UTC)
	record(a, visit("192.0.2.1:1", browser, ""), 1)
	clk.advance(2 * time.Second)
	record(a, visit("192.0.2.2:1", browser, ""), 1)

	if len(a.days) != 2 {
		t.Errorf("day keys = %d, want 2 either side of midnight UTC", len(a.days))
	}
}

func TestRunFlushesOnTickAndOnShutdown(t *testing.T) {
	a, w, _, _ := newTestAggregator(t, testLimits())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		a.Run(ctx)
		close(done)
	}()

	a.Record(visit("192.0.2.1:1", browser, ""), 1)
	deadline := time.Now().Add(2 * time.Second)
	for {
		if clicks, _ := w.got(1); clicks == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the ticker never flushed")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Stop the ticker from getting there first, so this one only goes
	// out on shutdown.
	w.setErr(errors.New("down"))
	a.Record(visit("192.0.2.2:1", browser, ""), 1)
	time.Sleep(30 * time.Millisecond)
	w.setErr(nil)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run didn't return after cancel")
	}
	if clicks, _ := w.got(1); clicks != 2 {
		t.Errorf("clicks = %d, want 2 after the shutdown flush", clicks)
	}
}

func TestRetryWaitDoublesUpToTheLimit(t *testing.T) {
	base, limit := 2*time.Second, time.Minute
	var got []time.Duration
	var w time.Duration
	for range 7 {
		w = nextWait(w, base, limit)
		got = append(got, w)
	}
	want := []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second, time.Minute, time.Minute}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("waits = %v, want %v", got, want)
		}
	}
}

// The router stores the visitor's address read through trusted proxies.
// Behind a proxy every connection comes from the proxy, so using it for the
// repeat check would treat different visitors as one.
func TestRepeatCheckUsesTheRoutersClientAddress(t *testing.T) {
	a, _, c, _ := newTestAggregator(t, testLimits())
	behindProxy := func(client string) *http.Request {
		r := visit("10.0.0.5:41000", browser, "")
		return r.WithContext(limits.WithClient(r.Context(), netip.MustParseAddr(client)))
	}

	record(a, behindProxy("203.0.113.1"), 1)
	record(a, behindProxy("203.0.113.2"), 1)
	if c.events[KindClick] != 2 || c.events[KindRepeat] != 0 {
		t.Errorf("two visitors behind one proxy: events = %v, want 2 clicks", c.events)
	}

	r := visit("10.0.0.6:5000", browser, "")
	record(a, r.WithContext(limits.WithClient(r.Context(), netip.MustParseAddr("203.0.113.1"))), 1)
	if c.events[KindRepeat] != 1 {
		t.Errorf("same visitor through another proxy connection: events = %v, want 1 repeat", c.events)
	}
}
