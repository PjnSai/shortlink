// Package clicks counts redirects in memory and writes the totals to
// Postgres in batches, so a redirect never waits on the database.
package clicks

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/PjnSai/shortlink/internal/config"
	"github.com/PjnSai/shortlink/internal/limits"
	"github.com/PjnSai/shortlink/internal/store"
)

// What happened to a recorded redirect, for Counters.ClickEvent.
const (
	KindClick   = "click"
	KindPreview = "preview"
	KindRepeat  = "repeat"
)

// Why an event was thrown away, for Counters.ClickDropped.
const (
	DropBufferFull  = "buffer_full"
	DropPendingFull = "pending_full"
)

// Writer adds counts to the database in one transaction.
type Writer interface {
	AddClicks(ctx context.Context, days []store.DayCount, refs []store.RefCount, limits store.RefLimits) error
}

// Counters feeds /metrics. metrics.Metrics implements it.
type Counters interface {
	ClickEvent(kind string)
	ClickDropped(reason string)
	ClickFlushFailed()
}

type event struct {
	linkID  int64
	day     time.Time
	host    string
	preview bool
	visitor [16]byte
}

type dayKey struct {
	linkID int64
	day    time.Time
}

type refKey struct {
	linkID int64
	day    time.Time
	host   string
}

type dayCount struct {
	clicks, previews int64
}

type Aggregator struct {
	w        Writer
	limits   config.ClickLimits
	bots     []string
	key      []byte
	events   chan event
	counters Counters
	logger   *slog.Logger
	now      func() time.Time

	// Only the Run goroutine touches these, so they need no lock.
	days map[dayKey]dayCount
	refs map[refKey]int64
	seen map[[16]byte]time.Time
}

// New makes an aggregator. The repeat-click key is random, lives only in
// memory and is never stored, so the hashes it makes can't be linked back
// to an address after a restart.
func New(w Writer, limits config.ClickLimits, bots []string, logger *slog.Logger, counters Counters) (*Aggregator, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return &Aggregator{
		w:        w,
		limits:   limits,
		bots:     bots,
		key:      key,
		events:   make(chan event, limits.Buffer),
		counters: counters,
		logger:   logger,
		now:      time.Now,
		days:     map[dayKey]dayCount{},
		refs:     map[refKey]int64{},
		seen:     map[[16]byte]time.Time{},
	}, nil
}

// Record queues one redirect. It never blocks: if the buffer is full the
// event is dropped and counted instead.
func (a *Aggregator) Record(r *http.Request, linkID int64) {
	ev := event{linkID: linkID, day: dayOf(a.now()), preview: isPreview(a.bots, r.UserAgent())}
	if !ev.preview {
		ev.host = referrerHost(r.Header.Get("Referer"))
		ev.visitor = a.visitor(clientAddr(r), linkID)
	}
	select {
	case a.events <- ev:
	default:
		a.dropped(DropBufferFull)
	}
}

// Run collects events and flushes them every flush_interval until ctx is
// cancelled, then writes whatever is left once more before returning.
func (a *Aggregator) Run(ctx context.Context) {
	tick := time.NewTicker(a.limits.FlushInterval)
	defer tick.Stop()

	var wait time.Duration
	var retryAt time.Time
	for {
		select {
		case ev := <-a.events:
			a.add(ev)
		case <-tick.C:
			a.forgetOldVisitors()
			if a.now().Before(retryAt) {
				continue
			}
			if a.flush(ctx) {
				wait, retryAt = 0, time.Time{}
			} else {
				wait = nextWait(wait, a.limits.FlushInterval, a.limits.RetryMaxWait)
				retryAt = a.now().Add(wait)
			}
		case <-ctx.Done():
			a.drain()
			// ctx is already cancelled, so the last write gets its own.
			if !a.flush(context.Background()) {
				a.logger.Error("clicks not written before shutdown", "pending_keys", a.pending())
			}
			return
		}
	}
}

func (a *Aggregator) drain() {
	for {
		select {
		case ev := <-a.events:
			a.add(ev)
		default:
			return
		}
	}
}

func (a *Aggregator) add(ev event) {
	now := a.now()
	if !ev.preview {
		if until, ok := a.seen[ev.visitor]; ok && now.Before(until) {
			a.count(KindRepeat)
			return
		}
	}

	dk := dayKey{ev.linkID, ev.day}
	rk := refKey{ev.linkID, ev.day, ev.host}
	newKeys := 0
	if _, ok := a.days[dk]; !ok {
		newKeys++
	}
	if _, ok := a.refs[rk]; !ok && !ev.preview {
		newKeys++
	}
	if a.pending()+newKeys > a.limits.MaxPending {
		a.dropped(DropPendingFull)
		return
	}

	c := a.days[dk]
	if ev.preview {
		c.previews++
		a.days[dk] = c
		a.count(KindPreview)
		return
	}
	c.clicks++
	a.days[dk] = c
	a.refs[rk]++
	// Past the cap a click is still counted, just not checked for repeats.
	if len(a.seen) < a.limits.DedupeEntries {
		a.seen[ev.visitor] = now.Add(a.limits.DedupeWindow)
	}
	a.count(KindClick)
}

func (a *Aggregator) forgetOldVisitors() {
	now := a.now()
	for k, until := range a.seen {
		if !now.Before(until) {
			delete(a.seen, k)
		}
	}
}

// flush writes everything pending in one transaction. On failure nothing
// is cleared, so the same counts are tried again later.
func (a *Aggregator) flush(ctx context.Context) bool {
	if len(a.days) == 0 {
		return true
	}

	days := make([]store.DayCount, 0, len(a.days))
	for k, c := range a.days {
		days = append(days, store.DayCount{LinkID: k.linkID, Day: k.day, Clicks: c.clicks, Previews: c.previews})
	}
	refs := make([]store.RefCount, 0, len(a.refs))
	for k, n := range a.refs {
		refs = append(refs, store.RefCount{LinkID: k.linkID, Day: k.day, Host: k.host, Clicks: n})
	}
	// A fixed order means two servers flushing at once lock rows in the
	// same order and can't deadlock.
	slices.SortFunc(days, func(x, y store.DayCount) int {
		return cmp.Or(cmp.Compare(x.LinkID, y.LinkID), x.Day.Compare(y.Day))
	})
	slices.SortFunc(refs, func(x, y store.RefCount) int {
		return cmp.Or(cmp.Compare(x.LinkID, y.LinkID), x.Day.Compare(y.Day), cmp.Compare(x.Host, y.Host))
	})

	ctx, cancel := context.WithTimeout(ctx, a.limits.FlushTimeout)
	defer cancel()
	refLimits := store.RefLimits{PerLink: a.limits.ReferrersPerDay, NewSites: a.limits.NewReferrersPerDay}
	if err := a.w.AddClicks(ctx, days, refs, refLimits); err != nil {
		if a.counters != nil {
			a.counters.ClickFlushFailed()
		}
		a.logger.Warn("writing clicks failed, will retry", "pending_keys", a.pending(), "err", err)
		return false
	}
	clear(a.days)
	clear(a.refs)
	return true
}

func (a *Aggregator) pending() int { return len(a.days) + len(a.refs) }

// visitor is an HMAC of the address and the link, so the same person on two
// links isn't treated as a repeat, and the raw address is never kept.
func (a *Aggregator) visitor(addr string, linkID int64) [16]byte {
	mac := hmac.New(sha256.New, a.key)
	_, _ = mac.Write([]byte(visitorAddr(addr)))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(strconv.FormatInt(linkID, 10)))
	var out [16]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// clientAddr is the visitor's address as the router worked it out, through
// any trusted proxies. The connection address is only used when that's
// missing, as in tests that call Record directly.
func clientAddr(r *http.Request) string {
	if addr, ok := limits.Client(r.Context()); ok {
		return addr.String()
	}
	return r.RemoteAddr
}

// visitorAddr groups IPv6 addresses by their /64 (see limits.Group).
func visitorAddr(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	return limits.Group(ip)
}

func (a *Aggregator) count(kind string) {
	if a.counters != nil {
		a.counters.ClickEvent(kind)
	}
}

func (a *Aggregator) dropped(reason string) {
	if a.counters != nil {
		a.counters.ClickDropped(reason)
	}
}

// dayOf gives the UTC date, so every server agrees on which day a click
// belongs to.
func dayOf(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

// nextWait doubles the wait after each failed flush, up to limit.
func nextWait(prev, base, limit time.Duration) time.Duration {
	if prev == 0 {
		return base
	}
	return min(prev*2, limit)
}
