package cache

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/redis/go-redis/v9"
	"github.com/testcontainers/testcontainers-go"
	tcredis "github.com/testcontainers/testcontainers-go/modules/redis"

	"github.com/PjnSai/shortlink/internal/config"
	"github.com/PjnSai/shortlink/internal/metrics"
	"github.com/PjnSai/shortlink/internal/store"
)

type fakeSource struct {
	mu        sync.Mutex
	links     map[string]store.Link
	lookups   int
	lookupErr error
	statusErr error
	deletes   int
	deleteErr error
	// duringDelete runs just before the row goes, like a visitor arriving
	// in the middle of a delete.
	duringDelete func()
}

func newFakeSource(codes ...string) *fakeSource {
	f := &fakeSource{links: map[string]store.Link{}}
	for i, code := range codes {
		f.links[code] = store.Link{ID: int64(i + 1), Code: code, TargetURL: "https://example.com/" + code, Status: store.StatusActive}
	}
	return f
}

func (f *fakeSource) ByCode(_ context.Context, code string) (store.Link, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lookups++
	if f.lookupErr != nil {
		return store.Link{}, f.lookupErr
	}
	l, ok := f.links[code]
	if !ok {
		return store.Link{}, store.ErrNotFound
	}
	return l, nil
}

func (f *fakeSource) SetStatus(_ context.Context, code, status string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.statusErr != nil {
		return f.statusErr
	}
	l, ok := f.links[code]
	if !ok {
		return store.ErrNotFound
	}
	l.Status = status
	f.links[code] = l
	return nil
}

func (f *fakeSource) Delete(_ context.Context, code string, _ []byte) error {
	if f.duringDelete != nil {
		f.duringDelete()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletes++
	if _, ok := f.links[code]; !ok {
		return store.ErrNotFound
	}
	delete(f.links, code)
	return f.deleteErr
}

func (f *fakeSource) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lookups
}

func testLimits() config.CacheLimits {
	return config.CacheLimits{
		L1Entries:       100,
		L1TTL:           time.Minute,
		NotFoundTTL:     time.Minute,
		RedisTTL:        time.Hour,
		RedisTimeout:    200 * time.Millisecond,
		RedisMaxConns:   10,
		LookupTimeout:   5 * time.Second,
		DeleteTimeout:   5 * time.Second,
		ChangeMarker:    time.Minute,
		ClearAgainAfter: 6 * time.Second,
		ClearRetry:      time.Second,
		ClearBatch:      2,
		BreakerFailures: 5,
		BreakerCooldown: time.Minute,
	}
}

// setStatus changes a link the way the admin's store does.
func setStatus(c *Cache, src Source, code, status string) (cleared bool, err error) {
	return c.Change(context.Background(), func(ctx context.Context) ([]string, error) {
		if err := src.(interface {
			SetStatus(ctx context.Context, code, status string) error
		}).SetStatus(ctx, code, status); err != nil {
			return nil, err
		}
		return []string{code}, nil
	})
}

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func mustGet(t *testing.T, c *Cache, code string) store.Link {
	t.Helper()
	l, err := c.ByCode(context.Background(), code)
	if err != nil {
		t.Fatalf("ByCode(%s): %v", code, err)
	}
	return l
}

func TestMemoryHitSkipsTheSource(t *testing.T) {
	src := newFakeSource("abc1234")
	m := metrics.New()
	c := New(src, nil, testLimits(), discardLogger(), m)

	for range 200 {
		if l := mustGet(t, c, "abc1234"); l.TargetURL != "https://example.com/abc1234" {
			t.Fatalf("got %+v", l)
		}
	}
	if src.count() != 1 {
		t.Errorf("source lookups = %d, want 1", src.count())
	}
	if got := testutil.ToFloat64(m.CacheLookups.WithLabelValues(metrics.FromL1)); got != 199 {
		t.Errorf("l1 hits = %v, want 199", got)
	}
	if got := testutil.ToFloat64(m.CacheLookups.WithLabelValues(metrics.FromDatabase)); got != 1 {
		t.Errorf("database lookups = %v, want 1", got)
	}
}

func TestUnknownCodesAreRememberedBriefly(t *testing.T) {
	src := newFakeSource()
	limits := testLimits()
	limits.NotFoundTTL = 50 * time.Millisecond
	c := New(src, nil, limits, discardLogger(), nil)

	for range 10 {
		if _, err := c.ByCode(context.Background(), "nope123"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("error = %v, want ErrNotFound", err)
		}
	}
	if src.count() != 1 {
		t.Fatalf("source lookups = %d, want 1", src.count())
	}

	time.Sleep(80 * time.Millisecond)
	_, _ = c.ByCode(context.Background(), "nope123")
	if src.count() != 2 {
		t.Errorf("after the not-found TTL, source lookups = %d, want 2", src.count())
	}
}

func TestNewLinkIsNotStuckAsMissing(t *testing.T) {
	src := newFakeSource()
	c := New(src, nil, testLimits(), discardLogger(), nil)

	if _, err := c.ByCode(context.Background(), "new1234"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("error = %v, want ErrNotFound", err)
	}
	src.mu.Lock()
	src.links["new1234"] = store.Link{ID: 9, Code: "new1234", TargetURL: "https://example.com/new", Status: store.StatusActive}
	src.mu.Unlock()

	c.ForgetMissing("new1234")
	if l := mustGet(t, c, "new1234"); l.ID != 9 {
		t.Errorf("got %+v, want the new link", l)
	}
}

// slowSource holds every lookup until release is closed, so many requests
// can be made to miss the same code at once. Like the database, it gives
// up when its context is cancelled.
type slowSource struct {
	*fakeSource
	release chan struct{}
}

func (s *slowSource) ByCode(ctx context.Context, code string) (store.Link, error) {
	select {
	case <-s.release:
	case <-ctx.Done():
		return store.Link{}, ctx.Err()
	}
	return s.fakeSource.ByCode(ctx, code)
}

func TestParallelMissesShareOneRead(t *testing.T) {
	src := &slowSource{fakeSource: newFakeSource("abc1234"), release: make(chan struct{})}
	m := metrics.New()
	c := New(src, nil, testLimits(), discardLogger(), m)

	const n = 50
	errs := make(chan error, n)
	for range n {
		go func() {
			l, err := c.ByCode(context.Background(), "abc1234")
			if err == nil && l.ID != 1 {
				err = errors.New("wrong link returned")
			}
			errs <- err
		}()
	}
	// Give every request time to reach the cache while the read is held.
	time.Sleep(50 * time.Millisecond)
	close(src.release)
	for range n {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}

	if src.count() != 1 {
		t.Errorf("source lookups = %d, want 1 for %d parallel misses", src.count(), n)
	}
	shared := testutil.ToFloat64(m.CacheLookups.WithLabelValues(metrics.FromShared))
	l1 := testutil.ToFloat64(m.CacheLookups.WithLabelValues(metrics.FromL1))
	if db := testutil.ToFloat64(m.CacheLookups.WithLabelValues(metrics.FromDatabase)); db != 1 || shared+l1 != n-1 {
		t.Errorf("database %v, shared %v, l1 %v; want 1 and %d between shared and l1", db, shared, l1, n-1)
	}
}

func TestOneVisitorLeavingDoesNotFailTheOthers(t *testing.T) {
	src := &slowSource{fakeSource: newFakeSource("abc1234"), release: make(chan struct{})}
	c := New(src, nil, testLimits(), discardLogger(), nil)

	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() {
		_, err := c.ByCode(ctx, "abc1234")
		first <- err
	}()
	time.Sleep(20 * time.Millisecond) // the first request is now doing the read
	second := make(chan error, 1)
	go func() {
		_, err := c.ByCode(context.Background(), "abc1234")
		second <- err
	}()
	time.Sleep(20 * time.Millisecond)

	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Errorf("first request error = %v, want context.Canceled", err)
	}
	close(src.release)
	if err := <-second; err != nil {
		t.Errorf("second request failed after the first left: %v", err)
	}
	if src.count() != 1 {
		t.Errorf("source lookups = %d, want 1", src.count())
	}
}

func TestSourceErrorsAreNotCached(t *testing.T) {
	src := newFakeSource("abc1234")
	src.lookupErr = errors.New("database down")
	c := New(src, nil, testLimits(), discardLogger(), nil)

	if _, err := c.ByCode(context.Background(), "abc1234"); err == nil || errors.Is(err, store.ErrNotFound) {
		t.Fatalf("error = %v, want the database error", err)
	}
	src.lookupErr = nil
	if l := mustGet(t, c, "abc1234"); l.Status != store.StatusActive {
		t.Errorf("after the database recovered got %+v", l)
	}
}

func TestDisablingClearsTheMemoryCache(t *testing.T) {
	src := newFakeSource("abc1234")
	c := New(src, nil, testLimits(), discardLogger(), nil)

	mustGet(t, c, "abc1234")
	if cleared, err := setStatus(c, src, "abc1234", store.StatusDisabled); err != nil || !cleared {
		t.Fatalf("disabling: %v %v", cleared, err)
	}
	if l := mustGet(t, c, "abc1234"); l.Status != store.StatusDisabled {
		t.Errorf("status after disabling = %q, want disabled", l.Status)
	}
}

func TestFailedStatusChangeLeavesCacheAlone(t *testing.T) {
	src := newFakeSource("abc1234")
	c := New(src, nil, testLimits(), discardLogger(), nil)
	mustGet(t, c, "abc1234")

	src.statusErr = errors.New("database down")
	if _, err := setStatus(c, src, "abc1234", store.StatusDisabled); err == nil {
		t.Fatal("the change hid the database error")
	}
	mustGet(t, c, "abc1234")
	if src.count() != 1 {
		t.Errorf("source lookups = %d, want 1 (the entry should still be cached)", src.count())
	}
}

// startRedis runs the same Redis version as docker-compose.yml.
func startRedis(t *testing.T) (*redis.Client, *tcredis.RedisContainer) {
	t.Helper()
	if testing.Short() {
		t.Skip("needs Docker; run without -short")
	}
	ctx := context.Background()
	ctr, err := tcredis.Run(ctx, "redis:8-alpine")
	testcontainers.CleanupContainer(t, ctr)
	if err != nil {
		t.Fatalf("starting redis: %v", err)
	}
	url, err := ctr.ConnectionString(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rdb, err := NewRedisClient(url, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rdb.Close() })
	return rdb, ctr
}

func TestRedisLayer(t *testing.T) {
	rdb, _ := startRedis(t)
	ctx := context.Background()

	t.Run("a second server finds the link in redis", func(t *testing.T) {
		src := newFakeSource("abc1234")
		first := New(src, rdb, testLimits(), discardLogger(), nil)
		mustGet(t, first, "abc1234")

		m := metrics.New()
		second := New(src, rdb, testLimits(), discardLogger(), m)
		l := mustGet(t, second, "abc1234")
		if l.ID != 1 || l.TargetURL != "https://example.com/abc1234" || l.Status != store.StatusActive {
			t.Errorf("from redis got %+v", l)
		}
		if src.count() != 1 {
			t.Errorf("source lookups = %d, want 1", src.count())
		}
		if got := testutil.ToFloat64(m.CacheLookups.WithLabelValues(metrics.FromRedis)); got != 1 {
			t.Errorf("redis hits = %v, want 1", got)
		}
	})

	t.Run("expiry survives the round trip", func(t *testing.T) {
		expires := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
		src := newFakeSource("exp1234")
		l := src.links["exp1234"]
		l.ExpiresAt = &expires
		src.links["exp1234"] = l

		mustGet(t, New(src, rdb, testLimits(), discardLogger(), nil), "exp1234")
		got := mustGet(t, New(src, rdb, testLimits(), discardLogger(), nil), "exp1234")
		if got.ExpiresAt == nil || !got.ExpiresAt.Equal(expires) {
			t.Errorf("ExpiresAt = %v, want %v", got.ExpiresAt, expires)
		}
	})

	t.Run("unknown codes are not written to redis", func(t *testing.T) {
		c := New(newFakeSource(), rdb, testLimits(), discardLogger(), nil)
		_, _ = c.ByCode(ctx, "nope123")
		if n, _ := rdb.Exists(ctx, "l:nope123").Result(); n != 0 {
			t.Error("not-found entry was stored in redis")
		}
	})

	t.Run("disabling clears redis for every server", func(t *testing.T) {
		src := newFakeSource("dis1234")
		first := New(src, rdb, testLimits(), discardLogger(), nil)
		mustGet(t, first, "dis1234")

		if cleared, err := setStatus(first, src, "dis1234", store.StatusDisabled); err != nil || !cleared {
			t.Fatalf("disabling: %v %v", cleared, err)
		}
		if n, _ := rdb.Exists(ctx, "l:dis1234").Result(); n != 0 {
			t.Fatal("redis still holds the link after disabling")
		}
		second := New(src, rdb, testLimits(), discardLogger(), nil)
		if l := mustGet(t, second, "dis1234"); l.Status != store.StatusDisabled {
			t.Errorf("another server sees status %q, want disabled", l.Status)
		}
	})

	t.Run("an unreadable value falls back to the database", func(t *testing.T) {
		if err := rdb.Set(ctx, "l:bad1234", "not json", time.Hour).Err(); err != nil {
			t.Fatal(err)
		}
		src := newFakeSource("bad1234")
		c := New(src, rdb, testLimits(), discardLogger(), nil)
		if l := mustGet(t, c, "bad1234"); l.TargetURL != "https://example.com/bad1234" {
			t.Errorf("got %+v", l)
		}
		if src.count() != 1 {
			t.Errorf("source lookups = %d, want 1", src.count())
		}
		raw, _ := rdb.Get(ctx, "l:bad1234").Result()
		if raw == "not json" {
			t.Error("the bad value was not replaced")
		}
	})
}

func TestRedirectsKeepWorkingWhenRedisStops(t *testing.T) {
	rdb, ctr := startRedis(t)
	ctx := context.Background()

	codes := []string{"aaa0001", "aaa0002", "aaa0003", "aaa0004", "aaa0005", "aaa0006", "aaa0007", "aaa0008"}
	src := newFakeSource(codes...)
	warm := New(src, rdb, testLimits(), discardLogger(), nil)
	mustGet(t, warm, codes[0])

	if err := ctr.Stop(ctx, nil); err != nil {
		t.Fatalf("stopping redis: %v", err)
	}

	m := metrics.New()
	c := New(src, rdb, testLimits(), discardLogger(), m)
	for _, code := range codes {
		l := mustGet(t, c, code)
		if l.Code != code || l.Status != store.StatusActive {
			t.Fatalf("with redis down, %s gave %+v", code, l)
		}
	}

	// Each early lookup fails a GET and a SET. The fifth failure opens the
	// breaker, and after that Redis isn't tried at all.
	if got := testutil.ToFloat64(m.RedisErrors); got != 5 {
		t.Errorf("redis errors = %v, want 5 (the breaker should stop further calls)", got)
	}
	if got := testutil.ToFloat64(m.CacheLookups.WithLabelValues(metrics.FromDatabase)); got != float64(len(codes)) {
		t.Errorf("database lookups = %v, want %d", got, len(codes))
	}

	// A status change still has to report that Redis couldn't be cleared.
	if cleared, _ := setStatus(c, src, codes[1], store.StatusDisabled); cleared {
		t.Error("the change said the cache was cleared while redis is down")
	}
	if l := mustGet(t, c, codes[1]); l.Status != store.StatusDisabled {
		t.Errorf("this server still serves status %q after disabling", l.Status)
	}
}
