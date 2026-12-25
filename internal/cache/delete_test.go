package cache

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/PjnSai/shortlink/internal/config"
	"github.com/PjnSai/shortlink/internal/store"
)

func TestDeleteClearsEveryLayer(t *testing.T) {
	rdb, _ := startRedis(t)
	ctx := context.Background()
	src := newFakeSource("del1234")
	c := New(src, rdb, testLimits(), discardLogger(), nil)
	mustGet(t, c, "del1234")

	// A visitor on another server loads the link between the first clear
	// and the row going, which puts it back in Redis.
	other := New(src, rdb, testLimits(), discardLogger(), nil)
	src.duringDelete = func() {
		if n, _ := rdb.Exists(ctx, "l:del1234").Result(); n != 0 {
			t.Error("redis wasn't cleared before the row was deleted")
		}
		mustGet(t, other, "del1234")
	}

	if err := c.Delete(ctx, "del1234", nil); err != nil {
		t.Fatal(err)
	}
	if n, _ := rdb.Exists(ctx, "l:del1234").Result(); n != 0 {
		t.Error("redis still holds the deleted link")
	}
	if _, err := c.ByCode(ctx, "del1234"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("after deleting: %v, want ErrNotFound", err)
	}
}

func TestNothingIsDeletedWhileRedisIsDown(t *testing.T) {
	rdb, ctr := startRedis(t)
	ctx := context.Background()
	src := newFakeSource("del1234")
	c := New(src, rdb, testLimits(), discardLogger(), nil)
	mustGet(t, c, "del1234")
	if err := ctr.Stop(ctx, nil); err != nil {
		t.Fatal(err)
	}

	if err := c.Delete(ctx, "del1234", nil); !errors.Is(err, ErrNotCleared) {
		t.Fatalf("error = %v, want ErrNotCleared", err)
	}
	if src.deletes != 0 {
		t.Error("the row was deleted although redis may still hold the link")
	}
	if l := mustGet(t, c, "del1234"); l.Status != store.StatusActive {
		t.Errorf("the link should still work, got %+v", l)
	}
}

func TestRedisFailingAfterTheDeleteLeavesNoCopy(t *testing.T) {
	rdb, ctr := startRedis(t)
	ctx := context.Background()
	src := newFakeSource("del1234")
	c := New(src, rdb, testLimits(), discardLogger(), nil)
	mustGet(t, c, "del1234")
	src.duringDelete = func() {
		if n, _ := rdb.Exists(ctx, "l:del1234").Result(); n != 0 {
			t.Error("a copy was left in redis when it went down")
		}
		_ = ctr.Stop(ctx, nil)
	}

	if err := c.Delete(ctx, "del1234", nil); err != nil {
		t.Fatalf("the link is gone, so the caller shouldn't get %v", err)
	}
	if _, err := c.ByCode(ctx, "del1234"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("after deleting: %v, want ErrNotFound", err)
	}
}

func TestCacheIsClearedWhenTheDeleteReplyIsLost(t *testing.T) {
	src := newFakeSource("del1234")
	src.deleteErr = errors.New("connection reset")
	c := New(src, nil, testLimits(), discardLogger(), nil)
	src.duringDelete = func() { mustGet(t, c, "del1234") }

	if err := c.Delete(context.Background(), "del1234", nil); err == nil {
		t.Fatal("the error was hidden")
	}
	if _, err := c.ByCode(context.Background(), "del1234"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("still served from memory: %v", err)
	}
}

// lateSource reads the row, then holds the answer until release is closed,
// like a slow query that started before a delete and ends after it.
type lateSource struct {
	*fakeSource
	read    chan struct{}
	release chan struct{}
}

func (s *lateSource) ByCode(ctx context.Context, code string) (store.Link, error) {
	l, err := s.fakeSource.ByCode(ctx, code)
	close(s.read)
	<-s.release
	return l, err
}

func TestLateLookupCannotBringADeletedLinkBack(t *testing.T) {
	rdb, _ := startRedis(t)
	ctx := context.Background()
	src := newFakeSource("del1234")
	late := &lateSource{fakeSource: src, read: make(chan struct{}), release: make(chan struct{})}
	other := New(late, rdb, testLimits(), discardLogger(), nil)

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = other.ByCode(ctx, "del1234")
	}()
	<-late.read
	if err := New(src, rdb, testLimits(), discardLogger(), nil).Delete(ctx, "del1234", nil); err != nil {
		t.Fatal(err)
	}
	close(late.release)
	<-done

	if n, _ := rdb.Exists(ctx, "l:del1234").Result(); n != 0 {
		t.Error("the late lookup put the deleted link back in redis")
	}
}

func TestDeleteTakesEffectOnEveryServer(t *testing.T) {
	rdb, _ := startRedis(t)
	ctx := context.Background()
	src := newFakeSource("del1234")
	first := New(src, rdb, testLimits(), discardLogger(), nil)
	other := New(src, rdb, testLimits(), discardLogger(), nil)
	mustGet(t, first, "del1234")
	mustGet(t, other, "del1234")

	if err := first.Delete(ctx, "del1234", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := other.ByCode(ctx, "del1234"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("another server still serves the deleted link from memory: %v", err)
	}
}

// deadRedis is a client for a Redis that isn't there.
func deadRedis(t *testing.T) *redis.Client {
	t.Helper()
	rdb, err := NewRedisClient("redis://127.0.0.1:1", testLimits())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rdb.Close() })
	return rdb
}

func TestServerThatLosesRedisStillSeesTheDelete(t *testing.T) {
	src := newFakeSource("del1234")
	cutOff := New(src, deadRedis(t), testLimits(), discardLogger(), nil)
	mustGet(t, cutOff, "del1234")
	if err := src.Delete(context.Background(), "del1234", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := cutOff.ByCode(context.Background(), "del1234"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("served from memory without asking the database: %v", err)
	}
}

func TestNothingIsServedWhenRedisAndTheDatabaseAreDown(t *testing.T) {
	src := newFakeSource("abc1234")
	c := New(src, deadRedis(t), testLimits(), discardLogger(), nil)
	mustGet(t, c, "abc1234")
	src.lookupErr = errors.New("database down")
	if _, err := c.ByCode(context.Background(), "abc1234"); !errors.Is(err, src.lookupErr) {
		t.Errorf("error = %v, want the database error, not an old copy", err)
	}
	src.lookupErr = nil
	mustGet(t, c, "abc1234")
}

// restartRedis leaves Redis as a restart would: running, but empty.
func restartRedis(t *testing.T, rdb *redis.Client, code string) {
	t.Helper()
	if err := rdb.Del(context.Background(), redisKey(code), markerKey(code)).Err(); err != nil {
		t.Fatal(err)
	}
}

func quickClears() config.CacheLimits {
	l := testLimits()
	l.ClearAgainAfter = 150 * time.Millisecond
	l.ClearRetry = 20 * time.Millisecond
	return l
}

func TestRedisRestartingCannotBringALinkBack(t *testing.T) {
	changes := map[string]func(c *Cache, src Source) error{
		"delete": func(c *Cache, _ Source) error { return c.Delete(context.Background(), "chg1234", nil) },
		"disable": func(c *Cache, src Source) error {
			_, err := setStatus(c, src, "chg1234", store.StatusDisabled)
			return err
		},
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			rdb, _ := startRedis(t)
			ctx := context.Background()
			src := newFakeSource("chg1234")
			late := &lateSource{fakeSource: src, read: make(chan struct{}), release: make(chan struct{})}
			other := New(late, rdb, testLimits(), discardLogger(), nil)
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _ = other.ByCode(ctx, "chg1234")
			}()
			<-late.read

			c := New(src, rdb, quickClears(), discardLogger(), nil)
			if err := change(c, src); err != nil {
				t.Fatal(err)
			}
			restartRedis(t, rdb, "chg1234")
			close(late.release)
			<-done
			if n, _ := rdb.Exists(ctx, redisKey("chg1234")).Result(); n != 1 {
				t.Fatal("the late lookup should have saved its old copy, or this test proves nothing")
			}

			// Stopping straight away still waits for the clear.
			if err := c.Close(ctx); err != nil {
				t.Fatal(err)
			}
			if n, _ := rdb.Exists(ctx, redisKey("chg1234")).Result(); n != 0 {
				t.Error("the old copy is still in redis")
			}
		})
	}
}

func TestRedisRestartingDuringTheDelete(t *testing.T) {
	rdb, _ := startRedis(t)
	ctx := context.Background()
	src := newFakeSource("del1234")
	c := New(src, rdb, testLimits(), discardLogger(), nil)
	src.duringDelete = func() { restartRedis(t, rdb, "del1234") }
	if err := c.Delete(ctx, "del1234", nil); err != nil {
		t.Fatal(err)
	}
	if n, _ := rdb.Exists(ctx, markerKey("del1234")).Result(); n != 1 {
		t.Error("the marker wasn't put back straight after the delete")
	}
}

// switchable sits between the cache and Redis and drops every connection
// while it's off.
type switchable struct {
	on atomic.Bool
}

func (s *switchable) client(t *testing.T, redisAddr string) *redis.Client {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			in, err := l.Accept()
			if err != nil {
				return
			}
			if !s.on.Load() {
				_ = in.Close()
				continue
			}
			out, err := net.Dial("tcp", redisAddr)
			if err != nil {
				_ = in.Close()
				continue
			}
			go func() { _, _ = io.Copy(out, in); _ = out.Close() }()
			go func() { _, _ = io.Copy(in, out); _ = in.Close() }()
		}
	}()
	rdb, err := NewRedisClient("redis://"+l.Addr().String(), testLimits())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rdb.Close() })
	return rdb
}

func TestLaterClearKeepsTryingUntilRedisIsBack(t *testing.T) {
	rdb, _ := startRedis(t)
	ctx := context.Background()
	if err := rdb.Set(ctx, redisKey("del1234"), "old", time.Hour).Err(); err != nil {
		t.Fatal(err)
	}
	var link switchable
	limits := quickClears()
	c := New(newFakeSource(), link.client(t, rdb.Options().Addr), limits, discardLogger(), nil)
	c.clearLater("del1234")
	time.Sleep(limits.ClearAgainAfter + 3*limits.ClearRetry)
	if n, _ := rdb.Exists(ctx, redisKey("del1234")).Result(); n != 1 {
		t.Fatal("cleared while redis was out of reach?")
	}

	link.on.Store(true)
	for range 100 {
		if n, _ := rdb.Exists(ctx, redisKey("del1234")).Result(); n == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("the clear wasn't tried again once redis was back")
}

func TestCloseGivesUpInTime(t *testing.T) {
	c := New(newFakeSource(), deadRedis(t), testLimits(), discardLogger(), nil)
	c.clearLater("del1234")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := c.Close(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v, want a timeout", err)
	}

	// With redis down there's one last try, not endless retries.
	c = New(newFakeSource(), deadRedis(t), quickClears(), discardLogger(), nil)
	c.clearLater("del1234")
	if err := c.Close(context.Background()); err != nil {
		t.Error(err)
	}
}

func TestCachingResumesAfterTheMarker(t *testing.T) {
	rdb, _ := startRedis(t)
	ctx := context.Background()
	src := newFakeSource("dis1234")
	limits := testLimits()
	limits.ChangeMarker = 100 * time.Millisecond
	c := New(src, rdb, limits, discardLogger(), nil)
	if _, err := setStatus(c, src, "dis1234", store.StatusDisabled); err != nil {
		t.Fatal(err)
	}
	mustGet(t, c, "dis1234")
	if n, _ := rdb.Exists(ctx, "l:dis1234").Result(); n != 0 {
		t.Error("cached while the marker was there")
	}
	time.Sleep(150 * time.Millisecond)
	mustGet(t, c, "dis1234")
	if n, _ := rdb.Exists(ctx, "l:dis1234").Result(); n != 1 {
		t.Error("not cached again after the marker ran out")
	}
}

func TestLookupsAndDeletesHaveTimeLimits(t *testing.T) {
	limits := testLimits()
	limits.LookupTimeout = 20 * time.Millisecond
	limits.DeleteTimeout = 20 * time.Millisecond
	src := &slowSource{fakeSource: newFakeSource("abc1234"), release: make(chan struct{})}
	c := New(src, nil, limits, discardLogger(), nil)

	started := time.Now()
	if _, err := c.ByCode(context.Background(), "abc1234"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("lookup error = %v, want a timeout", err)
	}
	if err := c.Delete(context.Background(), "abc1234", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("delete error = %v, want a timeout", err)
	}
	if took := time.Since(started); took > time.Second {
		t.Errorf("took %v, want about 40ms", took)
	}
	close(src.release)
	mustGet(t, c, "abc1234")
}

// Delete waits like ByCode does.
func (s *slowSource) Delete(ctx context.Context, code string, tokenHash []byte) error {
	select {
	case <-s.release:
	case <-ctx.Done():
		return ctx.Err()
	}
	return s.fakeSource.Delete(ctx, code, tokenHash)
}

func TestLateLookupIsNotKeptInMemory(t *testing.T) {
	src := newFakeSource("del1234")
	late := &lateSource{fakeSource: src, read: make(chan struct{}), release: make(chan struct{})}
	c := New(late, nil, testLimits(), discardLogger(), nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = c.ByCode(context.Background(), "del1234")
	}()
	<-late.read
	if err := c.Delete(context.Background(), "del1234", nil); err != nil {
		t.Fatal(err)
	}
	close(late.release)
	<-done
	if _, ok := c.found.Get("del1234"); ok {
		t.Error("the late lookup put the deleted link back in memory")
	}
}

func TestRedisConnectionsAreCapped(t *testing.T) {
	if got := deadRedis(t).Options().PoolSize; got != 10 {
		t.Errorf("pool size = %d, want 10", got)
	}
}
