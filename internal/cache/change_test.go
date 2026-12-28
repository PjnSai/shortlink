package cache

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/PjnSai/shortlink/internal/store"
)

func TestBulkChangeClearsEveryLink(t *testing.T) {
	rdb, _ := startRedis(t)
	ctx := context.Background()
	// More than two batches, and not a round number of them.
	var codes []string
	for n := range 5 {
		codes = append(codes, fmt.Sprintf("blk%04d", n))
	}
	src := newFakeSource(append(codes, "keep123")...)
	c := New(src, rdb, testLimits(), discardLogger(), nil)
	for _, code := range append(codes, "keep123") {
		mustGet(t, c, code)
	}
	cleared, err := c.Change(ctx, func(ctx context.Context) ([]string, error) {
		for _, code := range codes {
			_ = src.SetStatus(ctx, code, store.StatusDisabled)
		}
		return codes, nil
	})
	if err != nil || !cleared {
		t.Fatal(cleared, err)
	}
	for _, code := range codes {
		if l := mustGet(t, c, code); l.Status != store.StatusDisabled {
			t.Errorf("%s is still %s", code, l.Status)
		}
	}
	if n, _ := rdb.Exists(ctx, redisKey("keep123")).Result(); n != 1 {
		t.Error("a link that didn't change was cleared")
	}
}

func TestChangeWithALostReplyStillClears(t *testing.T) {
	rdb, _ := startRedis(t)
	src := newFakeSource("abc1234")
	c := New(src, rdb, testLimits(), discardLogger(), nil)
	mustGet(t, c, "abc1234")
	lost := errors.New("connection reset")
	_, err := c.Change(context.Background(), func(ctx context.Context) ([]string, error) {
		_ = src.SetStatus(ctx, "abc1234", store.StatusDisabled)
		return []string{"abc1234"}, lost
	})
	if !errors.Is(err, lost) {
		t.Errorf("error = %v", err)
	}
	if l := mustGet(t, c, "abc1234"); l.Status != store.StatusDisabled {
		t.Error("the old copy is still used")
	}
}

func TestBigChangeWithRedisDownIsQuick(t *testing.T) {
	limits := testLimits()
	limits.RedisTimeout = 50 * time.Millisecond
	src := newFakeSource()
	c := New(src, deadRedis(t), limits, discardLogger(), nil)
	codes := make([]string, 1000)
	for n := range codes {
		codes[n] = fmt.Sprintf("b%06d", n)
	}
	start := time.Now()
	cleared, err := c.Change(context.Background(), func(context.Context) ([]string, error) { return codes, nil })
	if err != nil || cleared {
		t.Errorf("cleared = %v, %v; the change itself worked but redis is down", cleared, err)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("took %v, so it kept trying batch after batch", took)
	}
}

func TestStartupClearsLinksStoppedBeforeACrash(t *testing.T) {
	rdb, _ := startRedis(t)
	ctx := context.Background()
	for _, code := range []string{"gone001", "gone002", "gone003", "other01"} {
		if err := rdb.Set(ctx, redisKey(code), "old copy", time.Hour).Err(); err != nil {
			t.Fatal(err)
		}
	}
	limits := quickClears()
	var redis switchable
	c := New(newFakeSource(), redis.client(t, rdb.Options().Addr), limits, discardLogger(), nil)

	reads := 0
	var asked time.Duration
	start := time.Now()
	var firstRead time.Duration
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.ClearRecent(ctx, func(_ context.Context, within time.Duration) ([]string, error) {
			reads++
			asked = within
			switch reads {
			case 1:
				firstRead = time.Since(start)
				return nil, errors.New("database starting")
			case 2:
				// The database is back, but redis is still down.
				time.AfterFunc(3*limits.ClearRetry, func() { redis.on.Store(true) })
			}
			return []string{"gone001", "gone002", "gone003"}, nil
		})
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("never finished")
	}
	if reads != 2 {
		t.Errorf("the database was read %d times, want 2 (one failed)", reads)
	}
	if firstRead < limits.ClearAgainAfter {
		t.Errorf("started after %v, before old lookups had ended", firstRead)
	}
	if asked <= limits.RedisTTL {
		t.Errorf("looked back %v, which misses a copy saved just after the link was stopped", asked)
	}
	if n, _ := rdb.Exists(ctx, redisKey("gone001"), redisKey("gone002"), redisKey("gone003")).Result(); n != 0 {
		t.Errorf("%d old copies left", n)
	}
	if n, _ := rdb.Exists(ctx, redisKey("other01")).Result(); n != 1 {
		t.Error("another link was cleared too")
	}
}

func TestStartupClearStopsWithTheServer(t *testing.T) {
	c := New(newFakeSource(), deadRedis(t), quickClears(), discardLogger(), nil)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(300*time.Millisecond, cancel)
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.ClearRecent(ctx, func(context.Context, time.Duration) ([]string, error) { return []string{"gone001"}, nil })
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("still running after the server stopped")
	}
}
