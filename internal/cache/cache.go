// Package cache puts Redis in front of the link store. Postgres stays the
// source of truth: anything cached can be thrown away, and if Redis is down
// the database answers instead.
//
// Redis is asked on every visit, so a deleted or disabled link stops on
// every server at once. Links are only kept in this server's memory when
// it runs without Redis. If Redis and the database are both down, lookups
// fail: an error page is better than sending someone to a deleted link.
package cache

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/redis/go-redis/v9"
	"golang.org/x/sync/singleflight"

	"github.com/PjnSai/shortlink/internal/config"
	"github.com/PjnSai/shortlink/internal/metrics"
	"github.com/PjnSai/shortlink/internal/store"
)

// Source is the part of the link store the cache sits in front of.
type Source interface {
	ByCode(ctx context.Context, code string) (store.Link, error)
	SetStatus(ctx context.Context, code, status string) error
	Delete(ctx context.Context, code string, tokenHash []byte) error
}

// ErrNotCleared means Redis couldn't be cleared, so nothing was deleted.
var ErrNotCleared = errors.New("cached copy could not be cleared")

// A lookup can read a row just before a link changes and finish just after.
// So clearing a link also leaves a marker for a while, and nothing is cached
// while the marker is there. Scripts run as one step in Redis, so nothing
// can slip between the check and the write.
const (
	clearScript = `
		redis.call('SET', KEYS[2], '1', 'PX', ARGV[1])
		return redis.call('DEL', KEYS[1])`
	storeScript = `
		if redis.call('EXISTS', KEYS[2]) == 1 then return 0 end
		redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2])
		return 1`
)

type Cache struct {
	src     Source
	rdb     *redis.Client
	found   *expirable.LRU[string, store.Link]
	missing *expirable.LRU[string, struct{}]
	limits  config.CacheLimits
	breaker *breaker
	logger  *slog.Logger
	metrics *metrics.Metrics
	// flight makes requests that miss the same code at the same moment
	// share one Redis and database read, so a link shared widely doesn't
	// send every first visitor to Postgres at once.
	flight singleflight.Group

	// changed does the marker's job for the copies in memory. The mutex
	// keeps its check and the write together.
	mu      sync.Mutex
	changed *expirable.LRU[string, struct{}]
	closed  bool

	// closing is closed by Close; later counts the clears still to come.
	closing chan struct{}
	later   sync.WaitGroup
}

// New makes a cache. rdb may be nil, which leaves only the in-memory layer.
func New(src Source, rdb *redis.Client, limits config.CacheLimits, logger *slog.Logger, m *metrics.Metrics) *Cache {
	return &Cache{
		src:     src,
		rdb:     rdb,
		found:   expirable.NewLRU[string, store.Link](limits.L1Entries, nil, limits.L1TTL),
		missing: expirable.NewLRU[string, struct{}](limits.L1Entries, nil, limits.NotFoundTTL),
		changed: expirable.NewLRU[string, struct{}](limits.L1Entries, nil, limits.ChangeMarker),
		closing: make(chan struct{}),
		limits:  limits,
		breaker: newBreaker(limits.BreakerFailures, limits.BreakerCooldown, time.Now),
		logger:  logger,
		metrics: m,
	}
}

// NewRedisClient doesn't connect straight away, so the server starts (and
// works from Postgres) even while Redis is down.
func NewRedisClient(rawURL string, limits config.CacheLimits) (*redis.Client, error) {
	opts, err := redis.ParseURL(rawURL)
	if err != nil {
		// The parse error can echo the URL, which holds the password.
		return nil, errors.New("REDIS_URL could not be parsed")
	}
	// No retries: a failed call falls back to the database instead, and the
	// per-call timeout has to cover the whole call.
	opts.MaxRetries = -1
	opts.ContextTimeoutEnabled = true
	opts.PoolSize = limits.RedisMaxConns
	return redis.NewClient(opts), nil
}

func (c *Cache) ByCode(ctx context.Context, code string) (store.Link, error) {
	if c.rdb == nil {
		if l, ok := c.found.Get(code); ok {
			c.count(metrics.FromL1)
			return l, nil
		}
	}
	if _, ok := c.missing.Get(code); ok {
		c.count(metrics.FromNotFound)
		return store.Link{}, store.ErrNotFound
	}

	// The shared read ignores this caller hanging up, so one visitor
	// closing the tab can't fail everyone else waiting on the same code.
	ran := false
	ch := c.flight.DoChan(code, func() (any, error) {
		ran = true
		return c.load(context.WithoutCancel(ctx), code)
	})
	select {
	case res := <-ch:
		if !ran {
			c.count(metrics.FromShared)
		}
		if res.Err != nil {
			return store.Link{}, res.Err
		}
		return res.Val.(store.Link), nil
	case <-ctx.Done():
		return store.Link{}, ctx.Err()
	}
}

// load reads Redis, then the database, and fills the caches. It's only
// ever run once at a time per code. Its time limit has to be well inside the
// marker's, or a slow lookup could outlast it.
func (c *Cache) load(ctx context.Context, code string) (store.Link, error) {
	ctx, cancel := context.WithTimeout(ctx, c.limits.LookupTimeout)
	defer cancel()

	if l, ok := c.fromRedis(ctx, code); ok {
		c.count(metrics.FromRedis)
		return l, nil
	}

	c.count(metrics.FromDatabase)
	l, err := c.src.ByCode(ctx, code)
	if errors.Is(err, store.ErrNotFound) {
		c.missing.Add(code, struct{}{})
		return store.Link{}, err
	}
	if err != nil {
		return store.Link{}, err
	}
	if ctx.Err() == nil {
		c.toRedis(ctx, l)
		c.remember(code, l)
	}
	return l, nil
}

// remember keeps a link in memory unless it has just been changed. With
// Redis there's nothing to keep, since memory would never be asked.
func (c *Cache) remember(code string, l store.Link) {
	if c.rdb != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.changed.Get(code); !ok {
		c.found.Add(code, l)
	}
}

// forget drops a link from memory and keeps it out for a while.
func (c *Cache) forget(code string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.changed.Add(code, struct{}{})
	c.found.Remove(code)
	c.missing.Remove(code)
}

// ForgetMissing drops a code from the not-found list. Create calls it, so a
// link made within a minute of someone asking for its code works at once.
// Not-found answers only live in this server's memory, never in Redis.
func (c *Cache) ForgetMissing(code string) {
	c.missing.Remove(code)
}

// SetStatus changes a link in the database, then clears it from the cache.
// If the database update fails, the cache is left alone.
func (c *Cache) SetStatus(ctx context.Context, code, status string) error {
	if err := c.src.SetStatus(ctx, code, status); err != nil {
		return err
	}
	err := c.Invalidate(ctx, code)
	c.clearLater(code)
	return err
}

// Delete removes a link for whoever holds its token. Redis is cleared first:
// once the row has gone there'd be nothing left to retry with, and a copy
// stuck in Redis would keep redirecting for up to a day. The marker left
// behind stops visitors putting the link back while the row is deleted.
//
// Clearing again afterwards covers Redis restarting in between, which loses
// the marker along with everything else.
func (c *Cache) Delete(ctx context.Context, code string, tokenHash []byte) error {
	if err := c.Invalidate(ctx, code); err != nil {
		return fmt.Errorf("%w: %w", ErrNotCleared, err)
	}
	// If this runs out, the store rolls back, so a slow delete can't land
	// after the marker has gone.
	deleteCtx, cancel := context.WithTimeout(ctx, c.limits.DeleteTimeout)
	defer cancel()
	err := c.src.Delete(deleteCtx, code, tokenHash)
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrDisabled) {
		return err
	}
	// After any other error too: the row can be gone when only the reply was
	// lost. A failure here is left to clearLater, which keeps trying.
	_ = c.Invalidate(ctx, code)
	c.clearLater(code)
	return err
}

// clearLater clears a link once more when every lookup that could have read
// the old row has ended. After that nothing can bring it back.
func (c *Cache) clearLater(code string) {
	if c.rdb == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.later.Add(1)
	go func() {
		defer c.later.Done()
		time.Sleep(c.limits.ClearAgainAfter)
		for {
			err := c.Invalidate(context.Background(), code)
			if err == nil {
				return
			}
			select {
			case <-c.closing:
				c.logger.Error("stopping before a changed link could be cleared from redis again", "code", code, "err", err)
				return
			case <-time.After(c.limits.ClearRetry):
			}
		}
	}()
}

// Close waits for clears that are still due, so stopping the server right
// after a delete doesn't skip one. Ones already failing get no more retries.
func (c *Cache) Close(ctx context.Context) error {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		close(c.closing)
	}
	c.mu.Unlock()

	done := make(chan struct{})
	go func() {
		c.later.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("clearing changed links: %w", ctx.Err())
	}
}

// Invalidate removes a link from both layers and stops it being cached again
// until the marker runs out; visits read the database until then. An error
// means Redis may still hold the old copy, so the caller should report it
// rather than carry on as if it worked.
func (c *Cache) Invalidate(ctx context.Context, code string) error {
	c.forget(code)
	if c.rdb == nil {
		return nil
	}
	// Tried even while the breaker is open: a stale copy left in Redis
	// could outlive the outage by up to a day.
	ctx, cancel := c.redisContext(ctx)
	defer cancel()
	err := c.rdb.Eval(ctx, clearScript, []string{redisKey(code), markerKey(code)},
		c.limits.ChangeMarker.Milliseconds()).Err()
	if err != nil {
		c.redisFailed(err)
		return fmt.Errorf("clearing cached link: %w", err)
	}
	return nil
}

// cachedLink is what goes into Redis: only what a redirect and its click
// count need. Short JSON names keep the values small.
type cachedLink struct {
	ID        int64      `json:"i"`
	URL       string     `json:"u"`
	Status    string     `json:"s"`
	ExpiresAt *time.Time `json:"e,omitempty"`
}

func redisKey(code string) string  { return "l:" + code }
func markerKey(code string) string { return "x:" + code }

func (c *Cache) fromRedis(ctx context.Context, code string) (store.Link, bool) {
	if c.rdb == nil || !c.breaker.allow() {
		return store.Link{}, false
	}
	ctx, cancel := c.redisContext(ctx)
	defer cancel()

	data, err := c.rdb.Get(ctx, redisKey(code)).Bytes()
	if errors.Is(err, redis.Nil) {
		c.breaker.success()
		return store.Link{}, false
	}
	if err != nil {
		c.redisFailed(err)
		return store.Link{}, false
	}
	c.breaker.success()

	var v cachedLink
	if err := json.Unmarshal(data, &v); err != nil || v.ID == 0 || v.URL == "" {
		// Treated as a miss; the database answer then overwrites it.
		c.logger.Warn("unreadable cache entry", "code", code)
		return store.Link{}, false
	}
	return store.Link{ID: v.ID, Code: code, TargetURL: v.URL, Status: v.Status, ExpiresAt: v.ExpiresAt}, true
}

func (c *Cache) toRedis(ctx context.Context, l store.Link) {
	if c.rdb == nil || !c.breaker.allow() {
		return
	}
	data, err := json.Marshal(cachedLink{ID: l.ID, URL: l.TargetURL, Status: l.Status, ExpiresAt: l.ExpiresAt})
	if err != nil {
		return
	}
	ctx, cancel := c.redisContext(ctx)
	defer cancel()
	err = c.rdb.Eval(ctx, storeScript, []string{redisKey(l.Code), markerKey(l.Code)},
		data, c.limits.RedisTTL.Milliseconds()).Err()
	if err != nil {
		c.redisFailed(err)
		return
	}
	c.breaker.success()
}

// redisContext gives each call its own short deadline. It ignores the
// client hanging up, so a visitor closing the tab isn't counted as a Redis
// failure.
func (c *Cache) redisContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), c.limits.RedisTimeout)
}

func (c *Cache) redisFailed(err error) {
	if c.metrics != nil {
		c.metrics.RedisErrors.Inc()
	}
	if c.breaker.failure() {
		c.logger.Warn("redis keeps failing, using the database only for now",
			"cooldown", c.limits.BreakerCooldown, "err", err)
	}
}

func (c *Cache) count(from string) {
	if c.metrics != nil {
		c.metrics.CacheLookups.WithLabelValues(from).Inc()
	}
}
