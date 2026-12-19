// Package cache puts an in-memory LRU and then Redis in front of the link
// store. Postgres stays the source of truth: anything cached can be thrown
// away, and if Redis is down the database answers instead.
package cache

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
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
}

// A request can read a row just before a link changes and write the old
// copy back just after it was cleared. Clearing again a moment later
// catches that.
const secondClearDelay = time.Second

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
}

// New makes a cache. rdb may be nil, which leaves only the in-memory layer.
func New(src Source, rdb *redis.Client, limits config.CacheLimits, logger *slog.Logger, m *metrics.Metrics) *Cache {
	return &Cache{
		src:     src,
		rdb:     rdb,
		found:   expirable.NewLRU[string, store.Link](limits.L1Entries, nil, limits.L1TTL),
		missing: expirable.NewLRU[string, struct{}](limits.L1Entries, nil, limits.NotFoundTTL),
		limits:  limits,
		breaker: newBreaker(limits.BreakerFailures, limits.BreakerCooldown, time.Now),
		logger:  logger,
		metrics: m,
	}
}

// NewRedisClient doesn't connect straight away, so the server starts (and
// works from Postgres) even while Redis is down.
func NewRedisClient(rawURL string) (*redis.Client, error) {
	opts, err := redis.ParseURL(rawURL)
	if err != nil {
		// The parse error can echo the URL, which holds the password.
		return nil, errors.New("REDIS_URL could not be parsed")
	}
	// No retries: a failed call falls back to the database instead, and the
	// per-call timeout has to cover the whole call.
	opts.MaxRetries = -1
	opts.ContextTimeoutEnabled = true
	return redis.NewClient(opts), nil
}

func (c *Cache) ByCode(ctx context.Context, code string) (store.Link, error) {
	if l, ok := c.found.Get(code); ok {
		c.count(metrics.FromL1)
		return l, nil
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
// ever run once at a time per code.
func (c *Cache) load(ctx context.Context, code string) (store.Link, error) {
	if l, ok := c.fromRedis(ctx, code); ok {
		c.count(metrics.FromRedis)
		c.found.Add(code, l)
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
	c.toRedis(ctx, l)
	c.found.Add(code, l)
	return l, nil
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
	return c.Invalidate(ctx, code)
}

// Invalidate removes a link from both layers. Call it after the database
// has changed. An error means Redis may still hold the old copy, so the
// caller should report it rather than carry on as if it worked.
func (c *Cache) Invalidate(ctx context.Context, code string) error {
	err := c.clear(ctx, code)
	time.AfterFunc(secondClearDelay, func() {
		if err := c.clear(context.Background(), code); err != nil {
			c.logger.Warn("second cache clear failed", "code", code, "err", err)
		}
	})
	return err
}

func (c *Cache) clear(ctx context.Context, code string) error {
	c.found.Remove(code)
	c.missing.Remove(code)
	if c.rdb == nil {
		return nil
	}
	// Tried even while the breaker is open: a stale copy left in Redis
	// could outlive the outage by up to a day.
	ctx, cancel := c.redisContext(ctx)
	defer cancel()
	if err := c.rdb.Del(ctx, redisKey(code)).Err(); err != nil {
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

func redisKey(code string) string { return "l:" + code }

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
	if err := c.rdb.Set(ctx, redisKey(l.Code), data, c.limits.RedisTTL).Err(); err != nil {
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
