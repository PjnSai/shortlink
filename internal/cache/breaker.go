package cache

import (
	"sync"
	"time"
)

// breaker stops calls to Redis for a while after too many failures in a
// row, so a dead Redis costs one timeout per cooldown instead of one per
// request.
type breaker struct {
	mu        sync.Mutex
	limit     int
	cooldown  time.Duration
	now       func() time.Time
	failures  int
	openUntil time.Time
}

func newBreaker(limit int, cooldown time.Duration, now func() time.Time) *breaker {
	return &breaker{limit: limit, cooldown: cooldown, now: now}
}

func (b *breaker) allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return !b.now().Before(b.openUntil)
}

func (b *breaker) success() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failures = 0
}

// failure records a failed call and reports whether this one opened the
// breaker.
func (b *breaker) failure() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failures++
	if b.failures < b.limit {
		return false
	}
	b.openUntil = b.now().Add(b.cooldown)
	// After the cooldown, a single failure is enough to open it again, so a
	// Redis that is still down doesn't get another full round of timeouts.
	b.failures = b.limit - 1
	return true
}
