package limits

import (
	"math"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"
	"golang.org/x/time/rate"
)

// Limiter keeps one token bucket per visitor. Buckets nobody has used for
// idleAfter are dropped, and when maxClients are held the longest-idle one
// is dropped to make room, so memory can't grow without limit. A dropped
// visitor just starts again with a full bucket.
type Limiter struct {
	mu        sync.Mutex
	limit     rate.Limit
	burst     int
	idleAfter time.Duration
	clients   *simplelru.LRU[string, *bucket]
	// now is swapped out in tests that need a fixed clock.
	now func() time.Time
}

type bucket struct {
	tokens   *rate.Limiter
	lastSeen time.Time
}

// NewLimiter allows burst requests at once, then one more every interval.
func NewLimiter(burst int, every, idleAfter time.Duration, maxClients int) *Limiter {
	// The only error is a size below 1, which config validation rules out.
	clients, err := simplelru.NewLRU[string, *bucket](maxClients, nil)
	if err != nil {
		panic(err)
	}
	return &Limiter{
		limit:     rate.Every(every),
		burst:     burst,
		idleAfter: idleAfter,
		clients:   clients,
		now:       time.Now,
	}
}

// Allow takes a token for the key. If there isn't one, it says how long
// until there will be.
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	l.dropIdle(now)
	b, ok := l.clients.Get(key)
	if !ok {
		b = &bucket{tokens: rate.NewLimiter(l.limit, l.burst)}
		l.clients.Add(key, b)
	}
	b.lastSeen = now
	if b.tokens.AllowN(now, 1) {
		return true, 0
	}
	missing := 1 - b.tokens.TokensAt(now)
	return false, time.Duration(math.Ceil(missing / float64(l.limit) * float64(time.Second)))
}

// Len is the number of visitors being tracked.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.clients.Len()
}

// dropIdle removes buckets from the least recently used end until it finds
// one still in use. Each bucket is removed once, so this stays cheap.
func (l *Limiter) dropIdle(now time.Time) {
	for {
		key, b, ok := l.clients.GetOldest()
		if !ok || now.Sub(b.lastSeen) < l.idleAfter {
			return
		}
		l.clients.Remove(key)
	}
}
