package invites

import (
	"context"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// Settings is the part of the store the mode is read from.
type Settings interface {
	InviteMode(ctx context.Context) (*bool, error)
}

// Mode answers whether creating a link needs an invite code. It reads the
// setting only when asked, and remembers the answer for a short while, so an
// idle site doesn't keep the database awake.
type Mode struct {
	settings Settings
	fallback bool
	ttl      time.Duration
	timeout  time.Duration
	now      func() time.Time
	flight   singleflight.Group

	mu     sync.Mutex
	on     bool
	readAt time.Time
}

// NewMode uses fallback when the setting has never been made.
func NewMode(s Settings, fallback bool, ttl, timeout time.Duration) *Mode {
	return &Mode{settings: s, fallback: fallback, ttl: ttl, timeout: timeout, now: time.Now}
}

// Required returns an error if the setting can't be read. Callers must then
// refuse to create links rather than guess, and errors aren't remembered.
func (m *Mode) Required(ctx context.Context) (bool, error) {
	if on, ok := m.recent(); ok {
		return on, nil
	}
	// The shared read has its own deadline and ignores one caller leaving.
	ch := m.flight.DoChan("invite_mode", func() (any, error) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), m.timeout)
		defer cancel()
		stored, err := m.settings.InviteMode(ctx)
		if err != nil {
			return false, err
		}
		on := m.fallback
		if stored != nil {
			on = *stored
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		m.on, m.readAt = on, m.now()
		return on, nil
	})
	select {
	case res := <-ch:
		if res.Err != nil {
			return false, res.Err
		}
		return res.Val.(bool), nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

func (m *Mode) recent() (on, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.on, !m.readAt.IsZero() && m.now().Sub(m.readAt) < m.ttl
}
