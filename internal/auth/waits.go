package auth

import (
	"time"

	"github.com/PjnSai/shortlink/internal/config"
)

// Visitor is what's known about one address's failed logins. The zero value
// is a visitor with none.
type Visitor struct {
	Fails      int
	LastFailed time.Time
	WaitUntil  time.Time
	Blocked    bool
}

// Current drops what's out of date, whether or not cleanup has run yet.
func (v Visitor) Current(l config.AdminLimits, now time.Time) Visitor {
	if v.Blocked && now.Before(v.WaitUntil) {
		return v
	}
	if v.Blocked || now.Sub(v.LastFailed) >= l.VisitorRetention {
		return Visitor{}
	}
	return v
}

// MayTryAt is when the visitor's next try is allowed: a time after now means
// it has to wait.
func (v Visitor) MayTryAt(now time.Time) time.Time {
	if v.WaitUntil.After(now) {
		return v.WaitUntil
	}
	return now
}

// Failed adds one failure and works out the wait or block it leads to.
func (v Visitor) Failed(l config.AdminLimits, now time.Time) Visitor {
	next := Visitor{Fails: v.Fails + 1, LastFailed: now}
	if next.Fails >= l.BlockAfter {
		next.Blocked = true
		next.WaitUntil = now.Add(l.BlockFor)
	} else if wait := WaitAfter(l.WaitSteps, next.Fails); wait > 0 {
		next.WaitUntil = now.Add(wait)
	}
	return next
}

// WaitAfter is how long to wait after this many failures in a row, or 0 if
// this one doesn't finish a step.
func WaitAfter(steps []config.WaitStep, fails int) time.Duration {
	total := 0
	for _, s := range steps {
		total += s.Wrong
		if fails == total {
			return s.Wait
		}
		if fails < total {
			return 0
		}
	}
	last := steps[len(steps)-1]
	if (fails-total)%last.Wrong == 0 {
		return last.Wait
	}
	return 0
}
