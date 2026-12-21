package httpapi

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/PjnSai/shortlink/internal/limits"
	"github.com/PjnSai/shortlink/internal/web"
)

const contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
	"connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

func securityHeaders(next http.Handler, production bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		// Also applies to redirects, so the site a short link points to
		// can't see which page the visitor came from.
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		if production {
			// Locally the site runs on plain http, where HSTS would do nothing
			// useful and could get stuck in the browser for localhost.
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

// limitBody refuses bodies over the limit. A declared Content-Length is
// checked straight away; bodies without one are cut off while being read.
func limitBody(next http.Handler, maxBytes int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > maxBytes {
			writeError(w, http.StatusRequestEntityTooLarge, "body_too_large", "The request is too large.")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		next.ServeHTTP(w, r)
	})
}

// recoverPanics turns a panic into a plain 500 instead of a dropped
// connection, and keeps the details in the log.
func recoverPanics(next http.Handler, logger *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			v := recover()
			if v == nil {
				return
			}
			if err, ok := v.(error); ok && errors.Is(err, http.ErrAbortHandler) {
				panic(v)
			}
			logger.Error("panic while handling request", "panic", v, "method", r.Method, "path", r.URL.Path)
			writeError(w, http.StatusInternalServerError, "internal", "Something went wrong. Please try again.")
		}()
		next.ServeHTTP(w, r)
	})
}

// withClientIP works out the visitor's address once, through any trusted
// proxies, and stores it for the rate limits, click counting and creator hash.
func withClientIP(next http.Handler, hops int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr := limits.ClientIP(r, hops)
		next.ServeHTTP(w, r.WithContext(limits.WithClient(r.Context(), addr)))
	})
}

// rateLimited takes a token from the visitor's bucket before running next.
// Requests whose address couldn't be read share one bucket, so they're
// limited too rather than let through.
func rateLimited(d Deps, route string, l RateLimiter, refuse http.HandlerFunc, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := "unknown"
		if addr, ok := limits.Client(r.Context()); ok {
			key = limits.Group(addr)
		}
		if ok, wait := l.Allow(key); !ok {
			if d.Counters != nil {
				d.Counters.RateLimit(route)
			}
			w.Header().Set("Retry-After", retryAfter(wait))
			refuse(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func tooManyJSON(w http.ResponseWriter, _ *http.Request) {
	writeError(w, http.StatusTooManyRequests, "rate_limited", "Too many requests. Please wait a moment and try again.")
}

func tooManyPage(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		writePage(d, w, http.StatusTooManyRequests, web.TooManyRequests)
	}
}

// retryAfter is a whole number of seconds, rounded up and at least 1, as
// the Retry-After header expects.
func retryAfter(wait time.Duration) string {
	secs := int64((wait + time.Second - 1) / time.Second)
	return strconv.FormatInt(max(secs, 1), 10)
}
