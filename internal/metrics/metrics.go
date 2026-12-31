// Package metrics holds the Prometheus counters served on /metrics.
package metrics

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Where a redirect lookup was answered from, for CacheLookups.
const (
	FromL1       = "l1"
	FromNotFound = "not_found"
	FromRedis    = "redis"
	FromDatabase = "database"
	// FromShared is a lookup that waited for another request's read of the
	// same code instead of making its own.
	FromShared = "shared"
)

type Metrics struct {
	registry           *prometheus.Registry
	DBLinkLookups      prometheus.Counter
	CacheLookups       *prometheus.CounterVec
	RedisErrors        prometheus.Counter
	ClickEvents        *prometheus.CounterVec
	ClicksDropped      *prometheus.CounterVec
	ClickFlushFailures prometheus.Counter
	RateLimited        *prometheus.CounterVec
	CreatesRefused     *prometheus.CounterVec
	NeverIssued        prometheus.Counter
	AdminLogins        *prometheus.CounterVec
	CleanupRows        *prometheus.CounterVec
	CleanupFailures    prometheus.Counter
}

// New uses its own registry rather than the global one, so tests can make
// as many as they like without clashing.
func New() *Metrics {
	m := &Metrics{
		registry: prometheus.NewRegistry(),
		DBLinkLookups: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "shortlink_db_link_lookups_total",
			Help: "Link lookups that reached Postgres.",
		}),
		CacheLookups: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "shortlink_cache_lookups_total",
			Help: "Redirect lookups, by where the answer came from.",
		}, []string{"from"}),
		RedisErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "shortlink_redis_errors_total",
			Help: "Redis calls that failed or timed out.",
		}),
		ClickEvents: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "shortlink_click_events_total",
			Help: "Recorded redirects, by kind: click, preview or repeat.",
		}, []string{"kind"}),
		ClicksDropped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "shortlink_clicks_dropped_total",
			Help: "Clicks thrown away because the buffer or the pending totals were full.",
		}, []string{"reason"}),
		ClickFlushFailures: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "shortlink_click_flush_failures_total",
			Help: "Click writes to Postgres that failed and will be retried.",
		}),
		RateLimited: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "shortlink_rate_limited_total",
			Help: "Requests refused by a per-visitor rate limit, by route.",
		}, []string{"route"}),
		CreatesRefused: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "shortlink_creates_refused_total",
			Help: "Link creations refused by a site-wide cap, a pause, the invite check, the key check or a bad or used idempotency key, by reason.",
		}, []string{"reason"}),
		NeverIssued: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "shortlink_never_issued_codes_total",
			Help: "Requests for codes that were never given out, answered without a lookup.",
		}),
		AdminLogins: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "shortlink_admin_logins_total",
			Help: "Admin login tries, by result.",
		}, []string{"result"}),
		CleanupRows: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "shortlink_cleanup_rows_total",
			Help: "Rows removed or cleared by the cleanup job, by kind.",
		}, []string{"kind"}),
		CleanupFailures: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "shortlink_cleanup_failures_total",
			Help: "Cleanup steps that failed and will be tried again next run.",
		}),
	}
	m.registry.MustRegister(
		m.DBLinkLookups,
		m.CacheLookups,
		m.RedisErrors,
		m.ClickEvents,
		m.ClicksDropped,
		m.ClickFlushFailures,
		m.RateLimited,
		m.CreatesRefused,
		m.NeverIssued,
		m.AdminLogins,
		m.CleanupRows,
		m.CleanupFailures,
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	return m
}

func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

func (m *Metrics) ClickEvent(kind string)      { m.ClickEvents.WithLabelValues(kind).Inc() }
func (m *Metrics) ClickDropped(reason string)  { m.ClicksDropped.WithLabelValues(reason).Inc() }
func (m *Metrics) ClickFlushFailed()           { m.ClickFlushFailures.Inc() }
func (m *Metrics) RateLimit(route string)      { m.RateLimited.WithLabelValues(route).Inc() }
func (m *Metrics) CreateRefused(reason string) { m.CreatesRefused.WithLabelValues(reason).Inc() }
func (m *Metrics) NeverIssuedCode()            { m.NeverIssued.Inc() }
func (m *Metrics) AdminLogin(result string)    { m.AdminLogins.WithLabelValues(result).Inc() }
func (m *Metrics) Cleaned(kind string, n int64) {
	m.CleanupRows.WithLabelValues(kind).Add(float64(n))
}
func (m *Metrics) CleanupFailed() { m.CleanupFailures.Inc() }
