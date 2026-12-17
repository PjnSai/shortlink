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
)

type Metrics struct {
	registry      *prometheus.Registry
	DBLinkLookups prometheus.Counter
	CacheLookups  *prometheus.CounterVec
	RedisErrors   prometheus.Counter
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
	}
	m.registry.MustRegister(
		m.DBLinkLookups,
		m.CacheLookups,
		m.RedisErrors,
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	return m
}

func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}
