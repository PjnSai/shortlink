package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"time"

	"go.yaml.in/yaml/v3"
)

type Limits struct {
	Server   ServerLimits   `yaml:"server"`
	HTTP     HTTPLimits     `yaml:"http"`
	Links    LinkLimits     `yaml:"links"`
	Database DatabaseLimits `yaml:"database"`
	Cache    CacheLimits    `yaml:"cache"`
	Clicks   ClickLimits    `yaml:"clicks"`
}

type HTTPLimits struct {
	MaxBodyBytes int64 `yaml:"max_body_bytes"`
}

// MaxStoredURLLength is the CHECK constraint on links.target_url.
const MaxStoredURLLength = 2048

type LinkLimits struct {
	MaxURLLength   int `yaml:"max_url_length"`
	CreateAttempts int `yaml:"create_attempts"`
}

type ServerLimits struct {
	ReadHeaderTimeout time.Duration `yaml:"read_header_timeout"`
	ReadTimeout       time.Duration `yaml:"read_timeout"`
	WriteTimeout      time.Duration `yaml:"write_timeout"`
	IdleTimeout       time.Duration `yaml:"idle_timeout"`
	ShutdownTimeout   time.Duration `yaml:"shutdown_timeout"`
	MaxHeaderBytes    int           `yaml:"max_header_bytes"`
}

type DatabaseLimits struct {
	MaxConns          int32         `yaml:"max_conns"`
	MaxConnIdleTime   time.Duration `yaml:"max_conn_idle_time"`
	ReadyCheckTimeout time.Duration `yaml:"ready_check_timeout"`
}

type CacheLimits struct {
	L1Entries       int           `yaml:"l1_entries"`
	L1TTL           time.Duration `yaml:"l1_ttl"`
	NotFoundTTL     time.Duration `yaml:"not_found_ttl"`
	RedisTTL        time.Duration `yaml:"redis_ttl"`
	RedisTimeout    time.Duration `yaml:"redis_timeout"`
	BreakerFailures int           `yaml:"breaker_failures"`
	BreakerCooldown time.Duration `yaml:"breaker_cooldown"`
}

type ClickLimits struct {
	Buffer          int           `yaml:"buffer"`
	FlushInterval   time.Duration `yaml:"flush_interval"`
	FlushTimeout    time.Duration `yaml:"flush_timeout"`
	RetryMaxWait    time.Duration `yaml:"retry_max_wait"`
	MaxPending      int           `yaml:"max_pending"`
	DedupeWindow    time.Duration `yaml:"dedupe_window"`
	DedupeEntries   int           `yaml:"dedupe_entries"`
	ReferrersPerDay int           `yaml:"referrers_per_day"`
}

type limitsFile struct {
	Defaults   yaml.Node `yaml:"defaults"`
	Production yaml.Node `yaml:"production"`
}

func parseLimits(data []byte, env string) (Limits, error) {
	var file limitsFile
	if err := decodeStrict(data, &file); err != nil {
		return Limits{}, err
	}
	if file.Defaults.IsZero() {
		return Limits{}, errors.New("missing defaults section")
	}

	var l Limits
	if err := decodeNode(&file.Defaults, &l); err != nil {
		return Limits{}, fmt.Errorf("defaults: %w", err)
	}
	if env == EnvProduction && !file.Production.IsZero() {
		// Decoding over the defaults only replaces the keys production sets.
		if err := decodeNode(&file.Production, &l); err != nil {
			return Limits{}, fmt.Errorf("production: %w", err)
		}
	}
	if err := l.validate(); err != nil {
		return Limits{}, err
	}
	return l, nil
}

func (l Limits) validate() error {
	var errs []error
	positive := func(name string, d time.Duration) {
		if d <= 0 {
			errs = append(errs, fmt.Errorf("%s must be greater than zero", name))
		}
	}

	positive("server.read_header_timeout", l.Server.ReadHeaderTimeout)
	positive("server.read_timeout", l.Server.ReadTimeout)
	positive("server.write_timeout", l.Server.WriteTimeout)
	positive("server.idle_timeout", l.Server.IdleTimeout)
	positive("server.shutdown_timeout", l.Server.ShutdownTimeout)
	if l.Server.MaxHeaderBytes <= 0 {
		errs = append(errs, errors.New("server.max_header_bytes must be greater than zero"))
	}

	if l.HTTP.MaxBodyBytes <= 0 {
		errs = append(errs, errors.New("http.max_body_bytes must be greater than zero"))
	}
	if l.Links.MaxURLLength < 1 || l.Links.MaxURLLength > MaxStoredURLLength {
		errs = append(errs, fmt.Errorf("links.max_url_length must be between 1 and %d (the database limit)", MaxStoredURLLength))
	}
	if l.Links.CreateAttempts < 1 {
		errs = append(errs, errors.New("links.create_attempts must be at least 1"))
	}

	if l.Database.MaxConns < 1 {
		errs = append(errs, errors.New("database.max_conns must be at least 1"))
	}
	positive("database.max_conn_idle_time", l.Database.MaxConnIdleTime)
	positive("database.ready_check_timeout", l.Database.ReadyCheckTimeout)

	if l.Cache.L1Entries < 1 {
		errs = append(errs, errors.New("cache.l1_entries must be at least 1"))
	}
	positive("cache.l1_ttl", l.Cache.L1TTL)
	positive("cache.not_found_ttl", l.Cache.NotFoundTTL)
	positive("cache.redis_ttl", l.Cache.RedisTTL)
	positive("cache.redis_timeout", l.Cache.RedisTimeout)
	if l.Cache.BreakerFailures < 1 {
		errs = append(errs, errors.New("cache.breaker_failures must be at least 1"))
	}
	positive("cache.breaker_cooldown", l.Cache.BreakerCooldown)

	atLeastOne := func(name string, n int) {
		if n < 1 {
			errs = append(errs, fmt.Errorf("%s must be at least 1", name))
		}
	}
	atLeastOne("clicks.buffer", l.Clicks.Buffer)
	positive("clicks.flush_interval", l.Clicks.FlushInterval)
	positive("clicks.flush_timeout", l.Clicks.FlushTimeout)
	if l.Clicks.RetryMaxWait < l.Clicks.FlushInterval {
		errs = append(errs, errors.New("clicks.retry_max_wait must be at least clicks.flush_interval"))
	}
	atLeastOne("clicks.max_pending", l.Clicks.MaxPending)
	positive("clicks.dedupe_window", l.Clicks.DedupeWindow)
	atLeastOne("clicks.dedupe_entries", l.Clicks.DedupeEntries)
	atLeastOne("clicks.referrers_per_day", l.Clicks.ReferrersPerDay)

	return errors.Join(errs...)
}

// decodeStrict rejects unknown keys, so a typo in the file fails loudly
// instead of silently leaving a limit at zero.
func decodeStrict(data []byte, out any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.New("file is empty")
		}
		return err
	}
	return nil
}

func decodeNode(node *yaml.Node, out any) error {
	data, err := yaml.Marshal(node)
	if err != nil {
		return err
	}
	return decodeStrict(data, out)
}
