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
	Manage   ManageLimits   `yaml:"manage"`
	Invites  InviteLimits   `yaml:"invites"`
	Admin    AdminLimits    `yaml:"admin"`
	Database DatabaseLimits `yaml:"database"`
	Cache    CacheLimits    `yaml:"cache"`
	Clicks   ClickLimits    `yaml:"clicks"`
	Rate     RateLimits     `yaml:"rate_limits"`
	Cleanup  CleanupLimits  `yaml:"cleanup"`
}

type HTTPLimits struct {
	MaxBodyBytes int64 `yaml:"max_body_bytes"`
}

// MaxStoredURLLength is the CHECK constraint on links.target_url.
const MaxStoredURLLength = 2048

type LinkLimits struct {
	MaxURLLength   int `yaml:"max_url_length"`
	CreateAttempts int `yaml:"create_attempts"`
	// CreateTimeout covers everything one create does, waits included.
	CreateTimeout time.Duration `yaml:"create_timeout"`
	// DailyCap and StoredCap are shared by everyone; reaching either only
	// pauses creating links, never redirects.
	DailyCap  int64 `yaml:"daily_cap"`
	StoredCap int64 `yaml:"stored_cap"`
	// ExpireAfter of zero means links never expire.
	ExpireAfter time.Duration `yaml:"expire_after"`
	// Codes for ids more than NeverIssuedMargin above the highest one used
	// are refused without a lookup.
	NeverIssuedMargin int64 `yaml:"never_issued_margin"`
	// KeyCheckTimeout bounds the check that stored codes match CODEGEN_KEY,
	// and KeyCheckWait how long one create waits for it.
	KeyCheckTimeout time.Duration `yaml:"key_check_timeout"`
	KeyCheckWait    time.Duration `yaml:"key_check_wait"`
	// NeverIssuedRetry is the wait between attempts to read the highest id
	// at startup. The check is off until one succeeds.
	NeverIssuedRetry time.Duration `yaml:"never_issued_retry"`
}

// ManageLimits bound what the manage page shows.
type ManageLimits struct {
	StatsDays    int `yaml:"stats_days"`
	TopReferrers int `yaml:"top_referrers"`
}

type InviteLimits struct {
	DefaultUses int           `yaml:"default_uses"`
	ExpireAfter time.Duration `yaml:"expire_after"`
	ModeCache   time.Duration `yaml:"mode_cache"`
	ModeTimeout time.Duration `yaml:"mode_timeout"`
}

// MaxInviteLife is the longest an invite code can last.
const MaxInviteLife = 365 * 24 * time.Hour

// MaxHold is the longest a disabled link can be kept, counted from when it was
// disabled. The database has the same limit.
const MaxHold = 365 * 24 * time.Hour

// The smallest Argon2id settings OWASP recommends when using one lane.
const (
	MinArgon2MemoryKiB = 19456
	MinArgon2Passes    = 2
)

// AdminLimits cover the admin's session, password hashing and what happens
// after wrong logins.
type AdminLimits struct {
	SessionIdle  time.Duration `yaml:"session_idle"`
	SessionMax   time.Duration `yaml:"session_max"`
	SessionTouch time.Duration `yaml:"session_touch"`

	Argon2MemoryKiB   uint32        `yaml:"argon2_memory_kib"`
	Argon2Passes      uint32        `yaml:"argon2_passes"`
	Argon2Lanes       uint8         `yaml:"argon2_lanes"`
	MaxPasswordChecks int           `yaml:"max_password_checks"`
	SaveTimeout       time.Duration `yaml:"save_timeout"`

	WaitSteps         []WaitStep    `yaml:"wait_steps"`
	BlockAfter        int           `yaml:"block_after"`
	BlockFor          time.Duration `yaml:"block_for"`
	CloseAfterCodes   int           `yaml:"close_after_codes"`
	VisitorRetention  time.Duration `yaml:"visitor_retention"`
	MaxVisitors       int           `yaml:"max_visitors"`
	WaitEntriesPerDay int           `yaml:"wait_entries_per_day"`
	AuditPageSize     int           `yaml:"audit_page_size"`
	ListPageSize      int           `yaml:"list_page_size"`
}

// WaitStep is a wait after Wrong more failures than the step before it.
type WaitStep struct {
	Wrong int           `yaml:"wrong"`
	Wait  time.Duration `yaml:"wait"`
}

// Bucket is a token bucket: Burst requests at once, then one every Every.
type Bucket struct {
	Burst int           `yaml:"burst"`
	Every time.Duration `yaml:"every"`
}

type RateLimits struct {
	Create     Bucket        `yaml:"create"`
	Redirect   Bucket        `yaml:"redirect"`
	Manage     Bucket        `yaml:"manage"`
	Admin      Bucket        `yaml:"admin"`
	IdleAfter  time.Duration `yaml:"idle_after"`
	MaxClients int           `yaml:"max_clients"`
}

type CleanupLimits struct {
	Interval             time.Duration `yaml:"interval"`
	Timeout              time.Duration `yaml:"timeout"`
	BatchSize            int           `yaml:"batch_size"`
	ExpiredGrace         time.Duration `yaml:"expired_grace"`
	CreatorHashRetention time.Duration `yaml:"creator_hash_retention"`
	CounterRetention     time.Duration `yaml:"counter_retention"`
	InviteLabelRetention time.Duration `yaml:"invite_label_retention"`
	DisabledRetention    time.Duration `yaml:"disabled_retention"`
	DeletedRetention     time.Duration `yaml:"deleted_retention"`
	UnblockedRetention   time.Duration `yaml:"unblocked_retention"`
	IdempotencyRetention time.Duration `yaml:"idempotency_retention"`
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
	RedisMaxConns   int           `yaml:"redis_max_conns"`
	LookupTimeout   time.Duration `yaml:"lookup_timeout"`
	DeleteTimeout   time.Duration `yaml:"delete_timeout"`
	ChangeMarker    time.Duration `yaml:"change_marker"`
	ClearAgainAfter time.Duration `yaml:"clear_again_after"`
	ClearRetry      time.Duration `yaml:"clear_retry"`
	ClearBatch      int           `yaml:"clear_batch"`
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
	// NewReferrersPerDay caps new referrer rows across the whole site,
	// because the Referer header can be faked to fill the database.
	NewReferrersPerDay int `yaml:"new_referrers_per_day"`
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
	if l.Links.DailyCap < 1 {
		errs = append(errs, errors.New("links.daily_cap must be at least 1"))
	}
	if l.Links.StoredCap < 1 {
		errs = append(errs, errors.New("links.stored_cap must be at least 1"))
	}
	if l.Links.ExpireAfter < 0 {
		errs = append(errs, errors.New("links.expire_after can't be negative (use 0s to turn expiry off)"))
	}

	if l.Links.NeverIssuedMargin < 1 {
		errs = append(errs, errors.New("links.never_issued_margin must be at least 1"))
	}
	positive("links.never_issued_retry", l.Links.NeverIssuedRetry)
	positive("links.key_check_timeout", l.Links.KeyCheckTimeout)
	positive("links.key_check_wait", l.Links.KeyCheckWait)
	positive("links.create_timeout", l.Links.CreateTimeout)
	if l.Links.CreateTimeout >= l.Server.WriteTimeout {
		errs = append(errs, errors.New("links.create_timeout must be shorter than server.write_timeout"))
	}
	if l.Links.KeyCheckWait >= l.Links.CreateTimeout {
		errs = append(errs, errors.New("links.key_check_wait must be shorter than links.create_timeout"))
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
	if l.Cache.RedisMaxConns < 1 {
		errs = append(errs, errors.New("cache.redis_max_conns must be at least 1"))
	}
	positive("cache.lookup_timeout", l.Cache.LookupTimeout)
	positive("cache.delete_timeout", l.Cache.DeleteTimeout)
	// Twice over, so clock drift or a slow reply can't use up the gap.
	if l.Cache.ChangeMarker < 2*(l.Cache.LookupTimeout+l.Cache.DeleteTimeout) {
		errs = append(errs, errors.New("cache.change_marker must be at least twice lookup_timeout plus delete_timeout"))
	}
	if l.Cache.ClearAgainAfter <= l.Cache.LookupTimeout+l.Cache.RedisTimeout {
		errs = append(errs, errors.New("cache.clear_again_after must be longer than lookup_timeout plus redis_timeout"))
	}
	if l.Cache.ClearAgainAfter >= l.Server.ShutdownTimeout {
		errs = append(errs, errors.New("cache.clear_again_after must be shorter than server.shutdown_timeout"))
	}
	positive("cache.clear_retry", l.Cache.ClearRetry)
	if l.Cache.ClearBatch < 1 {
		errs = append(errs, errors.New("cache.clear_batch must be at least 1"))
	}
	if l.Cache.BreakerFailures < 1 {
		errs = append(errs, errors.New("cache.breaker_failures must be at least 1"))
	}
	positive("cache.breaker_cooldown", l.Cache.BreakerCooldown)

	atLeastOne := func(name string, n int) {
		if n < 1 {
			errs = append(errs, fmt.Errorf("%s must be at least 1", name))
		}
	}
	atLeastOne("manage.stats_days", l.Manage.StatsDays)
	atLeastOne("manage.top_referrers", l.Manage.TopReferrers)
	atLeastOne("invites.default_uses", l.Invites.DefaultUses)
	positive("invites.expire_after", l.Invites.ExpireAfter)
	if l.Invites.ExpireAfter > MaxInviteLife {
		errs = append(errs, errors.New("invites.expire_after can be at most 8760h (365 days)"))
	}
	positive("invites.mode_cache", l.Invites.ModeCache)
	positive("invites.mode_timeout", l.Invites.ModeTimeout)

	errs = append(errs, l.Admin.validate()...)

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
	atLeastOne("clicks.new_referrers_per_day", l.Clicks.NewReferrersPerDay)

	bucket := func(name string, b Bucket) {
		atLeastOne(name+".burst", b.Burst)
		positive(name+".every", b.Every)
	}
	bucket("rate_limits.create", l.Rate.Create)
	bucket("rate_limits.redirect", l.Rate.Redirect)
	bucket("rate_limits.manage", l.Rate.Manage)
	bucket("rate_limits.admin", l.Rate.Admin)
	positive("rate_limits.idle_after", l.Rate.IdleAfter)
	atLeastOne("rate_limits.max_clients", l.Rate.MaxClients)

	positive("cleanup.interval", l.Cleanup.Interval)
	positive("cleanup.timeout", l.Cleanup.Timeout)
	atLeastOne("cleanup.batch_size", l.Cleanup.BatchSize)
	positive("cleanup.expired_grace", l.Cleanup.ExpiredGrace)
	positive("cleanup.creator_hash_retention", l.Cleanup.CreatorHashRetention)
	positive("cleanup.counter_retention", l.Cleanup.CounterRetention)
	positive("cleanup.invite_label_retention", l.Cleanup.InviteLabelRetention)
	positive("cleanup.unblocked_retention", l.Cleanup.UnblockedRetention)
	positive("cleanup.disabled_retention", l.Cleanup.DisabledRetention)
	if l.Cleanup.DisabledRetention >= MaxHold {
		errs = append(errs, errors.New("cleanup.disabled_retention must be shorter than 8760h (365 days), the longest hold"))
	}
	positive("cleanup.idempotency_retention", l.Cleanup.IdempotencyRetention)
	// A link that cleanup deletes doesn't leave its key behind, so the key has
	// to be forgotten first.
	if l.Cleanup.IdempotencyRetention > min(l.Cleanup.ExpiredGrace, l.Cleanup.DisabledRetention) {
		errs = append(errs, errors.New("cleanup.idempotency_retention can't be longer than expired_grace or disabled_retention"))
	}
	// Until then the record is what a restarted server clears Redis from.
	if l.Cleanup.DeletedRetention <= l.Cache.RedisTTL+l.Cache.ChangeMarker {
		errs = append(errs, errors.New("cleanup.deleted_retention must be longer than cache.redis_ttl plus cache.change_marker"))
	}

	return errors.Join(errs...)
}

func (a AdminLimits) validate() []error {
	var errs []error
	need := func(ok bool, message string) {
		if !ok {
			errs = append(errs, errors.New("admin."+message))
		}
	}
	need(a.SessionTouch > 0, "session_touch must be greater than zero")
	need(a.SessionIdle > a.SessionTouch, "session_idle must be longer than session_touch")
	need(a.SessionMax >= a.SessionIdle, "session_max must be at least session_idle")
	need(a.Argon2MemoryKiB >= MinArgon2MemoryKiB, fmt.Sprintf("argon2_memory_kib must be at least %d", MinArgon2MemoryKiB))
	need(a.Argon2Passes >= MinArgon2Passes, fmt.Sprintf("argon2_passes must be at least %d", MinArgon2Passes))
	need(a.Argon2Lanes >= 1, "argon2_lanes must be at least 1")
	need(a.MaxPasswordChecks >= 1, "max_password_checks must be at least 1")
	need(a.SaveTimeout > 0, "save_timeout must be greater than zero")

	need(len(a.WaitSteps) > 0, "wait_steps must have at least one step")
	var longest time.Duration
	for _, s := range a.WaitSteps {
		need(s.Wrong >= 1 && s.Wait > 0, "wait_steps need wrong and wait above zero")
		need(s.Wait >= longest, "wait_steps can't get shorter")
		longest = max(longest, s.Wait)
	}
	need(a.BlockAfter >= 1, "block_after must be at least 1")
	need(a.BlockFor >= longest, "block_for must be at least the longest wait")
	need(a.CloseAfterCodes >= 1, "close_after_codes must be at least 1")
	need(a.VisitorRetention > longest, "visitor_retention must be longer than every wait")
	need(a.MaxVisitors >= 1, "max_visitors must be at least 1")
	need(a.WaitEntriesPerDay >= 1, "wait_entries_per_day must be at least 1")
	need(a.AuditPageSize >= 1 && a.AuditPageSize <= 100, "audit_page_size must be from 1 to 100")
	need(a.ListPageSize >= 1 && a.ListPageSize <= 100, "list_page_size must be from 1 to 100")
	return errs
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
