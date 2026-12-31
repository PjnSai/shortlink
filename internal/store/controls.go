package store

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

var (
	ErrNotDisabled = errors.New("link isn't disabled")
	ErrOnHold      = errors.New("link is on hold")
	// ErrNoCreator means the creator's hash has been cleared, so their other
	// links can't be found any more.
	ErrNoCreator = errors.New("link's creator isn't known")
)

// Who deleted a link, in deleted_links.
const (
	deletedByCreator = "creator"
	deletedByAdmin   = "admin"
)

// recordGone finishes a query that deletes a link as "gone". It adds the
// 90-day record and keeps the idempotency key, so repeating the create doesn't
// bring the link back. It gives one row if a link was deleted.
const recordGone = `,
		record AS (
			INSERT INTO deleted_links (code, target_url, created_at, deleted_by)
			SELECT code, target_url, created_at, deleted_by FROM gone
			RETURNING id
		),
		used_key AS (
			INSERT INTO used_idempotency_keys (key_hash, deleted_link_id, made_at)
			SELECT idempotency_key_hash, record.id, created_at FROM gone, record
			WHERE idempotency_key_hash IS NOT NULL
		)
		SELECT id FROM record`

// createLock is held, shared, by every transaction that creates a link. Taking
// it alone waits for those to finish and holds up new ones, so none can slip
// past a pause or a domain block. The number only has to be unique here.
const createLock = 7301

func lockCreates(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", createLock)
	return err
}

// Disable stops a link redirecting. Disabling it again changes the reason and
// keeps the date, and takes it out of any bulk action, so undoing that leaves
// it alone.
func (s *Links) Disable(ctx context.Context, code, reason string) error {
	const q = `
		UPDATE links SET status = 'disabled', disabled_at = COALESCE(disabled_at, now()),
			disabled_reason = $2, bulk_action_id = NULL
		WHERE code = $1`
	return s.changeOne(ctx, "link_disable", code, nil, q, code, reason)
}

// Enable lets a link redirect again and forgets that it was ever disabled.
func (s *Links) Enable(ctx context.Context, code string) error {
	return s.changeOne(ctx, "link_enable", code, nil, enableLinks+" WHERE code = $1 AND status = 'disabled'", code)
}

const enableLinks = `
	UPDATE links SET status = 'active', disabled_at = NULL, disabled_reason = NULL,
		bulk_action_id = NULL, hold_until = NULL, hold_reason = NULL`

// Hold keeps a disabled link for this long after it was disabled, instead of
// the usual period.
func (s *Links) Hold(ctx context.Context, code string, keepFor time.Duration, reason string) error {
	const q = `
		UPDATE links SET hold_until = disabled_at + make_interval(secs => $2::double precision), hold_reason = $3
		WHERE code = $1 AND status = 'disabled'`
	details := auditDetails{"days": int(keepFor.Hours() / 24)}
	return s.changeOne(ctx, "link_hold", code, details, q, code, keepFor.Seconds(), reason)
}

// ReleaseHold leaves a link disabled but lets it be erased on time.
func (s *Links) ReleaseHold(ctx context.Context, code string) error {
	const q = "UPDATE links SET hold_until = NULL, hold_reason = NULL WHERE code = $1 AND status = 'disabled'"
	return s.changeOne(ctx, "link_release", code, nil, q, code)
}

// changeOne changes one link and records it. If nothing matched, the error
// says whether the link is missing or just not disabled.
func (s *Links) changeOne(ctx context.Context, action, code string, details auditDetails, query string, args ...any) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, query, args...)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return whyNoLink(ctx, tx, code, ErrNotDisabled)
		}
		return addAudit(ctx, tx, kindImportant, actorAdmin, action, code, details)
	})
	if err != nil && !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrNotDisabled) {
		return fmt.Errorf("%s: %w", action, err)
	}
	return err
}

// whyNoLink returns ErrNotFound if there's no such link, or else the reason
// given.
func whyNoLink(ctx context.Context, tx pgx.Tx, code string, reason error) error {
	var exists bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM links WHERE code = $1)", code).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	return reason
}

// DeleteByAdmin deletes any link that isn't on hold, and keeps the 90-day
// record.
func (s *Links) DeleteByAdmin(ctx context.Context, code string) error {
	const q = `
		WITH gone AS (
			DELETE FROM links WHERE code = $1 AND hold_until IS NULL
			RETURNING code, target_url, created_at, idempotency_key_hash, '` + deletedByAdmin + `' AS deleted_by
		)` + recordGone
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, q, code)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return whyNoLink(ctx, tx, code, ErrOnHold)
		}
		return addAudit(ctx, tx, kindImportant, actorAdmin, "link_delete", code, nil)
	})
	if err != nil && !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrOnHold) {
		return fmt.Errorf("delete link: %w", err)
	}
	return err
}

// BulkTarget says which links a bulk disable is for. Exactly one is set.
type BulkTarget struct {
	InviteID int64
	Domain   string // from validate.Domain; subdomains are included
	// CreatorOf is the code of a link. Every link from the same address is
	// meant, that one included.
	CreatorOf string
}

const (
	hostMatches  = "(target_host = $1::text OR right(target_host, char_length($1::text) + 1) = '.' || $1::text)"
	countByHost  = "SELECT count(*) FROM links WHERE status = 'active' AND " + hostMatches
	listByHost   = "SELECT id, code FROM links WHERE status = 'active' AND " + hostMatches + " ORDER BY id FOR UPDATE"
	countByOwner = "SELECT count(*) FROM links WHERE status = 'active' AND creator_ip_hash = $1"
	listByOwner  = "SELECT id, code FROM links WHERE status = 'active' AND creator_ip_hash = $1 ORDER BY id FOR UPDATE"
	countByCode  = "SELECT count(*) FROM links WHERE status = 'active' AND invite_id = $1"
	listByCode   = "SELECT id, code FROM links WHERE status = 'active' AND invite_id = $1 ORDER BY id FOR UPDATE"
)

// bulkQueries has what's needed to count or list the links a target covers.
type bulkQueries struct {
	count, list string
	arg         any
	// by and id describe the target in the audit log. A domain's id is its
	// row in blocked_domains, because the name can't be erased from the log.
	by, id string
}

func (t BulkTarget) queries(ctx context.Context, db querier) (bulkQueries, error) {
	switch {
	case t.Domain != "":
		return bulkQueries{countByHost, listByHost, t.Domain, "domain", ""}, nil
	case t.CreatorOf != "":
		var hash []byte
		err := db.QueryRow(ctx, "SELECT creator_ip_hash FROM links WHERE code = $1", t.CreatorOf).Scan(&hash)
		if errors.Is(err, pgx.ErrNoRows) {
			return bulkQueries{}, ErrNotFound
		}
		if err == nil && hash == nil {
			err = ErrNoCreator
		}
		return bulkQueries{countByOwner, listByOwner, hash, "creator", t.CreatorOf}, err
	case t.InviteID != 0:
		var exists bool
		err := db.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM invite_codes WHERE id = $1)", t.InviteID).Scan(&exists)
		if err == nil && !exists {
			err = ErrInviteNotFound
		}
		return bulkQueries{countByCode, listByCode, t.InviteID, "invite", strconv.FormatInt(t.InviteID, 10)}, err
	}
	return bulkQueries{}, errors.New("no target")
}

// CountBulk says how many links BulkDisable would disable now.
func (s *Links) CountBulk(ctx context.Context, t BulkTarget) (int, error) {
	q, err := t.queries(ctx, s.pool)
	if err != nil {
		return 0, fmt.Errorf("count links to disable: %w", err)
	}
	var n int
	if err := s.pool.QueryRow(ctx, q.count, q.arg).Scan(&n); err != nil {
		return 0, fmt.Errorf("count links to disable: %w", err)
	}
	return n, nil
}

// BulkDisable disables every active link a target covers. An invite is
// revoked and a domain blocked in the same transaction, while no link can be
// created. The id is for UndoBulk. Codes can come back with an error, when it
// isn't known whether the change was saved; they should be cleared from the
// cache anyway.
func (s *Links) BulkDisable(ctx context.Context, t BulkTarget, reason string) (id int64, codes []string, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockCreates(ctx, tx); err != nil {
			return err
		}
		q, err := t.queries(ctx, tx)
		if err != nil {
			return err
		}
		var ids []int64
		rows, err := tx.Query(ctx, q.list, q.arg)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var linkID int64
			var code string
			if err := rows.Scan(&linkID, &code); err != nil {
				return err
			}
			ids, codes = append(ids, linkID), append(codes, code)
		}
		if err := rows.Err(); err != nil {
			return err
		}

		if t.Domain != "" {
			if q.id, err = blockDomain(ctx, tx, t.Domain, reason); err != nil {
				return err
			}
		}
		id, err = addAuditID(ctx, tx, kindImportant, actorAdmin, "bulk_disable", q.id, auditDetails{"by": q.by, "links": len(ids)})
		if err != nil {
			return err
		}
		if t.InviteID != 0 {
			_, err = tx.Exec(ctx, revokeInvite, t.InviteID)
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			UPDATE links SET status = 'disabled', disabled_at = now(), disabled_reason = $2, bulk_action_id = $3
			WHERE id = ANY($1)`, ids, reason, id)
		return err
	})
	if err != nil {
		return 0, codes, fmt.Errorf("bulk disable: %w", err)
	}
	return id, codes, nil
}

// blockDomain returns the block's id. A domain that's already blocked keeps
// its first reason and date.
func blockDomain(ctx context.Context, tx pgx.Tx, domain, reason string) (string, error) {
	const q = `
		INSERT INTO blocked_domains (domain, reason) VALUES ($1, $2)
		ON CONFLICT (domain) DO UPDATE SET domain = EXCLUDED.domain RETURNING id`
	var id int64
	if err := tx.QueryRow(ctx, q, domain, reason).Scan(&id); err != nil {
		return "", err
	}
	return strconv.FormatInt(id, 10), nil
}

// UndoBulk enables the links a bulk disable disabled. Ones disabled again
// since by themselves are left alone, and so are ones on hold, which are
// counted in held. A blocked domain or revoked invite stays that way.
func (s *Links) UndoBulk(ctx context.Context, id int64) (codes []string, held int, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, enableLinks+" WHERE bulk_action_id = $1 AND hold_until IS NULL RETURNING code", id)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var code string
			if err := rows.Scan(&code); err != nil {
				return err
			}
			codes = append(codes, code)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM links WHERE bulk_action_id = $1", id).Scan(&held); err != nil {
			return err
		}
		if len(codes) == 0 {
			if held == 0 {
				return ErrNotFound
			}
			return nil
		}
		return addAudit(ctx, tx, kindImportant, actorAdmin, "bulk_undo", strconv.FormatInt(id, 10), auditDetails{"links": len(codes), "held": held})
	})
	if err != nil {
		return codes, 0, fmt.Errorf("undo bulk disable: %w", err)
	}
	return codes, held, nil
}

// AdminLink is a link as the admin sees it.
type AdminLink struct {
	Code           string     `json:"code"`
	TargetURL      string     `json:"target_url"`
	Status         string     `json:"status"`
	CreatedAt      time.Time  `json:"created_at"`
	ExpiresAt      *time.Time `json:"expires_at"`
	InviteID       *int64     `json:"invite_id"`
	DisabledAt     *time.Time `json:"disabled_at"`
	DisabledReason *string    `json:"disabled_reason"`
	BulkActionID   *int64     `json:"bulk_action_id"`
	HoldUntil      *time.Time `json:"hold_until"`
	HoldReason     *string    `json:"hold_reason"`
	// EraseAt is worked out by the caller, who knows the usual period.
	EraseAt *time.Time `json:"erase_at"`
	// CreatorKnown says whether bulk disable by creator can still be used.
	CreatorKnown bool `json:"creator_known"`
}

// LinkFilter narrows a search. Anything left empty matches every link.
type LinkFilter struct {
	// Text is a whole code, or part of a destination in any case.
	Text     string
	Status   string
	Domain   string
	InviteID int64
}

// Search lists links, newest first, counting from page 1, and says whether
// there are more after it.
func (s *Links) Search(ctx context.Context, f LinkFilter, page, size int) (links []AdminLink, more bool, err error) {
	const q = `
		SELECT code, target_url, status, created_at, expires_at, invite_id, disabled_at, disabled_reason,
			bulk_action_id, hold_until, hold_reason, creator_ip_hash IS NOT NULL
		FROM links
		WHERE ($1::text = '' OR ` + hostMatches + `)
			AND ($2::text = '' OR code = $2 OR strpos(lower(target_url), lower($2)) > 0)
			AND ($3::text = '' OR status = $3)
			AND ($4::bigint = 0 OR invite_id = $4)
		ORDER BY id DESC LIMIT $5 OFFSET $6`
	rows, err := s.pool.Query(ctx, q, f.Domain, f.Text, f.Status, f.InviteID, size+1, (page-1)*size)
	if err != nil {
		return nil, false, fmt.Errorf("search links: %w", err)
	}
	defer rows.Close()
	links = []AdminLink{}
	for rows.Next() {
		var l AdminLink
		if err := rows.Scan(&l.Code, &l.TargetURL, &l.Status, &l.CreatedAt, &l.ExpiresAt, &l.InviteID, &l.DisabledAt,
			&l.DisabledReason, &l.BulkActionID, &l.HoldUntil, &l.HoldReason, &l.CreatorKnown); err != nil {
			return nil, false, fmt.Errorf("search links: %w", err)
		}
		links = append(links, l)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("search links: %w", err)
	}
	if len(links) > size {
		return links[:size], true, nil
	}
	return links, false, nil
}

// Totals are site-wide counts, and what today has used of the daily limits.
type Totals struct {
	Links          int64
	Disabled       int64
	ClicksToday    int64
	CreatedToday   int64
	ReferrersToday int64
}

func (s *Links) Totals(ctx context.Context, day time.Time) (Totals, error) {
	const q = `
		SELECT (SELECT count(*) FROM links),
			(SELECT count(*) FROM links WHERE disabled_at IS NOT NULL),
			(SELECT COALESCE(sum(clicks), 0)::bigint FROM click_daily WHERE day = $1),
			COALESCE((SELECT value FROM daily_counters WHERE day = $1 AND name = '` + CounterLinksCreated + `'), 0),
			COALESCE((SELECT value FROM daily_counters WHERE day = $1 AND name = '` + CounterNewReferrers + `'), 0)`
	var t Totals
	err := s.pool.QueryRow(ctx, q, day).Scan(&t.Links, &t.Disabled, &t.ClicksToday, &t.CreatedToday, &t.ReferrersToday)
	if err != nil {
		return Totals{}, fmt.Errorf("read totals: %w", err)
	}
	return t, nil
}

// DeletedLink is the 90-day record of a deleted link.
type DeletedLink struct {
	ID        int64     `json:"id"`
	Code      string    `json:"code"`
	TargetURL string    `json:"target_url"`
	CreatedAt time.Time `json:"created_at"`
	DeletedAt time.Time `json:"deleted_at"`
	DeletedBy string    `json:"deleted_by"`
}

// DeletedPage lists records, newest first, counting from page 1.
func (s *Links) DeletedPage(ctx context.Context, page, size int) (records []DeletedLink, more bool, err error) {
	const q = `
		SELECT id, code, target_url, created_at, deleted_at, deleted_by
		FROM deleted_links ORDER BY id DESC LIMIT $1 OFFSET $2`
	rows, err := s.pool.Query(ctx, q, size+1, (page-1)*size)
	if err != nil {
		return nil, false, fmt.Errorf("read deleted links: %w", err)
	}
	defer rows.Close()
	records = []DeletedLink{}
	for rows.Next() {
		var d DeletedLink
		if err := rows.Scan(&d.ID, &d.Code, &d.TargetURL, &d.CreatedAt, &d.DeletedAt, &d.DeletedBy); err != nil {
			return nil, false, fmt.Errorf("read deleted links: %w", err)
		}
		records = append(records, d)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("read deleted links: %w", err)
	}
	if len(records) > size {
		return records[:size], true, nil
	}
	return records, false, nil
}

// DeletedCode returns the code in a record.
func (s *Links) DeletedCode(ctx context.Context, id int64) (string, error) {
	var code string
	err := s.pool.QueryRow(ctx, "SELECT code FROM deleted_links WHERE id = $1", id).Scan(&code)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("read deleted link: %w", err)
	}
	return code, nil
}

// EraseDeleted erases a record early, for an erasure request. The link has to
// be cleared from the cache first: without the record, a restart wouldn't
// know to do it.
func (s *Links) EraseDeleted(ctx context.Context, id int64) error {
	return s.eraseOne(ctx, "deleted_link_erase", strconv.FormatInt(id, 10), "DELETE FROM deleted_links WHERE id = $1", id)
}

// UnblockDomain lets links to a domain be created again, and keeps a record of
// it for 90 days. Links already disabled stay disabled.
func (s *Links) UnblockDomain(ctx context.Context, domain string) error {
	const q = `
		WITH gone AS (
			DELETE FROM blocked_domains WHERE domain = $1 RETURNING id, domain, reason, added_at
		)
		INSERT INTO unblocked_domains (id, domain, reason, added_at)
		SELECT id, domain, reason, added_at FROM gone RETURNING id`
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var id int64
		err := tx.QueryRow(ctx, q, domain).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		return addAudit(ctx, tx, kindImportant, actorAdmin, "domain_unblock", strconv.FormatInt(id, 10), nil)
	})
	if err != nil && !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("unblock domain: %w", err)
	}
	return err
}

// EraseUnblocked erases the record of an unblocked domain early, for an
// erasure request.
func (s *Links) EraseUnblocked(ctx context.Context, id int64) error {
	return s.eraseOne(ctx, "unblocked_domain_erase", strconv.FormatInt(id, 10), "DELETE FROM unblocked_domains WHERE id = $1", id)
}

func (s *Links) eraseOne(ctx context.Context, action, target, query string, arg any) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, query, arg)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return addAudit(ctx, tx, kindImportant, actorAdmin, action, target, nil)
	})
	if err != nil && !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("%s: %w", action, err)
	}
	return err
}

// BlockedDomain has UnblockedAt set once it's only a record.
type BlockedDomain struct {
	// ID is what the audit log calls it.
	ID          int64      `json:"id"`
	Domain      string     `json:"domain"`
	Reason      string     `json:"reason"`
	AddedAt     time.Time  `json:"added_at"`
	UnblockedAt *time.Time `json:"unblocked_at,omitempty"`
}

// BlockedDomains lists what the admin has blocked, and the records of domains
// since unblocked. Domains in the blocklist file aren't included.
func (s *Links) BlockedDomains(ctx context.Context) (blocked, unblocked []BlockedDomain, err error) {
	const q = `
		SELECT id, domain, COALESCE(reason, ''), added_at, NULL::timestamptz FROM blocked_domains
		UNION ALL
		SELECT id, domain, COALESCE(reason, ''), added_at, unblocked_at FROM unblocked_domains
		ORDER BY 2, 1`
	rows, err := s.pool.Query(ctx, q)
	if err != nil {
		return nil, nil, fmt.Errorf("list blocked domains: %w", err)
	}
	defer rows.Close()
	blocked, unblocked = []BlockedDomain{}, []BlockedDomain{}
	for rows.Next() {
		var b BlockedDomain
		if err := rows.Scan(&b.ID, &b.Domain, &b.Reason, &b.AddedAt, &b.UnblockedAt); err != nil {
			return nil, nil, fmt.Errorf("list blocked domains: %w", err)
		}
		if b.UnblockedAt == nil {
			blocked = append(blocked, b)
		} else {
			unblocked = append(unblocked, b)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("list blocked domains: %w", err)
	}
	return blocked, unblocked, nil
}

// RecentlyStopped returns the codes of links deleted or disabled within this
// long.
func (s *Links) RecentlyStopped(ctx context.Context, within time.Duration) ([]string, error) {
	const q = `
		SELECT code FROM deleted_links WHERE deleted_at > now() - make_interval(secs => $1::double precision)
		UNION
		SELECT code FROM links WHERE disabled_at > now() - make_interval(secs => $1::double precision)`
	rows, err := s.pool.Query(ctx, q, within.Seconds())
	if err != nil {
		return nil, fmt.Errorf("read recently stopped links: %w", err)
	}
	defer rows.Close()
	var codes []string
	for rows.Next() {
		var code string
		if err := rows.Scan(&code); err != nil {
			return nil, fmt.Errorf("read recently stopped links: %w", err)
		}
		codes = append(codes, code)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read recently stopped links: %w", err)
	}
	return codes, nil
}
