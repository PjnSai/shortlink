package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// How long an entry is kept. The periods themselves are in erase_old_audit,
// in migration 6: a year for important ones and 30 days for routine ones.
const (
	kindImportant = "important"
	kindRoutine   = "routine"
)

// Who did it. System is the server acting by itself, such as blocking an
// address.
const (
	actorAdmin  = "admin"
	actorCLI    = "cli"
	actorSystem = "system"
)

// AuditEntry is one line of the audit log.
type AuditEntry struct {
	ID      int64           `json:"id"`
	At      time.Time       `json:"at"`
	Kind    string          `json:"kind"`
	Actor   string          `json:"actor"`
	Action  string          `json:"action"`
	Target  string          `json:"target"`
	Details json.RawMessage `json:"details"`
}

type auditDetails map[string]any

// addAudit writes an entry in the transaction that does the action, so
// neither is saved without the other. target is an id or a code. Nothing
// personal goes in: no addresses, destinations, labels or typed text.
func addAudit(ctx context.Context, tx pgx.Tx, kind, actor, action, target string, details auditDetails) error {
	_, err := addAuditID(ctx, tx, kind, actor, action, target, details)
	return err
}

func addAuditID(ctx context.Context, tx pgx.Tx, kind, actor, action, target string, details auditDetails) (id int64, err error) {
	if details == nil {
		details = auditDetails{}
	}
	data, err := json.Marshal(details)
	if err != nil {
		return 0, fmt.Errorf("audit entry: %w", err)
	}
	err = tx.QueryRow(ctx, "INSERT INTO audit_log (kind, actor, action, target, details) VALUES ($1, $2, $3, $4, $5::text::jsonb) RETURNING id",
		kind, actor, action, target, string(data)).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("audit entry: %w", err)
	}
	return id, nil
}

// AuditPage returns a page of entries, newest first, counting from page 1,
// and whether there are more after it.
func (s *Admin) AuditPage(ctx context.Context, page int) (entries []AuditEntry, more bool, err error) {
	size := s.limits.AuditPageSize
	// One extra row shows whether there's another page.
	const q = `
		SELECT id, at, kind, actor, action, target, details::text
		FROM audit_log ORDER BY id DESC LIMIT $1 OFFSET $2`
	rows, err := s.pool.Query(ctx, q, size+1, (page-1)*size)
	if err != nil {
		return nil, false, fmt.Errorf("read audit log: %w", err)
	}
	defer rows.Close()
	entries = []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		var details string
		if err := rows.Scan(&e.ID, &e.At, &e.Kind, &e.Actor, &e.Action, &e.Target, &details); err != nil {
			return nil, false, fmt.Errorf("read audit log: %w", err)
		}
		e.Details = json.RawMessage(details)
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("read audit log: %w", err)
	}
	if len(entries) > size {
		return entries[:size], true, nil
	}
	return entries, false, nil
}

// EraseOldAudit removes entries past their period, batch rows at a time. The
// app role can't delete from the log itself, only call this function.
func (s *Admin) EraseOldAudit(ctx context.Context, batch int) (int64, error) {
	if batch < 1 {
		return 0, fmt.Errorf("erase old audit entries: batch size %d", batch)
	}
	var total int64
	for {
		var n int64
		if err := s.pool.QueryRow(ctx, "SELECT erase_old_audit($1)", batch).Scan(&n); err != nil {
			return total, fmt.Errorf("erase old audit entries: %w", err)
		}
		total += n
		if n < int64(batch) {
			return total, nil
		}
	}
}
