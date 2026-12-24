package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PjnSai/shortlink/internal/auth"
	"github.com/PjnSai/shortlink/internal/config"
)

var (
	ErrNoAdmin     = errors.New("there's no admin account")
	ErrAdminExists = errors.New("there's already an admin account")
	ErrNoSession   = errors.New("no such session")
)

// CounterWaitEntries counts the day's visitor waits in daily_counters.
const CounterWaitEntries = "login_wait_entries"

type Admin struct {
	pool   *pgxpool.Pool
	limits config.AdminLimits
}

func NewAdmin(pool *pgxpool.Pool, limits config.AdminLimits) *Admin {
	return &Admin{pool: pool, limits: limits}
}

// AdminAccount is what's needed to check a login.
type AdminAccount struct {
	Username     string
	PasswordHash string
	SealedSecret []byte
}

func (s *Admin) Account(ctx context.Context) (AdminAccount, error) {
	var a AdminAccount
	err := s.pool.QueryRow(ctx, "SELECT username, password_hash, totp_secret_enc FROM admin_users").
		Scan(&a.Username, &a.PasswordHash, &a.SealedSecret)
	if errors.Is(err, pgx.ErrNoRows) {
		return AdminAccount{}, ErrNoAdmin
	}
	if err != nil {
		return AdminAccount{}, fmt.Errorf("read admin account: %w", err)
	}
	return a, nil
}

// MayTryAt says when a visitor may next try to log in. After now means it
// has to wait. It's asked before the password is checked, to save the work.
func (s *Admin) MayTryAt(ctx context.Context, visitor []byte, now time.Time) (time.Time, error) {
	v, err := readVisitor(ctx, s.pool, visitor)
	if err != nil {
		return time.Time{}, err
	}
	return v.Current(s.limits, now).MayTryAt(now), nil
}

// LoginResult says how a login ended, for the server log and the metric. The
// person logging in is only ever told that it failed.
type LoginResult string

const (
	LoginOK            LoginResult = "ok"
	LoginWrongPassword LoginResult = "wrong_password"
	LoginWrongCode     LoginResult = "wrong_code"
	// LoginVisitorWaiting: this address had already used up its tries.
	LoginVisitorWaiting LoginResult = "visitor_waiting"
	// LoginClosed: the password was right, but there were too many wrong codes
	// before it. Only "admin reset-2fa" opens login again.
	LoginClosed LoginResult = "closed"
	// LoginChanged: the account was reset while the password was being checked.
	LoginChanged LoginResult = "account_changed"
)

// LoginTry is a login whose password and code have been checked.
type LoginTry struct {
	// Checked is the account as it was read for the check.
	Checked     AdminAccount
	Visitor     []byte
	PasswordOK  bool
	CodeStep    int64 // from auth.CheckCode, 0 for a wrong code
	SessionHash []byte
	Now         time.Time
}

type loginState struct {
	passwordHash string
	sealedSecret []byte
	lastStep     int64
	codeFails    int
	failedTries  int
	lastLogin    *time.Time
}

// FinishLogin decides a login and saves the result. Every try locks the
// account's row, so they're decided one at a time, and the wait is looked
// at again here: of many sent at once, only as many count as are allowed, and
// a right guess among the rest is refused like a wrong one.
func (s *Admin) FinishLogin(ctx context.Context, try LoginTry) (LoginResult, error) {
	var result LoginResult
	now := try.Now.UTC().Truncate(time.Microsecond)
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		st, err := lockAccount(ctx, tx)
		if err != nil {
			return err
		}
		if st.passwordHash != try.Checked.PasswordHash || string(st.sealedSecret) != string(try.Checked.SealedSecret) {
			result = LoginChanged
			return nil
		}
		v, err := readVisitor(ctx, tx, try.Visitor)
		if err != nil {
			return err
		}
		v = v.Current(s.limits, now)
		if v.MayTryAt(now).After(now) {
			result = LoginVisitorWaiting
			return nil
		}

		switch {
		case !try.PasswordOK:
			result = LoginWrongPassword
		case st.codeFails >= s.limits.CloseAfterCodes:
			result = LoginClosed
		case try.CodeStep <= st.lastStep:
			// Wrong, or right but used before.
			result = LoginWrongCode
			st.codeFails++
			if st.codeFails >= s.limits.CloseAfterCodes {
				err = addAudit(ctx, tx, kindImportant, actorSystem, "login_closed", "", auditDetails{"wrong_codes": st.codeFails})
			}
		default:
			result = LoginOK
			return s.logIn(ctx, tx, st, try, now)
		}
		if err != nil {
			return err
		}
		// Every failure counts against the visitor, not only wrong passwords.
		// If the others didn't, being allowed a sixth try straight after five
		// failures would show that the password was right.
		if err := s.visitorFailed(ctx, tx, try.Visitor, v, now); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "UPDATE admin_users SET code_fails = $1, failed_tries = failed_tries + 1", st.codeFails)
		return err
	})
	if err != nil {
		return "", fmt.Errorf("finish login: %w", err)
	}
	return result, nil
}

func lockAccount(ctx context.Context, tx pgx.Tx) (loginState, error) {
	const q = `
		SELECT password_hash, totp_secret_enc, totp_last_step, code_fails, failed_tries, last_login_at
		FROM admin_users FOR UPDATE`
	var st loginState
	err := tx.QueryRow(ctx, q).Scan(&st.passwordHash, &st.sealedSecret, &st.lastStep, &st.codeFails, &st.failedTries, &st.lastLogin)
	if errors.Is(err, pgx.ErrNoRows) {
		return loginState{}, ErrNoAdmin
	}
	return st, err
}

func (s *Admin) logIn(ctx context.Context, tx pgx.Tx, st loginState, try LoginTry, now time.Time) error {
	const reset = "UPDATE admin_users SET totp_last_step = $1, code_fails = 0, failed_tries = 0, last_login_at = $2"
	const session = `
		INSERT INTO admin_sessions (token_hash, admin_id, created_at, last_seen_at, expires_at, previous_login_at, failed_before)
		VALUES ($1, 1, $2, $2, $3, $4, $5)`

	if _, err := tx.Exec(ctx, reset, try.CodeStep, now); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "DELETE FROM login_waits WHERE visitor_hash = $1", try.Visitor); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "DELETE FROM admin_sessions"); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, session, try.SessionHash, now, now.Add(s.limits.SessionMax), st.lastLogin, st.failedTries); err != nil {
		return err
	}
	return addAudit(ctx, tx, kindImportant, actorAdmin, "login", "", auditDetails{"failed_before": st.failedTries})
}

type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func readVisitor(ctx context.Context, db querier, hash []byte) (auth.Visitor, error) {
	var v auth.Visitor
	var until *time.Time
	err := db.QueryRow(ctx, "SELECT fails, last_failed_at, wait_until, blocked FROM login_waits WHERE visitor_hash = $1", hash).
		Scan(&v.Fails, &v.LastFailed, &until, &v.Blocked)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.Visitor{}, nil
	}
	if err != nil {
		return auth.Visitor{}, fmt.Errorf("read login waits: %w", err)
	}
	if until != nil {
		v.WaitUntil = *until
	}
	return v, nil
}

func (s *Admin) visitorFailed(ctx context.Context, tx pgx.Tx, hash []byte, v auth.Visitor, now time.Time) error {
	const save = `
		INSERT INTO login_waits (visitor_hash, fails, last_failed_at, wait_until, blocked)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (visitor_hash) DO UPDATE SET fails = EXCLUDED.fails,
			last_failed_at = EXCLUDED.last_failed_at, wait_until = EXCLUDED.wait_until, blocked = EXCLUDED.blocked`
	// The visitor just saved always stays, or a full table would mean new
	// visitors never have to wait.
	const trim = `
		DELETE FROM login_waits WHERE visitor_hash IN (
			SELECT visitor_hash FROM login_waits WHERE visitor_hash <> $1
			ORDER BY blocked DESC, last_failed_at DESC OFFSET $2
		)`

	v = v.Failed(s.limits, now)
	var until *time.Time
	if !v.WaitUntil.IsZero() {
		until = &v.WaitUntil
	}
	if _, err := tx.Exec(ctx, save, hash, v.Fails, v.LastFailed, until, v.Blocked); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, trim, hash, s.limits.MaxVisitors-1); err != nil {
		return err
	}

	if v.Blocked {
		return addAudit(ctx, tx, kindImportant, actorSystem, "visitor_blocked", "", auditDetails{"failed": v.Fails})
	}
	next := v.MayTryAt(now)
	if !next.After(now) {
		return nil
	}
	return s.auditWait(ctx, tx, now, auditDetails{"failed": v.Fails, "minutes": int(next.Sub(now).Minutes())})
}

// auditWait lists only so many visitor waits a day, so an attack from many
// addresses can't fill the database with entries.
func (s *Admin) auditWait(ctx context.Context, tx pgx.Tx, now time.Time, details auditDetails) error {
	const bump = `
		INSERT INTO daily_counters (day, name, value) VALUES ($1, '` + CounterWaitEntries + `', 1)
		ON CONFLICT (day, name) DO UPDATE SET value = daily_counters.value + 1
		RETURNING value`
	y, m, d := now.Date()
	var today int
	if err := tx.QueryRow(ctx, bump, time.Date(y, m, d, 0, 0, 0, 0, time.UTC)).Scan(&today); err != nil {
		return err
	}
	switch {
	case today <= s.limits.WaitEntriesPerDay:
		return addAudit(ctx, tx, kindRoutine, actorSystem, "visitor_wait", "", details)
	case today == s.limits.WaitEntriesPerDay+1:
		return addAudit(ctx, tx, kindRoutine, actorSystem, "more_waits_not_listed", "", nil)
	}
	return nil
}

// AdminSession is a session that's still valid.
type AdminSession struct {
	Username  string
	ExpiresAt time.Time
	// PreviousLogin and FailedBefore are from before this session, so the
	// owner can spot someone else's tries.
	PreviousLogin *time.Time
	FailedBefore  int
}

// Session finds a session that hasn't expired and notes that it was used.
func (s *Admin) Session(ctx context.Context, tokenHash []byte, now time.Time) (AdminSession, error) {
	const q = `
		SELECT u.username, s.expires_at, s.last_seen_at, s.previous_login_at, s.failed_before
		FROM admin_sessions s JOIN admin_users u ON u.id = s.admin_id
		WHERE s.token_hash = $1 AND s.expires_at > $2 AND s.last_seen_at > $3`
	var out AdminSession
	var lastSeen time.Time
	err := s.pool.QueryRow(ctx, q, tokenHash, now, now.Add(-s.limits.SessionIdle)).
		Scan(&out.Username, &out.ExpiresAt, &lastSeen, &out.PreviousLogin, &out.FailedBefore)
	if errors.Is(err, pgx.ErrNoRows) {
		return AdminSession{}, ErrNoSession
	}
	if err != nil {
		return AdminSession{}, fmt.Errorf("find session: %w", err)
	}
	if now.Sub(lastSeen) >= s.limits.SessionTouch {
		if _, err := s.pool.Exec(ctx, "UPDATE admin_sessions SET last_seen_at = $2 WHERE token_hash = $1", tokenHash, now); err != nil {
			return AdminSession{}, fmt.Errorf("update session: %w", err)
		}
	}
	return out, nil
}

// EndSession logs the admin out.
func (s *Admin) EndSession(ctx context.Context, tokenHash []byte) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM admin_sessions WHERE token_hash = $1", tokenHash)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		return addAudit(ctx, tx, kindRoutine, actorAdmin, "logout", "", nil)
	})
	if err != nil {
		return fmt.Errorf("end session: %w", err)
	}
	return nil
}

// The three below are for the admin commands. They need the migrator role:
// the app role isn't allowed to change these columns.

// Create makes the only admin account. usedStep is the step of the code that
// proved the authenticator app works, so that code can't be used again.
func (s *Admin) Create(ctx context.Context, a AdminAccount, usedStep int64) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO admin_users (username, password_hash, totp_secret_enc, totp_last_step) VALUES ($1, $2, $3, $4)",
			a.Username, a.PasswordHash, a.SealedSecret, usedStep)
		if err != nil {
			return err
		}
		return addAudit(ctx, tx, kindImportant, actorCLI, "admin_create", "", nil)
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrAdminExists
	}
	if err != nil {
		return fmt.Errorf("create admin: %w", err)
	}
	return nil
}

// ResetPassword also ends the session and clears waits and blocks. It doesn't
// open a login that wrong codes closed.
func (s *Admin) ResetPassword(ctx context.Context, passwordHash string) error {
	return s.reset(ctx, "reset_password", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE admin_users SET password_hash = $1", passwordHash)
		return err
	})
}

// ResetTOTP also ends the session, clears waits and blocks, and opens login
// again if wrong codes had closed it.
func (s *Admin) ResetTOTP(ctx context.Context, sealedSecret []byte, usedStep int64) error {
	return s.reset(ctx, "reset_2fa", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE admin_users SET totp_secret_enc = $1, totp_last_step = $2, code_fails = 0", sealedSecret, usedStep)
		return err
	})
}

func (s *Admin) reset(ctx context.Context, action string, change func(pgx.Tx) error) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := lockAccount(ctx, tx); err != nil {
			return err
		}
		if err := change(tx); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM admin_sessions"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM login_waits"); err != nil {
			return err
		}
		return addAudit(ctx, tx, kindImportant, actorCLI, action, "", nil)
	})
	if err != nil {
		return fmt.Errorf("%s: %w", action, err)
	}
	return nil
}

// DeleteOldSessions removes sessions that have expired or gone idle.
func (s *Admin) DeleteOldSessions(ctx context.Context, now time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, "DELETE FROM admin_sessions WHERE expires_at <= $1 OR last_seen_at <= $2",
		now, now.Add(-s.limits.SessionIdle))
	if err != nil {
		return 0, fmt.Errorf("delete old sessions: %w", err)
	}
	return tag.RowsAffected(), nil
}

// DeleteOldWaits removes visitors whose block has ended or who haven't
// failed for the retention period.
func (s *Admin) DeleteOldWaits(ctx context.Context, now time.Time) (int64, error) {
	const q = `
		DELETE FROM login_waits
		WHERE (blocked AND wait_until <= $1) OR (NOT blocked AND last_failed_at <= $2)`
	tag, err := s.pool.Exec(ctx, q, now, now.Add(-s.limits.VisitorRetention))
	if err != nil {
		return 0, fmt.Errorf("delete old login waits: %w", err)
	}
	return tag.RowsAffected(), nil
}
