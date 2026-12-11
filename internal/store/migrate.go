package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" driver for database/sql
	"github.com/pressly/goose/v3"

	"github.com/PjnSai/shortlink/migrations"
)

// Migrate runs a goose command against the database. It should be given the
// migrator role's URL, since the app role isn't allowed to change the schema.
func Migrate(ctx context.Context, databaseURL, command string, out io.Writer) error {
	db, err := sql.Open("pgx", databaseURL)
	if err != nil {
		return errors.New("MIGRATE_DATABASE_URL could not be parsed")
	}
	defer func() { _ = db.Close() }()

	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS)
	if err != nil {
		return fmt.Errorf("loading migrations: %w", err)
	}

	switch command {
	case "up":
		results, err := provider.Up(ctx)
		for _, r := range results {
			_, _ = fmt.Fprintf(out, "applied %s (%s)\n", r.Source.Path, r.Duration.Round(time.Millisecond))
		}
		if err == nil && len(results) == 0 {
			_, _ = fmt.Fprintln(out, "nothing to apply")
		}
		return err

	case "down":
		r, err := provider.Down(ctx)
		if r != nil && err == nil {
			_, _ = fmt.Fprintf(out, "rolled back %s\n", r.Source.Path)
		}
		return err

	case "status":
		statuses, err := provider.Status(ctx)
		if err != nil {
			return err
		}
		for _, s := range statuses {
			state := "pending"
			if s.State == goose.StateApplied {
				state = "applied " + s.AppliedAt.Format(time.RFC3339)
			}
			_, _ = fmt.Fprintf(out, "%-32s %s\n", s.Source.Path, state)
		}
		return nil

	default:
		return fmt.Errorf("unknown migrate command %q (want up, down or status)", command)
	}
}
