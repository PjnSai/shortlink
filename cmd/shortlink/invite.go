package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/PjnSai/shortlink/internal/config"
	"github.com/PjnSai/shortlink/internal/invites"
	"github.com/PjnSai/shortlink/internal/store"
)

// maxLabelLength is the CHECK constraint on invite_codes.label.
const maxLabelLength = 100

type inviteStore interface {
	Create(ctx context.Context, n store.NewInvite) (store.Invite, error)
	List(ctx context.Context) ([]store.Invite, error)
	Revoke(ctx context.Context, id int64) error
	ClearLabel(ctx context.Context, id int64) error
}

type modeStore interface {
	SetInviteMode(ctx context.Context, on bool) error
}

func inviteCommands(ctx context.Context, args []string) error {
	cfg, err := config.LoadForCommands()
	if err != nil {
		return err
	}
	pool, err := store.Open(ctx, cfg.DatabaseURL, cfg.Limits.Database)
	if err != nil {
		return err
	}
	defer pool.Close()

	if args[0] == "invite-mode" {
		return setInviteMode(ctx, store.NewSettings(pool), cfg.Limits.Invites, args[1:], os.Stdout)
	}
	return invite(ctx, store.NewInvites(pool), cfg.Limits.Invites, args[1:], os.Stdout)
}

func setInviteMode(ctx context.Context, s modeStore, limits config.InviteLimits, args []string, out io.Writer) error {
	if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
		return errors.New("usage: shortlink invite-mode on|off")
	}
	if err := s.SetInviteMode(ctx, args[0] == "on"); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "invite mode is %s (a running server notices within %s)\n", args[0], limits.ModeCache)
	return nil
}

func invite(ctx context.Context, s inviteStore, limits config.InviteLimits, args []string, out io.Writer) error {
	const usage = "usage: shortlink invite create [--uses N] [--days N] [--label TEXT] | list | revoke ID | clear-label ID"
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch {
	case args[0] == "create":
		return createInvite(ctx, s, limits, args[1:], out)
	case args[0] == "list" && len(args) == 1:
		return listInvites(ctx, s, out)
	case (args[0] == "revoke" || args[0] == "clear-label") && len(args) == 2:
		id, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil {
			return errors.New("the invite is given by its id, shown by invite list")
		}
		if args[0] == "revoke" {
			if err := s.Revoke(ctx, id); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(out, "invite %d revoked\n", id)
			return nil
		}
		if err := s.ClearLabel(ctx, id); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(out, "label of invite %d blanked\n", id)
		return nil
	}
	return errors.New(usage)
}

func createInvite(ctx context.Context, s inviteStore, limits config.InviteLimits, args []string, out io.Writer) error {
	const day = 24 * time.Hour
	const maxDays = int(config.MaxInviteLife / day)

	flags := flag.NewFlagSet("invite create", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	uses := flags.Int("uses", limits.DefaultUses, "")
	days := flags.Int("days", 0, "")
	label := flags.String("label", "", "")
	if err := flags.Parse(args); err != nil {
		return err
	}
	expiresIn := limits.ExpireAfter
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "days" {
			expiresIn = time.Duration(*days) * day
		}
	})
	switch {
	case flags.NArg() > 0:
		return fmt.Errorf("unexpected %q (put quotes around a label with spaces)", flags.Arg(0))
	case *uses < 1 || *uses > 1_000_000:
		return errors.New("--uses must be from 1 to 1000000")
	case *days < 0 || *days > maxDays || expiresIn <= 0:
		return fmt.Errorf("--days must be from 1 to %d", maxDays)
	case utf8.RuneCountInString(*label) > maxLabelLength:
		return fmt.Errorf("--label can be at most %d characters", maxLabelLength)
	}

	code, hash, err := invites.NewCode()
	if err != nil {
		return err
	}
	made, err := s.Create(ctx, store.NewInvite{CodeHash: hash, Label: *label, MaxUses: *uses, ExpiresIn: expiresIn})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "%s\n\ninvite %d, %d uses, expires %s\nCopy the code now. Only a hash is stored, so it can't be shown again.\n",
		code, made.ID, made.MaxUses, made.ExpiresAt.UTC().Format("2006-01-02 15:04 UTC"))
	return nil
}

func listInvites(ctx context.Context, s inviteStore, out io.Writer) error {
	list, err := s.List(ctx)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		_, _ = fmt.Fprintln(out, "no invites yet")
		return nil
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "ID\tSTATE\tUSED\tEXPIRES\tLABEL")
	for _, i := range list {
		_, _ = fmt.Fprintf(w, "%d\t%s\t%d/%d\t%s\t%s\n",
			i.ID, i.State, i.Uses, i.MaxUses, i.ExpiresAt.UTC().Format(time.DateOnly), i.Label)
	}
	return w.Flush()
}
