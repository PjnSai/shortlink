package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

const usage = `usage: shortlink <command>

commands:
  serve             run the HTTP server
  migrate up        apply all pending migrations
  migrate down      roll back the last migration
  migrate status    list migrations and whether they have run
  invite create     make an invite code [--uses N] [--days N] [--label TEXT]
  invite list       list invite codes and how much they've been used
  invite revoke ID  stop an invite code being used again
  invite clear-label ID
                    blank an invite's label
  invite-mode on    creating a link needs an invite code
  invite-mode off   anyone can create a link
  admin create      make the admin account
  admin reset-password
                    choose a new admin password and end the session
  admin reset-2fa   set up a new authenticator app and end the session`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	switch args[0] {
	case "serve":
		return serve(ctx, logger)
	case "migrate":
		return migrate(ctx, args[1:])
	case "invite", "invite-mode":
		return inviteCommands(ctx, args)
	case "admin":
		return adminCommands(ctx, args[1:])
	default:
		return fmt.Errorf("unknown command %q\n\n%s", args[0], usage)
	}
}
