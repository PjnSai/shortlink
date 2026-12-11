package main

import (
	"context"
	"errors"
	"os"

	"github.com/PjnSai/shortlink/internal/config"
	"github.com/PjnSai/shortlink/internal/store"
)

func migrate(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: shortlink migrate up|down|status")
	}
	url, err := config.MigrateDatabaseURL()
	if err != nil {
		return err
	}
	return store.Migrate(ctx, url, args[0], os.Stdout)
}
