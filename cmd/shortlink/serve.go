package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/PjnSai/shortlink/internal/config"
	"github.com/PjnSai/shortlink/internal/httpapi"
	"github.com/PjnSai/shortlink/internal/store"
)

func serve(ctx context.Context, logger *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	pool, err := store.Open(ctx, cfg.DatabaseURL, cfg.Limits.Database)
	if err != nil {
		return err
	}
	defer pool.Close()

	limits := cfg.Limits.Server
	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           httpapi.NewRouter(logger, pool, cfg.Limits.Database.ReadyCheckTimeout),
		ReadHeaderTimeout: limits.ReadHeaderTimeout,
		ReadTimeout:       limits.ReadTimeout,
		WriteTimeout:      limits.WriteTimeout,
		IdleTimeout:       limits.IdleTimeout,
		MaxHeaderBytes:    limits.MaxHeaderBytes,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("listening", "addr", cfg.HTTPAddr, "env", cfg.Env)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
	}

	logger.Info("shutting down")
	// The signal context is already cancelled, so shutdown gets a fresh one.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), limits.ShutdownTimeout)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}
