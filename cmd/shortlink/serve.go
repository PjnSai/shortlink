package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/PjnSai/shortlink/internal/cache"
	"github.com/PjnSai/shortlink/internal/clicks"
	"github.com/PjnSai/shortlink/internal/codegen"
	"github.com/PjnSai/shortlink/internal/config"
	"github.com/PjnSai/shortlink/internal/httpapi"
	"github.com/PjnSai/shortlink/internal/metrics"
	"github.com/PjnSai/shortlink/internal/store"
	"github.com/PjnSai/shortlink/internal/validate"
)

func serve(ctx context.Context, logger *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	codes, err := codegen.New(cfg.CodegenKey)
	if err != nil {
		return err
	}
	blocked, err := validate.LoadBlocklist(cfg.BlocklistFile)
	if err != nil {
		return err
	}
	urls, err := validate.New(cfg.Limits.Links.MaxURLLength, cfg.PublicHost, blocked)
	if err != nil {
		return err
	}
	bots, err := clicks.LoadPreviewBots(cfg.PreviewBotsFile)
	if err != nil {
		return err
	}

	pool, err := store.Open(ctx, cfg.DatabaseURL, cfg.Limits.Database)
	if err != nil {
		return err
	}
	defer pool.Close()

	production := cfg.Env == config.EnvProduction
	m := metrics.New()
	var metricsPage http.Handler
	if !production {
		metricsPage = m.Handler()
	}

	links := store.NewLinks(pool)
	links.OnLookup = m.DBLinkLookups.Inc
	var lookup httpapi.LinkLookup = links
	if cfg.CacheEnabled {
		rdb, err := cache.NewRedisClient(cfg.RedisURL)
		if err != nil {
			return err
		}
		defer func() { _ = rdb.Close() }()
		lookup = cache.New(links, rdb, cfg.Limits.Cache, logger, m)
	} else {
		logger.Warn("cache is off, every redirect reads the database")
	}

	counter, err := clicks.New(store.NewClicks(pool), cfg.Limits.Clicks, bots, logger, m)
	if err != nil {
		return err
	}
	// Its own context, so it keeps counting while the server drains, and a
	// deferred stop that runs before the pool is closed above.
	clicksCtx, stopClicks := context.WithCancel(context.Background())
	clicksDone := make(chan struct{})
	go func() {
		counter.Run(clicksCtx)
		close(clicksDone)
	}()
	defer func() {
		stopClicks()
		<-clicksDone
	}()

	limits := cfg.Limits.Server
	srv := &http.Server{
		Addr: cfg.HTTPAddr,
		Handler: httpapi.NewRouter(httpapi.Deps{
			Logger:         logger,
			DB:             pool,
			Links:          links,
			Lookup:         lookup,
			Clicks:         counter,
			Metrics:        metricsPage,
			Codes:          codes,
			URLs:           urls,
			BaseURL:        cfg.PublicBaseURL,
			Production:     production,
			ReadyTimeout:   cfg.Limits.Database.ReadyCheckTimeout,
			MaxBodyBytes:   cfg.Limits.HTTP.MaxBodyBytes,
			CreateAttempts: cfg.Limits.Links.CreateAttempts,
		}),
		ReadHeaderTimeout: limits.ReadHeaderTimeout,
		ReadTimeout:       limits.ReadTimeout,
		WriteTimeout:      limits.WriteTimeout,
		IdleTimeout:       limits.IdleTimeout,
		MaxHeaderBytes:    limits.MaxHeaderBytes,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("listening", "addr", cfg.HTTPAddr, "env", cfg.Env, "base_url", cfg.PublicBaseURL)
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
