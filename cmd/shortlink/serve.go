package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/PjnSai/shortlink/internal/auth"
	"github.com/PjnSai/shortlink/internal/cache"
	"github.com/PjnSai/shortlink/internal/cleanup"
	"github.com/PjnSai/shortlink/internal/clicks"
	"github.com/PjnSai/shortlink/internal/codegen"
	"github.com/PjnSai/shortlink/internal/config"
	"github.com/PjnSai/shortlink/internal/httpapi"
	"github.com/PjnSai/shortlink/internal/invites"
	"github.com/PjnSai/shortlink/internal/limits"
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

	adminKeys, err := auth.NewKeys(cfg.AdminKey)
	if err != nil {
		return err
	}
	noAccountHash, err := auth.HashPassword("", cfg.Limits.Admin)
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
	var deleter httpapi.LinkDeleter = links
	var changer httpapi.LinkChanger
	if cfg.CacheEnabled {
		rdb, err := cache.NewRedisClient(cfg.RedisURL, cfg.Limits.Cache)
		if err != nil {
			return err
		}
		defer func() { _ = rdb.Close() }()
		c := cache.New(links, rdb, cfg.Limits.Cache, logger, m)
		lookup, deleter, changer = c, c, c
		// Runs before Redis is closed above.
		defer func() {
			closeCtx, cancel := context.WithTimeout(context.Background(), cfg.Limits.Server.ShutdownTimeout)
			defer cancel()
			if err := c.Close(closeCtx); err != nil {
				logger.Error("stopping the cache", "err", err)
			}
		}()
		recentCtx, stopRecent := context.WithCancel(context.Background())
		recentDone := make(chan struct{})
		go func() {
			c.ClearRecent(recentCtx, links.RecentlyStopped)
			close(recentDone)
		}()
		defer func() {
			stopRecent()
			<-recentDone
		}()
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

	admin := store.NewAdmin(pool, cfg.Limits.Admin)
	stores := cleanupStores{links, store.NewInvites(pool), admin}
	// Stopped by a deferred call too, so a run in progress ends before the
	// pool is closed.
	cleanupCtx, stopCleanup := context.WithCancel(context.Background())
	cleanupDone := make(chan struct{})
	go func() {
		cleanup.New(stores, cfg.Limits.Cleanup, logger, m).Run(cleanupCtx)
		close(cleanupDone)
	}()
	defer func() {
		stopCleanup()
		<-cleanupDone
	}()

	settings := store.NewSettings(pool)
	keys := codegen.NewKeyCheck(codes, settings, links, cfg.Limits.Links.KeyCheckTimeout)
	issued := codegen.NewIssued(codes, cfg.Limits.Links.NeverIssuedMargin)
	issuedCtx, stopIssued := context.WithCancel(context.Background())
	issuedDone := make(chan struct{})
	go func() {
		startIssuedCheck(issuedCtx, keys, links, issued, cfg.Limits.Links.NeverIssuedRetry, logger)
		close(issuedDone)
	}()
	defer func() {
		stopIssued()
		<-issuedDone
	}()

	// Invite-only unless told otherwise in production, open locally.
	inviteMode := invites.NewMode(settings, production, cfg.Limits.Invites.ModeCache, cfg.Limits.Invites.ModeTimeout)

	rl := cfg.Limits.Rate
	server := cfg.Limits.Server
	srv := &http.Server{
		Addr: cfg.HTTPAddr,
		Handler: httpapi.NewRouter(httpapi.Deps{
			Logger:         logger,
			DB:             pool,
			Links:          links,
			Lookup:         lookup,
			Deleter:        deleter,
			Invites:        inviteMode,
			Paused:         settings,
			Key:            keys,
			KeyWait:        cfg.Limits.Links.KeyCheckWait,
			CreateTimeout:  cfg.Limits.Links.CreateTimeout,
			Issued:         issued,
			Clicks:         counter,
			Metrics:        metricsPage,
			Counters:       m,
			TrustProxyHops: cfg.TrustProxyHops,
			CreateLimit:    limits.NewLimiter(rl.Create.Burst, rl.Create.Every, rl.IdleAfter, rl.MaxClients),
			RedirectLimit:  limits.NewLimiter(rl.Redirect.Burst, rl.Redirect.Every, rl.IdleAfter, rl.MaxClients),
			ManageLimit:    limits.NewLimiter(rl.Manage.Burst, rl.Manage.Every, rl.IdleAfter, rl.MaxClients),
			Admin: httpapi.AdminDeps{
				Store:             admin,
				Keys:              adminKeys,
				Limit:             limits.NewLimiter(rl.Admin.Burst, rl.Admin.Every, rl.IdleAfter, rl.MaxClients),
				NoAccountHash:     noAccountHash,
				MaxPasswordChecks: cfg.Limits.Admin.MaxPasswordChecks,
				SaveTimeout:       cfg.Limits.Admin.SaveTimeout,
				Links:             links,
				Invites:           store.NewAdminInvites(pool),
				Switches:          store.NewAdminSettings(pool),
				Cache:             changer,
				InviteUses:        cfg.Limits.Invites.DefaultUses,
				InviteLife:        cfg.Limits.Invites.ExpireAfter,
				ReferrerCap:       int64(cfg.Limits.Clicks.NewReferrersPerDay),
				ListPageSize:      cfg.Limits.Admin.ListPageSize,
			},
			DisabledRetention:    cfg.Limits.Cleanup.DisabledRetention,
			IdempotencyRetention: cfg.Limits.Cleanup.IdempotencyRetention,
			StatsDays:            cfg.Limits.Manage.StatsDays,
			TopReferrers:         cfg.Limits.Manage.TopReferrers,
			CreatorKey:           cfg.IPHashKey,
			Caps: httpapi.LinkCaps{
				Daily:       cfg.Limits.Links.DailyCap,
				Stored:      cfg.Limits.Links.StoredCap,
				ExpireAfter: cfg.Limits.Links.ExpireAfter,
			},
			Codes:          codes,
			URLs:           urls,
			BaseURL:        cfg.PublicBaseURL,
			Production:     production,
			ReadyTimeout:   cfg.Limits.Database.ReadyCheckTimeout,
			MaxBodyBytes:   cfg.Limits.HTTP.MaxBodyBytes,
			CreateAttempts: cfg.Limits.Links.CreateAttempts,
		}),
		ReadHeaderTimeout: server.ReadHeaderTimeout,
		ReadTimeout:       server.ReadTimeout,
		WriteTimeout:      server.WriteTimeout,
		IdleTimeout:       server.IdleTimeout,
		MaxHeaderBytes:    server.MaxHeaderBytes,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("listening", "addr", cfg.HTTPAddr, "env", cfg.Env, "base_url", cfg.PublicBaseURL,
			"trust_proxy_hops", cfg.TrustProxyHops)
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
	shutdownCtx, cancel := context.WithTimeout(context.Background(), server.ShutdownTimeout)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}

// cleanupStores puts the stores the cleanup job uses together.
type cleanupStores struct {
	*store.Links
	*store.Invites
	*store.Admin
}

type keyChecker interface {
	Confirm(ctx context.Context) error
	Mixed() bool
}

type idSource interface {
	HighestID(ctx context.Context) (int64, error)
}

// startIssuedCheck confirms the key and then switches on the never-issued
// check. Until then, and if any stored link was made with another key, every
// code is looked up, so old links keep working.
func startIssuedCheck(ctx context.Context, keys keyChecker, ids idSource, issued *codegen.Issued, retry time.Duration, logger *slog.Logger) {
	for {
		err := keys.Confirm(ctx)
		if errors.Is(err, codegen.ErrKeyMismatch) {
			logger.Error("CODEGEN_KEY is not the key existing links were made with, so no new links can be made: put the right key back and restart")
			return
		}
		if err == nil && keys.Mixed() {
			logger.Warn("some older links were made with another CODEGEN_KEY, so codes that were never given out are looked up too")
			return
		}
		var highest int64
		if err == nil {
			highest, err = ids.HighestID(ctx)
		}
		if err == nil {
			issued.Start(highest)
			return
		}
		if ctx.Err() != nil {
			return
		}
		logger.Warn("key and never-issued checks not finished yet", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(retry):
		}
	}
}
