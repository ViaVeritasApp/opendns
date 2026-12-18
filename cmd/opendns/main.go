package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ViaVeritasApp/gokit/logx"
	"github.com/miekg/dns"
	"golang.org/x/sync/errgroup"

	"github.com/viaveritas/opendns/internal/adminsrv"
	"github.com/viaveritas/opendns/internal/config"
	"github.com/viaveritas/opendns/internal/dnssrv"
	"github.com/viaveritas/opendns/internal/txtstore"
)

func main() {
	// JSON on stdout, and the same records posted to the log intake (LOKI_URL) under service=opendns.
	level, err := logx.ParseLevel(envOr("LOG_LEVEL", "info"))
	if err != nil {
		level = slog.LevelInfo
	}
	logger := logx.New(logx.Options{
		Service:     "opendns",
		Environment: os.Getenv("ENVIRONMENT"),
		Pod:         envOr("K8S_POD", hostname()),
		Level:       level,
		IntakeURL:   os.Getenv("LOKI_URL"),
	})
	log := logger.Logger
	slog.SetDefault(log)
	exit := func(code int) {
		ctx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		_ = logger.Close(ctx)
		os.Exit(code)
	}

	cfg, err := config.Load()
	if err != nil {
		log.Error("config load failed", "err", err)
		exit(2)
	}
	log.Info("starting opendns",
		"zone", cfg.Zone,
		"ns", cfg.NS,
		"dns_bind", cfg.DNSBind,
		"admin_bind", cfg.AdminBind,
		"admin_auth", cfg.AdminToken != "",
		"txt_store", storeKind(cfg.RedisAddr),
	)
	if cfg.AdminToken == "" {
		log.Warn("OPENDNS_ADMIN_TOKEN is unset — admin API is unauthenticated; keep it on a private interface")
	}
	if cfg.RedisAddr != "" && cfg.RedisPassword == "" {
		log.Warn("OPENDNS_REDIS_INSECURE is set: Redis has no password, so anyone who reaches it can change the challenges served")
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	// TXT store: Redis (shared across instances) when configured, else in-memory.
	var store txtstore.Store
	var closeStore func()
	if cfg.RedisAddr != "" {
		rs := txtstore.NewRedis(txtstore.RedisConfig{
			Addr:      cfg.RedisAddr,
			Password:  cfg.RedisPassword,
			DB:        cfg.RedisDB,
			KeyPrefix: cfg.RedisKeyPrefix,
		})
		if err := rs.Ping(); err != nil {
			// Non-fatal: keep serving A/AAAA/SOA; TXT recovers when Redis reconnects.
			log.Warn("redis unreachable at startup; TXT records unavailable until it recovers", "addr", cfg.RedisAddr, "err", err)
		} else {
			log.Info("txt store: redis", "addr", cfg.RedisAddr)
		}
		store = rs
		closeStore = func() { _ = rs.Close() }
	} else {
		ms := txtstore.NewMem()
		stopGC := make(chan struct{})
		go ms.RunGC(stopGC, 30*time.Second)
		closeStore = func() { close(stopGC) }
		store = ms
		log.Info("txt store: in-memory (single instance; set OPENDNS_REDIS_ADDR to share across instances)")
	}
	defer closeStore()

	handler := dnssrv.New(cfg, store)

	tcpListener, err := net.Listen("tcp", cfg.DNSBind)
	if err != nil {
		log.Error("dns tcp listen failed", "addr", cfg.DNSBind, "err", err)
		exit(1)
	}

	udp := &dns.Server{Addr: cfg.DNSBind, Net: "udp", Handler: handler}
	tcp := dnssrv.NewTCPServer(tcpListener, handler)
	admin := &http.Server{
		Addr:              cfg.AdminBind,
		Handler:           adminsrv.Handler(store, cfg.AdminToken, cfg.AdminBind),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	g, gctx := errgroup.WithContext(ctx)

	g.Go(func() error {
		log.Info("dns udp listening", "addr", cfg.DNSBind)
		if err := udp.ListenAndServe(); err != nil {
			return err
		}
		return nil
	})
	g.Go(func() error {
		log.Info("dns tcp listening", "addr", cfg.DNSBind)
		if err := tcp.ActivateAndServe(); err != nil {
			return err
		}
		return nil
	})
	g.Go(func() error {
		log.Info("admin http listening", "addr", cfg.AdminBind)
		if err := admin.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	})

	// Shut down on either a signal or any listener failure.
	g.Go(func() error {
		<-gctx.Done()
		shutCtx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		// Stop admin first for a clean client shutdown, then DNS listeners.
		_ = admin.Shutdown(shutCtx)
		_ = udp.ShutdownContext(shutCtx)
		_ = tcp.ShutdownContext(shutCtx)
		return nil
	})

	if err := g.Wait(); err != nil && !errors.Is(err, context.Canceled) {
		log.Error("server exited with error", "err", err)
		exit(1)
	}
	log.Info("shutdown complete")
	exit(0)
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func hostname() string {
	h, _ := os.Hostname()
	return h
}

func storeKind(redisAddr string) string {
	if redisAddr != "" {
		return "redis"
	}
	return "memory"
}
