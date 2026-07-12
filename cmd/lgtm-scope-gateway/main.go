package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/zyno-io/lgtm-scope-gateway/internal/config"
	"github.com/zyno-io/lgtm-scope-gateway/internal/gateway"
	"github.com/zyno-io/lgtm-scope-gateway/internal/version"
)

func main() {
	configPath := flag.String("config.file", "config.yaml", "Path to the YAML configuration file.")
	showVersion := flag.Bool("version", false, "Print version information and exit.")
	flag.Parse()

	if *showVersion {
		fmt.Printf("lgtm-scope-gateway %s (commit=%s, date=%s)\n", version.Version, version.Commit, version.Date)
		return
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Error("configuration failed", "error", err)
		os.Exit(1)
	}
	handler, err := gateway.New(cfg, logger, nil, nil)
	if err != nil {
		logger.Error("gateway initialization failed", "error", err)
		os.Exit(1)
	}

	server := &http.Server{
		Addr:              cfg.Server.ListenAddress,
		Handler:           handler.Handler(),
		ReadHeaderTimeout: min(cfg.Server.RequestTimeout, 10*time.Second),
		ReadTimeout:       cfg.Server.RequestTimeout,
		WriteTimeout:      cfg.Server.RequestTimeout,
		IdleTimeout:       cfg.Server.RequestTimeout * 2,
		MaxHeaderBytes:    32 << 10,
	}

	shutdownSignal, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-shutdownSignal.Done()
		shutdownContext, cancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout)
		defer cancel()
		if err := server.Shutdown(shutdownContext); err != nil {
			logger.Error("graceful shutdown failed", "error", err)
		}
	}()

	logger.Info("gateway listening", "address", cfg.Server.ListenAddress, "version", version.Version)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("server failed", "error", err)
		os.Exit(1)
	}
	logger.Info("gateway stopped")
}
