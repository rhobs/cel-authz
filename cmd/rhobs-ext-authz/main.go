package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"go.opentelemetry.io/otel"

	"rhobs-ext-authz/internal/pkg/observability"
	"rhobs-ext-authz/internal/pkg/server"
)

func main() {
	slog.SetDefault(observability.NewLogger(os.Stderr, slog.LevelInfo))
	config, err := server.ParseFlags(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		slog.Error("invalid flags", "error", err)
		os.Exit(2)
	}
	slog.SetDefault(observability.NewLogger(os.Stderr, config.LogLevel))
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) {
		slog.Error("telemetry error", "error", err)
	}))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := server.Run(ctx, config); err != nil {
		slog.Error("authz server stopped", "error", err)
		os.Exit(1)
	}
}
