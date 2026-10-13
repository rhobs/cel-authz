package server

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc"

	"rhobs-authz-new/internal/pkg/authz"
	"rhobs-authz-new/internal/pkg/observability"
)

const shutdownTimeout = 5 * time.Second

type Config struct {
	GRPCAddr string
	HTTPAddr string
	Trace    observability.TraceConfig
}

func ParseFlags(args []string) (Config, error) {
	flags := flag.NewFlagSet("rhobs-authz", flag.ContinueOnError)
	var config Config
	flags.StringVar(&config.GRPCAddr, "grpc-addr", ":9000", "gRPC authorization listen address")
	flags.StringVar(&config.HTTPAddr, "http-addr", ":8080", "HTTP probes and metrics listen address")
	flags.StringVar(&config.Trace.ServiceName, "service-name", "rhobs-authz", "trace service name")
	flags.StringVar(&config.Trace.Endpoint, "otlp-endpoint", "localhost:4317", "OTLP gRPC collector address")
	flags.BoolVar(&config.Trace.Insecure, "otlp-insecure", false, "use plaintext for the OTLP connection")
	flags.DurationVar(&config.Trace.Timeout, "otlp-timeout", 5*time.Second, "OTLP export timeout")
	flags.Float64Var(&config.Trace.SampleRatio, "trace-sample-ratio", 1, "root trace sample ratio (0 to 1)")
	if err := flags.Parse(args); err != nil {
		return Config{}, err
	}
	if len(flags.Args()) != 0 {
		return Config{}, fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}
	if strings.TrimSpace(config.GRPCAddr) == "" || strings.TrimSpace(config.HTTPAddr) == "" {
		return Config{}, errors.New("listen addresses must not be empty")
	}
	if strings.TrimSpace(config.Trace.ServiceName) == "" || strings.TrimSpace(config.Trace.Endpoint) == "" {
		return Config{}, errors.New("trace service name and OTLP endpoint must not be empty")
	}
	if config.Trace.Timeout <= 0 {
		return Config{}, errors.New("OTLP timeout must be positive")
	}
	if math.IsNaN(config.Trace.SampleRatio) || config.Trace.SampleRatio < 0 || config.Trace.SampleRatio > 1 {
		return Config{}, errors.New("trace sample ratio must be between 0 and 1")
	}
	return config, nil
}

type app struct {
	grpcServer *grpc.Server
	httpServer *http.Server
	ready      atomic.Bool
}

type serveResult struct {
	component string
	err       error
}

func Run(ctx context.Context, config Config) error {
	grpcListener, err := net.Listen("tcp", config.GRPCAddr)
	if err != nil {
		return fmt.Errorf("listen for gRPC checks: %w", err)
	}
	defer func() { _ = grpcListener.Close() }()

	httpListener, err := net.Listen("tcp", config.HTTPAddr)
	if err != nil {
		return fmt.Errorf("listen for HTTP probes and metrics: %w", err)
	}
	defer func() { _ = httpListener.Close() }()

	return serve(ctx, grpcListener, httpListener, config.Trace)
}

func serve(ctx context.Context, grpcListener, httpListener net.Listener, traceConfig observability.TraceConfig) error {
	provider, err := observability.NewTraceProvider(ctx, traceConfig)
	if err != nil {
		return err
	}

	application := newApp(provider, observability.NewMetrics())
	serveErr := application.serve(ctx, grpcListener, httpListener)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := provider.Shutdown(shutdownCtx); err != nil {
		slog.Warn("flush traces", "error", err)
	}
	return serveErr
}

func newApp(provider trace.TracerProvider, metrics *observability.Metrics) *app {
	application := &app{grpcServer: grpc.NewServer()}
	authv3.RegisterAuthorizationServer(application.grpcServer,
		authz.NewService(provider.Tracer("rhobs-authz/authz"), observability.Propagators(), metrics),
	)

	mux := http.NewServeMux()
	mux.Handle("GET /metrics", metrics.Handler())
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /readyz", application.readiness)
	application.httpServer = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	return application
}

func (a *app) readiness(w http.ResponseWriter, _ *http.Request) {
	if !a.ready.Load() {
		http.Error(w, "not ready", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (a *app) serve(ctx context.Context, grpcListener, httpListener net.Listener) error {
	results := make(chan serveResult, 2)
	go func() {
		results <- serveResult{component: "gRPC", err: a.grpcServer.Serve(grpcListener)}
	}()
	go func() {
		results <- serveResult{component: "HTTP", err: a.httpServer.Serve(httpListener)}
	}()
	a.ready.Store(true)
	slog.Info("authz server listening", "grpc", grpcListener.Addr(), "http", httpListener.Addr())

	var first *serveResult
	select {
	case <-ctx.Done():
	case result := <-results:
		first = &result
	}
	a.ready.Store(false)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	grpcStopped := make(chan struct{})
	go func() {
		a.grpcServer.GracefulStop()
		close(grpcStopped)
	}()
	httpStopped := make(chan error, 1)
	go func() {
		httpStopped <- a.httpServer.Shutdown(shutdownCtx)
	}()
	select {
	case <-grpcStopped:
	case <-shutdownCtx.Done():
		a.grpcServer.Stop()
		<-grpcStopped
	}
	httpErr := <-httpStopped
	if httpErr != nil {
		_ = a.httpServer.Close()
	}

	var serveErr error
	remaining := 2
	if first != nil {
		serveErr = unexpectedServeResult(*first)
		remaining--
	}
	for range remaining {
		result := <-results
		serveErr = errors.Join(serveErr, unexpectedServeError(result))
	}
	if httpErr != nil {
		serveErr = errors.Join(serveErr, fmt.Errorf("shut down HTTP server: %w", httpErr))
	}
	return serveErr
}

func unexpectedServeResult(result serveResult) error {
	if result.err == nil {
		return fmt.Errorf("%s server stopped unexpectedly", result.component)
	}
	return fmt.Errorf("%s server stopped: %w", result.component, result.err)
}

func unexpectedServeError(result serveResult) error {
	if result.err == nil || errors.Is(result.err, grpc.ErrServerStopped) || errors.Is(result.err, http.ErrServerClosed) {
		return nil
	}
	return fmt.Errorf("%s server stopped: %w", result.component, result.err)
}
