package server

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	casbinv2 "github.com/casbin/casbin/v2"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc"
	"gopkg.in/yaml.v3"

	"rhobs-ext-authz/internal/pkg/authz"
	"rhobs-ext-authz/internal/pkg/casbin"
	"rhobs-ext-authz/internal/pkg/observability"
	"rhobs-ext-authz/pkg/api"
)

const shutdownTimeout = 5 * time.Second

type Config struct {
	APIConfigPath     string
	MaxHierarchyLevel int
	GRPCAddr          string
	HTTPAddr          string
	LogLevel          slog.Level
	Trace             observability.TraceConfig
}

func ParseFlags(args []string) (Config, error) {
	flags := flag.NewFlagSet("rhobs-ext-authz", flag.ContinueOnError)
	var config Config
	flags.StringVar(&config.APIConfigPath, "api-config", "", "path to authorization API YAML")
	flags.IntVar(&config.MaxHierarchyLevel, "max-hierarchy-level", casbin.DefaultMaxHierarchyLevel, "maximum membership links in a policy chain")
	flags.StringVar(&config.GRPCAddr, "grpc-addr", ":9000", "gRPC authorization listen address")
	flags.StringVar(&config.HTTPAddr, "http-addr", ":8080", "HTTP probes and metrics listen address")
	flags.TextVar(&config.LogLevel, "log-level", slog.LevelInfo, "minimum log level: debug, info, warn, error")
	flags.StringVar(&config.Trace.ServiceName, "service-name", "rhobs-ext-authz", "trace service name")
	flags.StringVar(&config.Trace.Endpoint, "otlp-endpoint", "localhost:4317", "OTLP gRPC collector address")
	flags.BoolVar(&config.Trace.Insecure, "otlp-insecure", false, "use plaintext for the OTLP connection")
	flags.DurationVar(&config.Trace.Timeout, "otlp-timeout", 5*time.Second, "OTLP export timeout")
	flags.Float64Var(&config.Trace.SampleRatio, "trace-sample-ratio", 1, "root trace sample ratio (0 to 1)")
	flags.BoolVar(&config.Trace.IncludeSubjects, "trace-include-subjects", false, "include subject identifiers in authorization spans")
	if err := flags.Parse(args); err != nil {
		return Config{}, err
	}
	if len(flags.Args()) != 0 {
		return Config{}, fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}
	if strings.TrimSpace(config.APIConfigPath) == "" {
		return Config{}, errors.New("API config path must not be empty")
	}
	if config.MaxHierarchyLevel <= 0 {
		return Config{}, errors.New("max-hierarchy-level must be positive")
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

type authorizationConfig struct {
	api      api.API
	enforcer *casbinv2.Enforcer
}

func Run(ctx context.Context, config Config) error {
	slog.InfoContext(ctx, "starting authz server", "api_config", config.APIConfigPath,
		"log_level", config.LogLevel.String())
	authorization, err := prepareAuthorization(config.APIConfigPath, config.MaxHierarchyLevel)
	if err != nil {
		return err
	}
	grants := 0
	for _, tenant := range authorization.api.Tenants {
		grants += len(tenant.Grants)
	}
	slog.InfoContext(ctx, "authorization policy loaded",
		"role_mappings", len(authorization.api.RoleMappings), "groups", len(authorization.api.Groups),
		"tenants", len(authorization.api.Tenants), "grants", grants,
		"max_hierarchy_level", config.MaxHierarchyLevel)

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

	return serve(ctx, grpcListener, httpListener, config.Trace, authorization)
}

func prepareAuthorization(path string, maxHierarchyLevel int) (authorizationConfig, error) {
	if strings.TrimSpace(path) == "" {
		return authorizationConfig{}, errors.New("API config path must not be empty")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return authorizationConfig{}, fmt.Errorf("read API config %q: %w", path, err)
	}
	decoder := yaml.NewDecoder(bytes.NewReader(contents))
	decoder.KnownFields(true)
	var config api.API
	if err := decoder.Decode(&config); err != nil {
		if errors.Is(err, io.EOF) {
			return authorizationConfig{}, fmt.Errorf("API config %q is empty", path)
		}
		return authorizationConfig{}, fmt.Errorf("decode API config %q: %w", path, err)
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err == nil {
		return authorizationConfig{}, fmt.Errorf("API config %q has multiple YAML documents", path)
	} else if !errors.Is(err, io.EOF) {
		return authorizationConfig{}, fmt.Errorf("decode API config %q: %w", path, err)
	}
	modelConf, policyCSV, err := casbin.Compile(config)
	if err != nil {
		return authorizationConfig{}, fmt.Errorf("compile API config %q: %w", path, err)
	}
	enforcer, err := casbin.NewEnforcer(modelConf, policyCSV, maxHierarchyLevel)
	if err != nil {
		return authorizationConfig{}, fmt.Errorf("load Casbin policy from API config %q: %w", path, err)
	}
	return authorizationConfig{api: config, enforcer: enforcer}, nil
}

func serve(ctx context.Context, grpcListener, httpListener net.Listener, traceConfig observability.TraceConfig, authorization authorizationConfig) error {
	provider, err := observability.NewTraceProvider(ctx, traceConfig)
	if err != nil {
		return err
	}
	slog.DebugContext(ctx, "tracing configured", "service", traceConfig.ServiceName,
		"sample_ratio", traceConfig.SampleRatio, "include_subjects", traceConfig.IncludeSubjects)

	application := newApp(provider, observability.NewMetrics(), authorization, traceConfig.IncludeSubjects)
	serveErr := application.serve(ctx, grpcListener, httpListener)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := provider.Shutdown(shutdownCtx); err != nil {
		slog.WarnContext(shutdownCtx, "could not flush traces", "error", err)
	}
	if serveErr == nil {
		slog.InfoContext(shutdownCtx, "authz server stopped")
	}
	return serveErr
}

func newApp(provider trace.TracerProvider, metrics *observability.Metrics, authorization authorizationConfig, traceIncludeSubjects bool) *app {
	application := &app{grpcServer: grpc.NewServer()}
	authv3.RegisterAuthorizationServer(application.grpcServer,
		authz.NewService(authorization.api, authorization.enforcer, provider.Tracer("rhobs-ext-authz/authz"), metrics, traceIncludeSubjects),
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
		ErrorLog:          slog.NewLogLogger(slog.Default().Handler(), slog.LevelError),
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
	slog.InfoContext(ctx, "authz server listening", "grpc", grpcListener.Addr(), "http", httpListener.Addr())

	var first *serveResult
	select {
	case <-ctx.Done():
	case result := <-results:
		first = &result
	}
	a.ready.Store(false)
	if first == nil {
		slog.InfoContext(ctx, "stopping authz server", "reason", "shutdown_requested")
	} else {
		slog.InfoContext(ctx, "stopping authz server", "reason", "listener_stopped", "component", first.component)
	}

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
		slog.WarnContext(shutdownCtx, "forcing gRPC shutdown", "timeout", shutdownTimeout)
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
