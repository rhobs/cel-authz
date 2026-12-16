package server

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cel-authz/internal/pkg/observability"
	"cel-authz/pkg/api"
	"go.opentelemetry.io/otel/trace/noop"
	"gopkg.in/yaml.v3"
)

const testConfigFile = "testdata/server.api.yaml"

func TestParseFlags(t *testing.T) {
	defaults, err := ParseFlags([]string{"-config-file=api.yaml"})
	if err != nil {
		t.Fatal(err)
	}
	if defaults.ConfigFile != "api.yaml" || defaults.GRPCAddr != ":9000" || defaults.HTTPAddr != ":8080" || defaults.LogLevel != slog.LevelInfo || defaults.Trace.ServiceName != "cel-authz" || defaults.Trace.Endpoint != "localhost:4317" || defaults.Trace.Insecure || defaults.Trace.SampleRatio != 1 {
		t.Fatalf("unexpected defaults: %+v", defaults)
	}
	config, err := ParseFlags([]string{"-config-file=policy.yaml", "-grpc-addr=127.0.0.1:9001", "-http-addr=127.0.0.1:8081", "-service-name=test", "-otlp-endpoint=collector:4317", "-otlp-insecure", "-otlp-timeout=2s", "-trace-sample-ratio=0.25", "-log-level=debug"})
	if err != nil {
		t.Fatal(err)
	}
	if config.Trace.Timeout != 2*time.Second || config.Trace.SampleRatio != 0.25 || !config.Trace.Insecure || config.LogLevel != slog.LevelDebug {
		t.Fatal("flag overrides were not applied")
	}
	for _, args := range [][]string{nil, {"-config-file="}, {"-config-file=p", "-otlp-timeout=0s"}, {"-config-file=p", "-trace-sample-ratio=NaN"}, {"-config-file=p", "-trace-sample-ratio=1.1"}, {"-config-file=p", "-otlp-endpoint="}, {"-config-file=p", "-log-level=verbose"}, {"-config-file=p", "extra"}} {
		if _, err := ParseFlags(args); err == nil {
			t.Fatalf("accepted invalid flags %v", args)
		}
	}
}
func TestPrepareAuthorizationRejectsInvalidFiles(t *testing.T) {
	valid, err := os.ReadFile(testConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string]string{
		"empty": "", "malformed": "tenants: [", "unknown": "unknown: true",
		"multiple documents": string(valid) + "\n---\ntenants: []\n",
		"duplicate key":      "tenants: []\ntenants: []\n",
		"invalid expression": strings.Replace(string(valid), "has(jwt.iss)", "has(unknown.iss)", 1),
		"invalid field":      strings.Replace(string(valid), "            match:", "            unexpected: true\n            match:", 1),
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "policy.yaml")
			if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := prepareAuthorization(path); err == nil || !strings.Contains(err.Error(), path) {
				t.Fatal("invalid config was not rejected with its path")
			}
		})
	}
	path := filepath.Join(t.TempDir(), "missing.yaml")
	if _, err := prepareAuthorization(path); err == nil {
		t.Fatal("accepted missing file")
	}
	if _, err := prepareAuthorization(testConfigFile); err != nil {
		t.Fatal(err)
	}
}
func TestInvalidPolicyFailsBeforeListening(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	contents, err := os.ReadFile(testConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	var config api.API
	if err := yaml.Unmarshal(contents, &config); err != nil {
		t.Fatal(err)
	}
	config.Tenants[0].Roles[0].Policies[0].Match = "42"
	contents, err = yaml.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatal(err)
	}
	err = Run(context.Background(), Config{ConfigFile: path, GRPCAddr: "invalid listen address", HTTPAddr: "invalid listen address"})
	if err == nil || !strings.Contains(err.Error(), "Boolean") {
		t.Fatalf("expected policy validation before listening: %v", err)
	}
}
func TestProbeResponses(t *testing.T) {
	authorization, err := prepareAuthorization(testConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	metrics, err := observability.NewMetrics()
	if err != nil {
		t.Fatal(err)
	}
	application := newApp(noop.NewTracerProvider(), metrics, authorization)
	probe := func(path string) int {
		recorder := httptest.NewRecorder()
		application.httpServer.Handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		return recorder.Code
	}
	if probe("/livez") != 200 || probe("/readyz") != 503 {
		t.Fatal("invalid initial health")
	}
	application.ready.Store(true)
	if probe("/readyz") != 200 {
		t.Fatal("not ready while serving")
	}
	application.ready.Store(false)
	if probe("/readyz") != 503 {
		t.Fatal("ready after stopping")
	}
}
