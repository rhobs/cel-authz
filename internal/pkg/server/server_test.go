package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/trace/noop"
	"gopkg.in/yaml.v3"

	"rhobs-ext-authz/internal/pkg/casbin"
	"rhobs-ext-authz/internal/pkg/observability"
	"rhobs-ext-authz/pkg/api"
)

const testAPIConfigPath = "testdata/server.api.yaml"

func TestParseFlags(t *testing.T) {
	defaults, err := ParseFlags([]string{"-api-config=api.yaml"})
	if err != nil {
		t.Fatalf("ParseFlags() error = %v", err)
	}
	if defaults.APIConfigPath != "api.yaml" || defaults.GRPCAddr != ":9000" || defaults.HTTPAddr != ":8080" || defaults.LogLevel != slog.LevelInfo || defaults.Trace.ServiceName != "rhobs-ext-authz" || defaults.Trace.Endpoint != "localhost:4317" || defaults.Trace.Insecure || defaults.Trace.SampleRatio != 1 {
		t.Fatalf("default config = %+v", defaults)
	}
	if defaults.MaxHierarchyLevel != 10 {
		t.Fatalf("default max hierarchy level = %d, want 10", defaults.MaxHierarchyLevel)
	}
	if defaults.Trace.IncludeSubjects {
		t.Fatal("trace subjects must be disabled by default")
	}

	config, err := ParseFlags([]string{
		"-api-config=overridden.yaml",
		"-max-hierarchy-level=20",
		"-grpc-addr=127.0.0.1:9001",
		"-http-addr=127.0.0.1:8081",
		"-service-name=authz-test",
		"-otlp-endpoint=collector:4317",
		"-otlp-insecure",
		"-otlp-timeout=2s",
		"-trace-sample-ratio=0.25",
		"-trace-include-subjects",
	})
	if err != nil {
		t.Fatalf("ParseFlags(overrides) error = %v", err)
	}
	if config.APIConfigPath != "overridden.yaml" || config.GRPCAddr != "127.0.0.1:9001" || config.HTTPAddr != "127.0.0.1:8081" || config.Trace.ServiceName != "authz-test" || config.Trace.Endpoint != "collector:4317" || !config.Trace.Insecure || config.Trace.Timeout != 2*time.Second || config.Trace.SampleRatio != 0.25 {
		t.Fatalf("override config = %+v", config)
	}
	if config.MaxHierarchyLevel != 20 {
		t.Fatalf("override max hierarchy level = %d, want 20", config.MaxHierarchyLevel)
	}
	if !config.Trace.IncludeSubjects {
		t.Fatal("trace-include-subjects did not enable subject identifiers")
	}
}

func TestParseFlagsRejectsInvalidHierarchyLimit(t *testing.T) {
	for _, limit := range []string{"0", "-1", "invalid"} {
		_, err := ParseFlags([]string{"-api-config=api.yaml", "-max-hierarchy-level=" + limit})
		if err == nil || !strings.Contains(err.Error(), "max-hierarchy-level") {
			t.Errorf("ParseFlags(limit=%q) error = %v, want hierarchy limit error", limit, err)
		}
	}
}

func TestRunHierarchyLimitBeforeListening(t *testing.T) {
	contents, err := os.ReadFile(testAPIConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	var policy api.API
	if err := yaml.Unmarshal(contents, &policy); err != nil {
		t.Fatal(err)
	}
	subject := policy.Tenants[0].Grants[0].Subject
	previous := subject
	for i := range 10 {
		name := fmt.Sprintf("group-%d", i)
		policy.Groups = append(policy.Groups, api.Group{Name: name, Namespace: "local", Members: []api.SubjectRef{previous}})
		previous = api.SubjectRef{Kind: api.SubjectKindGroup, Namespace: "local", ID: name}
	}
	policy.Tenants[0].Grants[0].Subject = previous
	contents, err = yaml.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "api.yaml")
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		args []string
		want string
	}{
		{name: "default rejects deep policy", want: "exceeds max-hierarchy-level 10"},
		{name: "override allows deep policy", args: []string{"-max-hierarchy-level=11"}, want: "listen for gRPC checks"},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := append([]string{"-api-config=" + path, "-grpc-addr=invalid listen address", "-http-addr=invalid listen address"}, test.args...)
			config, err := ParseFlags(args)
			if err != nil {
				t.Fatal(err)
			}
			if err := Run(context.Background(), config); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Run() error = %v, want %q", err, test.want)
			}
			if len(test.args) == 0 {
				return
			}
			authorization, err := prepareAuthorization(path, config.MaxHierarchyLevel)
			if err != nil {
				t.Fatal(err)
			}
			allowed, err := authorization.enforcer.Enforce(casbin.SubjectKey(subject), "prod-west", casbin.RoleKey("metrics:read"))
			if err != nil || !allowed {
				t.Errorf("Enforce() = %t, %v; want allow with increased limit", allowed, err)
			}
		})
	}
}

func TestParseFlagsLogLevel(t *testing.T) {
	for _, test := range []struct {
		input string
		want  slog.Level
	}{
		{input: "debug", want: slog.LevelDebug},
		{input: "INFO", want: slog.LevelInfo},
		{input: "warn", want: slog.LevelWarn},
		{input: "error", want: slog.LevelError},
	} {
		t.Run(test.input, func(t *testing.T) {
			config, err := ParseFlags([]string{"-api-config=api.yaml", "-log-level=" + test.input})
			if err != nil {
				t.Fatal(err)
			}
			if config.LogLevel != test.want {
				t.Errorf("log level = %v, want %v", config.LogLevel, test.want)
			}
		})
	}
	for _, level := range []string{"", "verbose", "trace"} {
		if _, err := ParseFlags([]string{"-api-config=api.yaml", "-log-level=" + level}); err == nil {
			t.Errorf("accepted invalid log level %q", level)
		}
	}
}

func TestParseFlagsRequiresAPIConfig(t *testing.T) {
	for _, args := range [][]string{nil, {"-api-config="}, {"-api-config= "}} {
		if _, err := ParseFlags(args); err == nil || !strings.Contains(err.Error(), "API config path") {
			t.Errorf("ParseFlags(%v) error = %v, want API config path error", args, err)
		}
	}
}

func TestParseFlagsRejectsInvalidTraceSettings(t *testing.T) {
	for _, args := range [][]string{
		{"-api-config=api.yaml", "-otlp-endpoint="},
		{"-api-config=api.yaml", "-otlp-timeout=0s"},
		{"-api-config=api.yaml", "-trace-sample-ratio=-0.1"},
		{"-api-config=api.yaml", "-trace-sample-ratio=1.1"},
	} {
		if _, err := ParseFlags(args); err == nil {
			t.Errorf("ParseFlags(%v) returned no error", args)
		}
	}
}

func TestPrepareAuthorizationLoadsCompiledPolicy(t *testing.T) {
	authorization, err := prepareAuthorization(testAPIConfigPath, casbin.DefaultMaxHierarchyLevel)
	if err != nil {
		t.Fatalf("prepare authorization: %v", err)
	}
	subject := casbin.SubjectKey(api.SubjectRef{Source: "primary", Kind: api.SubjectKindPrincipal, Namespace: "organization", ID: "org-acme"})
	for _, test := range []struct {
		tenant string
		want   bool
	}{
		{tenant: "prod-west", want: true},
		{tenant: "ungranted", want: false},
	} {
		got, err := authorization.enforcer.Enforce(subject, test.tenant, casbin.RoleKey("metrics:read"))
		if err != nil {
			t.Fatalf("enforce for tenant %q: %v", test.tenant, err)
		}
		if got != test.want {
			t.Errorf("enforce for tenant %q = %t, want %t", test.tenant, got, test.want)
		}
	}
}

func TestPrepareAuthorizationRejectsInvalidFiles(t *testing.T) {
	valid, err := os.ReadFile(testAPIConfigPath)
	if err != nil {
		t.Fatalf("read server test API: %v", err)
	}
	tests := []struct {
		name     string
		contents []byte
		want     string
	}{
		{name: "empty", want: "is empty"},
		{name: "malformed YAML", contents: []byte("data_sources: [\n"), want: "decode API config"},
		{name: "unknown field", contents: []byte("unknown: true\n"), want: "field unknown not found"},
		{name: "top-level grants", contents: append(append([]byte(nil), valid...), []byte("\ngrants: []\n")...), want: "field grants not found"},
		{name: "grant tenant override", contents: []byte(strings.Replace(string(valid), "      - subject:", "      - tenant: sandbox\n        subject:", 1)), want: "field tenant not found"},
		{name: "missing tenant name", contents: []byte(strings.Replace(string(valid), "  - name: prod-west", "  - name: ''", 1)), want: "tenants[0]: tenant name"},
		{name: "duplicate tenant", contents: []byte(strings.Replace(string(valid), "data_sources:", "  - name: prod-west\n    grants: []\n\ndata_sources:", 1)), want: "duplicate tenant name"},
		{name: "multiple documents", contents: append(append([]byte(nil), valid...), []byte("\n---\nrole_mappings: []\n")...), want: "multiple YAML documents"},
		{name: "missing role attribute", contents: []byte(strings.Replace(string(valid), "    role: role", "    role: ''", 1)), want: "role attribute key"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "api.yaml")
			if err := os.WriteFile(path, test.contents, 0o600); err != nil {
				t.Fatalf("write API file: %v", err)
			}
			if _, err := prepareAuthorization(path, casbin.DefaultMaxHierarchyLevel); err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), test.want) {
				t.Errorf("prepareAuthorization(%q) error = %v, want path and %q", path, err, test.want)
			}
		})
	}
	missingPath := filepath.Join(t.TempDir(), "missing.yaml")
	if _, err := prepareAuthorization(missingPath, casbin.DefaultMaxHierarchyLevel); err == nil || !strings.Contains(err.Error(), missingPath) || !strings.Contains(err.Error(), "read API config") {
		t.Errorf("prepareAuthorization(%q) error = %v, want read error with path", missingPath, err)
	}
}

func TestRunRejectsInvalidAPIConfigBeforeListening(t *testing.T) {
	path := filepath.Join(t.TempDir(), "api.yaml")
	if err := os.WriteFile(path, []byte("data_sources: {}\n"), 0o600); err != nil {
		t.Fatalf("write API file: %v", err)
	}
	err := Run(context.Background(), Config{
		APIConfigPath:     path,
		MaxHierarchyLevel: casbin.DefaultMaxHierarchyLevel,
		GRPCAddr:          "invalid listen address",
		HTTPAddr:          "invalid listen address",
	})
	if err == nil || !strings.Contains(err.Error(), "validate API:") || !strings.Contains(err.Error(), "jwt") {
		t.Errorf("Run() error = %v, want API validation error before listening", err)
	}
}

func TestProbeResponses(t *testing.T) {
	authorization, err := prepareAuthorization(testAPIConfigPath, casbin.DefaultMaxHierarchyLevel)
	if err != nil {
		t.Fatalf("prepare authorization: %v", err)
	}
	application := newApp(noop.NewTracerProvider(), observability.NewMetrics(), authorization, false)
	probe := func(path string) int {
		recorder := httptest.NewRecorder()
		application.httpServer.Handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		return recorder.Code
	}

	if got := probe("/livez"); got != http.StatusOK {
		t.Errorf("liveness status = %d, want 200", got)
	}
	if got := probe("/readyz"); got != http.StatusServiceUnavailable {
		t.Errorf("readiness before serving = %d, want 503", got)
	}
	application.ready.Store(true)
	if got := probe("/readyz"); got != http.StatusOK {
		t.Errorf("readiness while serving = %d, want 200", got)
	}
	application.ready.Store(false)
	if got := probe("/readyz"); got != http.StatusServiceUnavailable {
		t.Errorf("readiness after stopping = %d, want 503", got)
	}
}
