package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go.opentelemetry.io/otel/trace/noop"

	"rhobs-authz-new/internal/pkg/observability"
)

func TestParseFlags(t *testing.T) {
	defaults, err := ParseFlags(nil)
	if err != nil {
		t.Fatalf("ParseFlags() error = %v", err)
	}
	if defaults.GRPCAddr != ":9000" || defaults.HTTPAddr != ":8080" || defaults.Trace.ServiceName != "rhobs-authz" || defaults.Trace.Endpoint != "localhost:4317" || defaults.Trace.Insecure || defaults.Trace.SampleRatio != 1 {
		t.Fatalf("default config = %+v", defaults)
	}

	config, err := ParseFlags([]string{
		"-grpc-addr=127.0.0.1:9001",
		"-http-addr=127.0.0.1:8081",
		"-service-name=authz-test",
		"-otlp-endpoint=collector:4317",
		"-otlp-insecure",
		"-otlp-timeout=2s",
		"-trace-sample-ratio=0.25",
	})
	if err != nil {
		t.Fatalf("ParseFlags(overrides) error = %v", err)
	}
	if config.GRPCAddr != "127.0.0.1:9001" || config.HTTPAddr != "127.0.0.1:8081" || config.Trace.ServiceName != "authz-test" || config.Trace.Endpoint != "collector:4317" || !config.Trace.Insecure || config.Trace.Timeout != 2*time.Second || config.Trace.SampleRatio != 0.25 {
		t.Fatalf("override config = %+v", config)
	}
}

func TestParseFlagsRejectsInvalidTraceSettings(t *testing.T) {
	for _, args := range [][]string{
		{"-otlp-endpoint="},
		{"-otlp-timeout=0s"},
		{"-trace-sample-ratio=-0.1"},
		{"-trace-sample-ratio=1.1"},
	} {
		if _, err := ParseFlags(args); err == nil {
			t.Errorf("ParseFlags(%v) returned no error", args)
		}
	}
}

func TestProbeResponses(t *testing.T) {
	application := newApp(noop.NewTracerProvider(), observability.NewMetrics())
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
