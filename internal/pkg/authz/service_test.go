package authz

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"

	"rhobs-authz-new/internal/pkg/observability"
	"rhobs-authz-new/pkg/api"
)

func TestCheckAllowsAndRecordsTelemetry(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	provider := trace.NewTracerProvider(trace.WithSyncer(exporter))
	t.Cleanup(func() {
		if err := provider.Shutdown(context.Background()); err != nil {
			t.Errorf("shut down tracer: %v", err)
		}
	})

	metrics := observability.NewMetrics()
	service := NewService(api.API{}, nil, provider.Tracer("test"), observability.Propagators(), metrics)
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		"traceparent", "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01",
	))
	request := &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		Request: &authv3.AttributeContext_Request{
			Http: &authv3.AttributeContext_HttpRequest{Headers: map[string]string{
				"Traceparent": "00-11111111111111111111111111111111-2222222222222222-01",
			}},
		},
	}}
	response, err := service.Check(ctx, request)
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if response.GetStatus().GetCode() != int32(codes.OK) || response.GetOkResponse() == nil {
		t.Fatalf("Check() response = %v, want an allow response", response)
	}

	spans := exporter.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("recorded %d spans, want 1", len(spans))
	}
	if spans[0].Name != "ext_authz.Check" {
		t.Errorf("span name = %q, want ext_authz.Check", spans[0].Name)
	}
	if got := spans[0].Parent.TraceID().String(); got != "11111111111111111111111111111111" {
		t.Errorf("parent trace ID = %q, want HTTP trace context", got)
	}
	if len(spans[0].Attributes) != 1 || spans[0].Attributes[0].Key != "ext_authz.decision" || spans[0].Attributes[0].Value.AsString() != "allow" {
		t.Errorf("span attributes = %v, want allow decision", spans[0].Attributes)
	}

	recorder := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("metrics status = %d, want 200", recorder.Code)
	}
	if !strings.Contains(recorder.Body.String(), `ext_authz_checks_total{decision="allow"} 1`) {
		t.Errorf("metrics are missing the allow counter: %s", recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), "ext_authz_check_duration_seconds_count 1") {
		t.Errorf("metrics are missing the check duration: %s", recorder.Body.String())
	}
}

func TestCheckUsesGRPCTraceContextWithoutHTTPHeaders(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	provider := trace.NewTracerProvider(trace.WithSyncer(exporter))
	t.Cleanup(func() {
		if err := provider.Shutdown(context.Background()); err != nil {
			t.Errorf("shut down tracer: %v", err)
		}
	})

	service := NewService(api.API{}, nil, provider.Tracer("test"), observability.Propagators(), observability.NewMetrics())
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		"traceparent", "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01",
	))
	if _, err := service.Check(ctx, &authv3.CheckRequest{}); err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	spans := exporter.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("recorded %d spans, want 1", len(spans))
	}
	if got := spans[0].Parent.TraceID().String(); got != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Errorf("parent trace ID = %q, want gRPC trace context", got)
	}
}
