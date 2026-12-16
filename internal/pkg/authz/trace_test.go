package authz

import (
	"context"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"google.golang.org/grpc/metadata"

	"cel-authz/pkg/api"
)

func tracedService(t *testing.T, config api.API) (*Service, *tracetest.InMemoryExporter) {
	t.Helper()
	exporter := tracetest.NewInMemoryExporter()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter), sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.AlwaysSample())))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	return newService(t, config, provider.Tracer("test")), exporter
}
func rootSpan(t *testing.T, exporter *tracetest.InMemoryExporter) tracetest.SpanStub {
	t.Helper()
	for _, span := range exporter.GetSpans() {
		if span.Name == "ext_authz.Check" {
			return span
		}
	}
	t.Fatal("missing authorization span")
	return tracetest.SpanStub{}
}
func spanAttributes(values []attribute.KeyValue) map[string]attribute.Value {
	result := map[string]attribute.Value{}
	for _, kv := range values {
		result[string(kv.Key)] = kv.Value
	}
	return result
}
func TestTracePropagationAndPolicySpans(t *testing.T) {
	for _, sampled := range []bool{true, false} {
		t.Run(map[bool]string{true: "sampled", false: "unsampled"}[sampled], func(t *testing.T) {
			s, exporter := tracedService(t, loadConfig(t))
			flags := "00"
			if sampled {
				flags = "01"
			}
			ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs("traceparent", "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-"+flags, "tracestate", "test=authz"))
			if _, err := s.Check(ctx, newRequest(t)); err != nil {
				t.Fatal(err)
			}
			if !sampled {
				if len(exporter.GetSpans()) != 0 {
					t.Fatal("unsampled trace was exported")
				}
				return
			}
			span := rootSpan(t, exporter)
			if span.SpanContext.TraceID().String() != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" || span.Parent.SpanID().String() != "bbbbbbbbbbbbbbbb" || span.SpanContext.TraceState().String() != "test=authz" {
				t.Fatal("trace context was not propagated")
			}
			if spanAttributes(span.Attributes)["ext_authz.reason"].AsString() != "matched_policy" {
				t.Fatal("incorrect trace decision")
			}
			if len(exporter.GetSpans()) != 2 {
				t.Fatal("missing policy evaluation span")
			}
			for _, child := range exporter.GetSpans() {
				if child.Name == "policy.evaluate" && child.Parent.SpanID() != span.SpanContext.SpanID() {
					t.Fatal("policy span has wrong parent")
				}
			}
		})
	}
}
