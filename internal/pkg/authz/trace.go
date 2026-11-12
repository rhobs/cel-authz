package authz

import (
	"context"
	"strings"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/metadata"
)

func extractEnvoyTraceContext(ctx context.Context) context.Context {
	incoming, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return ctx
	}
	traceparent := incoming.Get("traceparent")
	if len(traceparent) == 0 {
		return ctx
	}
	carrier := propagation.MapCarrier{"traceparent": traceparent[0]}
	if tracestate := incoming.Get("tracestate"); len(tracestate) > 0 {
		carrier["tracestate"] = strings.Join(tracestate, ",")
	}
	return propagation.TraceContext{}.Extract(ctx, carrier)
}

func recordRequestTrace(span trace.Span, request *authv3.CheckRequest) {
	httpRequest := request.GetAttributes().GetRequest().GetHttp()
	if method := httpRequest.GetMethod(); method != "" {
		span.SetAttributes(attribute.String("http.request.method", method))
	}
	path, _, _ := strings.Cut(httpRequest.GetPath(), "?")
	if path != "" {
		span.SetAttributes(attribute.String("url.path", path))
	}
}

func recordCheckInputs(span trace.Span, inputs ResolvedInputs, issuer string) {
	if inputs.Tenant != "" {
		span.SetAttributes(attribute.String("ext_authz.tenant", inputs.Tenant))
	}
	if inputs.RoleKey != "" {
		span.SetAttributes(attribute.String("ext_authz.role", inputs.RoleKey))
	}
	if issuer != "" {
		span.SetAttributes(attribute.String("ext_authz.jwt.issuer", issuer))
	}
	if len(inputs.SubjectKeys) > 0 {
		span.SetAttributes(attribute.StringSlice("ext_authz.subject_keys", inputs.SubjectKeys))
	}
}
