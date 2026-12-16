package authz

import (
	"context"
	"strings"

	"go.opentelemetry.io/otel/propagation"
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
