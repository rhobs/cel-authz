package authz

import (
	"context"
	"log/slog"

	"go.opentelemetry.io/otel/trace"
)

func (s *Service) logCheck(ctx context.Context, span trace.SpanContext, tenant, role string, result checkResult, level slog.Level) {
	if !s.logger.Enabled(ctx, level) {
		return
	}
	attrs := []slog.Attr{slog.String("decision", result.decision), slog.String("reason", result.reason), slog.String("tenant", tenant), slog.String("role", role)}
	if len(result.policyErrors) > 0 {
		attrs = append(attrs, slog.Any("policy_errors", result.policyErrors))
	}
	if len(result.matched) > 0 {
		attrs = append(attrs, slog.Any("matched_policies", result.matched))
	}
	if span.IsValid() {
		attrs = append(attrs, slog.String("trace_id", span.TraceID().String()), slog.String("span_id", span.SpanID().String()))
	}
	s.logger.LogAttrs(ctx, level, "authorization check completed", attrs...)
}
