package authz

import (
	"context"
	"log/slog"

	"go.opentelemetry.io/otel/trace"
)

func (s *Service) logCheck(ctx context.Context, span trace.SpanContext, inputs ResolvedInputs,
	decision, reason string, err error,
) {
	level := slog.LevelDebug
	if reason == "evaluation_error" {
		level = slog.LevelError
	}
	if !s.logger.Enabled(ctx, level) {
		return
	}
	attrs := []slog.Attr{
		slog.String("decision", decision),
		slog.String("reason", reason),
		slog.Int("subject_count", len(inputs.SubjectKeys)),
	}
	if span.IsValid() {
		attrs = append(attrs, slog.String("trace_id", span.TraceID().String()),
			slog.String("span_id", span.SpanID().String()))
	}
	if inputs.Tenant != "" {
		attrs = append(attrs, slog.String("tenant", inputs.Tenant))
	}
	if inputs.RoleKey != "" {
		attrs = append(attrs, slog.String("role", inputs.RoleKey))
	}
	if err != nil {
		attrs = append(attrs, slog.String("error", err.Error()))
	}
	s.logger.LogAttrs(ctx, level, "authorization check completed", attrs...)
}
