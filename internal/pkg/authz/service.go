package authz

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"go.opentelemetry.io/otel/attribute"
	otelcodes "go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"rhobs-authz-new/internal/pkg/observability"
	"rhobs-authz-new/pkg/api"
)

const traceIDHeader = "x-rhobs-authz-trace-id"

type policyEnforcer interface {
	Enforce(...any) (bool, error)
}

// Service implements Envoy's v3 authorization API.
type Service struct {
	authv3.UnimplementedAuthorizationServer
	config   api.API
	enforcer policyEnforcer
	tracer   trace.Tracer
	metrics  *observability.Metrics
	logger   *slog.Logger
}

// NewService creates a new Service with the given configuration, policy enforcer, tracer, and metrics.
func NewService(config api.API, enforcer policyEnforcer, tracer trace.Tracer, metrics *observability.Metrics) *Service {
	value := reflect.ValueOf(enforcer)
	if !value.IsValid() || (value.Kind() == reflect.Pointer && value.IsNil()) {
		panic("policy enforcer must not be nil")
	}
	return &Service{config: config, enforcer: enforcer, tracer: tracer, metrics: metrics, logger: slog.Default()}
}

func (s *Service) Check(ctx context.Context, request *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	started := time.Now()
	ctx = extractEnvoyTraceContext(ctx)
	ctx, span := s.tracer.Start(ctx, "ext_authz.Check", trace.WithSpanKind(trace.SpanKindServer))
	decision, reason := "deny", "invalid_context"
	var inputs ResolvedInputs
	var logError error
	defer func() {
		span.SetAttributes(
			attribute.String("ext_authz.decision", decision),
			attribute.String("ext_authz.reason", reason),
		)
		s.metrics.ObserveCheck(decision, time.Since(started))
		s.logCheck(ctx, span.SpanContext(), inputs, decision, reason, logError)
		span.End()
	}()
	recordRequestTrace(span, request)

	inputs, issuer, err := resolveInputsForCheck(s.config, request)
	recordCheckInputs(span, inputs, issuer)
	if err != nil {
		logError = err
		recordCheckError(span, err, "input resolution failed")
		return deniedResponse(span, "Invalid authorization context"), nil
	}
	for _, subject := range inputs.SubjectKeys {
		allowed, enforceErr := s.enforcer.Enforce(subject, inputs.Tenant, inputs.RoleKey)
		if enforceErr != nil {
			reason = "evaluation_error"
			// Enforcer errors can contain subject values.
			logError = errors.New("policy evaluation failed")
			span.SetAttributes(attribute.String("ext_authz.error_subject", subject))
			recordCheckError(span, enforceErr, "policy evaluation failed")
			return deniedResponse(span, "Access denied"), nil
		}
		if allowed {
			decision, reason = "allow", "matched_grant"
			span.SetAttributes(attribute.String("ext_authz.matched_subject", subject))
			return allowedResponse(), nil
		}
	}

	reason = "no_grant"
	return deniedResponse(span, "Access denied"), nil
}

func recordCheckError(span trace.Span, err error, description string) {
	span.RecordError(err)
	span.SetStatus(otelcodes.Error, description)
}

func allowedResponse() *authv3.CheckResponse {
	return &authv3.CheckResponse{
		Status: status.New(codes.OK, "").Proto(),
		HttpResponse: &authv3.CheckResponse_OkResponse{
			OkResponse: &authv3.OkHttpResponse{},
		},
	}
}

func deniedResponse(span trace.Span, message string) *authv3.CheckResponse {
	denied := &authv3.DeniedHttpResponse{
		Status: &typev3.HttpStatus{Code: typev3.StatusCode_Forbidden},
		Body:   message,
	}
	if span.SpanContext().IsValid() {
		denied.Headers = []*corev3.HeaderValueOption{{
			Header: &corev3.HeaderValue{Key: traceIDHeader, Value: span.SpanContext().TraceID().String()},
		}}
	}
	return &authv3.CheckResponse{
		Status: status.New(codes.PermissionDenied, message).Proto(),
		HttpResponse: &authv3.CheckResponse_DeniedResponse{
			DeniedResponse: denied,
		},
	}
}
