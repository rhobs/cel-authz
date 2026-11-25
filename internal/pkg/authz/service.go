package authz

import (
	"context"
	"errors"
	"log/slog"
	"reflect"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"go.opentelemetry.io/otel/attribute"
	otelcodes "go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"rhobs-ext-authz/internal/pkg/observability"
	"rhobs-ext-authz/pkg/api"
)

type policyEnforcer interface {
	Enforce(...any) (bool, error)
}

// Service implements Envoy's v3 authorization API.
type Service struct {
	authv3.UnimplementedAuthorizationServer
	config               api.API
	enforcer             policyEnforcer
	tracer               trace.Tracer
	metrics              *observability.Metrics
	logger               *slog.Logger
	traceIncludeSubjects bool
}

// NewService creates a new Service with the given configuration, policy enforcer, tracer, and metrics.
func NewService(config api.API, enforcer policyEnforcer, tracer trace.Tracer, metrics *observability.Metrics, traceIncludeSubjects bool) *Service {
	value := reflect.ValueOf(enforcer)
	if !value.IsValid() || (value.Kind() == reflect.Pointer && value.IsNil()) {
		panic("policy enforcer must not be nil")
	}
	return &Service{config: config, enforcer: enforcer, tracer: tracer, metrics: metrics, logger: slog.Default(), traceIncludeSubjects: traceIncludeSubjects}
}

type decision string

func (d decision) String() string {
	return string(d)
}

type reason string

func (r reason) String() string {
	return string(r)
}

const (
	decisionDeny    decision = "deny"
	decisionAllow   decision = "allow"
	defaultDecision          = decisionDeny

	// Input failure reasons come from resolver sentinel errors.
	reasonInvalidRequest    reason = "invalid_request"
	reasonInvalidAttributes reason = "invalid_attributes"
	reasonInvalidTenant     reason = "invalid_tenant"
	reasonInvalidRole       reason = "invalid_role"
	reasonInvalidJWT        reason = "invalid_jwt"
	reasonUnknownIssuer     reason = "unknown_issuer"
	reasonNoSubjects        reason = "no_subjects"

	reasonEvaluationError reason = "evaluation_error"
	reasonMatchedGrant    reason = "matched_grant"
	reasonNoGrant         reason = "no_grant"
)

func (s *Service) Check(ctx context.Context, request *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	ctx = extractEnvoyTraceContext(ctx)
	ctx, span := s.tracer.Start(ctx, "ext_authz.Check", trace.WithSpanKind(trace.SpanKindServer))
	checkDecision, checkReason := defaultDecision, reasonEvaluationError
	var inputs ResolvedInputs
	var logError error
	defer func() {
		span.SetAttributes(
			attribute.String("ext_authz.decision", checkDecision.String()),
			attribute.String("ext_authz.reason", checkReason.String()),
		)
		s.metrics.ObserveCheck(checkDecision.String(), inputs.Tenant)
		if logError != nil {
			s.metrics.ObserveError(checkReason.String(), inputs.Tenant)
		}
		s.logCheck(ctx, span.SpanContext(), inputs, checkDecision, checkReason, logError)
		span.End()
	}()
	recordRequestTrace(span, request)

	inputs, issuer, err := resolveInputsForCheck(s.config, request)
	recordCheckInputs(span, inputs, issuer, s.traceIncludeSubjects)
	if err != nil {
		checkReason = inputErrorReason(err)
		logError = err
		recordCheckError(span, err, "input resolution failed")
		return deniedResponse("Invalid authorization context"), nil
	}
	for _, subject := range inputs.SubjectKeys {
		allowed, enforceErr := s.enforcer.Enforce(subject, inputs.Tenant, inputs.RoleKey)
		if enforceErr != nil {
			checkReason = reasonEvaluationError
			// Enforcer errors can contain subject values.
			logError = errors.New("policy evaluation failed")
			if s.traceIncludeSubjects {
				span.SetAttributes(attribute.String("ext_authz.error_subject", subject))
			}
			recordCheckError(span, logError, "policy evaluation failed")
			return deniedResponse("Access denied"), nil
		}

		// return on first allowed grant
		if allowed {
			checkDecision = decisionAllow
			checkReason = reasonMatchedGrant
			if s.traceIncludeSubjects {
				span.SetAttributes(attribute.String("ext_authz.matched_subject", subject))
			}
			return allowedResponse(), nil
		}
	}

	checkReason = reasonNoGrant
	return deniedResponse("Access denied"), nil
}

func inputErrorReason(err error) reason {
	switch {
	case errors.Is(err, ErrInvalidRequest):
		return reasonInvalidRequest
	case errors.Is(err, ErrInvalidAttributes):
		return reasonInvalidAttributes
	case errors.Is(err, ErrInvalidTenant):
		return reasonInvalidTenant
	case errors.Is(err, ErrInvalidRole):
		return reasonInvalidRole
	case errors.Is(err, ErrInvalidJWT):
		return reasonInvalidJWT
	case errors.Is(err, ErrUnknownIssuer):
		return reasonUnknownIssuer
	case errors.Is(err, ErrNoSubjects):
		return reasonNoSubjects
	default:
		return reasonEvaluationError
	}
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

func deniedResponse(message string) *authv3.CheckResponse {
	denied := &authv3.DeniedHttpResponse{
		Status: &typev3.HttpStatus{Code: typev3.StatusCode_Forbidden},
		Body:   message,
	}
	return &authv3.CheckResponse{
		Status: status.New(codes.PermissionDenied, message).Proto(),
		HttpResponse: &authv3.CheckResponse_DeniedResponse{
			DeniedResponse: denied,
		},
	}
}
