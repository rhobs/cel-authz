package authz

import (
	"context"
	"errors"
	"log/slog"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"go.opentelemetry.io/otel/attribute"
	otelcodes "go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"cel-authz/internal/pkg/expression"
	"cel-authz/internal/pkg/observability"
)

// Service implements Envoy's v3 authorization API.
type Service struct {
	authv3.UnimplementedAuthorizationServer
	policy  *Policy
	tracer  trace.Tracer
	metrics *observability.Metrics
	logger  *slog.Logger
}

func NewService(policy *Policy, tracer trace.Tracer, metrics *observability.Metrics) *Service {
	if policy == nil || metrics == nil || tracer == nil {
		panic("authorization dependencies must not be nil")
	}
	return &Service{policy: policy, tracer: tracer, metrics: metrics, logger: slog.Default()}
}

type evaluation struct{ name, outcome string }
type policyError struct {
	Policy string `json:"policy"`
	Reason string `json:"reason"`
}

type checkResult struct {
	decision, reason string
	matched          []string
	evaluations      []evaluation
	policyErrors     []policyError
}

func (s *Service) Check(ctx context.Context, request *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	ctx, span := s.tracer.Start(extractEnvoyTraceContext(ctx), "ext_authz.Check", trace.WithSpanKind(trace.SpanKindServer))
	defer span.End()
	inputs, err := ResolveInputs(s.policy.sources, request)
	rules, scopeErr := s.policy.selectRules(&inputs)
	if err == nil {
		err = scopeErr
	}
	result := checkResult{decision: "deny", reason: "invalid_request"}
	if err == nil {
		result = s.evaluate(ctx, inputs.Inputs, rules)
	} else {
		switch {
		case errors.Is(err, ErrInvalidMetadata):
			result.reason = "invalid_metadata"
		case errors.Is(err, ErrInvalidTenant):
			result.reason = "invalid_tenant"
		case errors.Is(err, ErrInvalidRole):
			result.reason = "invalid_role"
		case errors.Is(err, ErrUnknownTenant):
			result.reason = "unknown_tenant"
		case errors.Is(err, ErrUnknownRole):
			result.reason = "unknown_role"
		}
	}
	if ctx.Err() != nil {
		result.decision, result.reason = "deny", "canceled"
	}
	level := slog.LevelDebug
	if len(result.policyErrors) > 0 || result.reason == "cost_exhausted" {
		level = slog.LevelError
	}
	for _, evaluation := range result.evaluations {
		s.metrics.ObservePolicy(evaluation.name, evaluation.outcome, inputs.Tenant, inputs.Role)
	}
	if err != nil {
		s.metrics.ObserveInputError(result.reason, inputs.Tenant, inputs.Role)
	}
	span.SetAttributes(attribute.String("ext_authz.decision", result.decision), attribute.String("ext_authz.reason", result.reason))
	if len(result.matched) > 0 {
		span.SetAttributes(attribute.StringSlice("ext_authz.matched_policies", result.matched))
	}
	span.SetAttributes(attribute.String("ext_authz.tenant", inputs.Tenant), attribute.String("ext_authz.role", inputs.Role))
	if len(result.policyErrors) > 0 {
		names := make([]string, len(result.policyErrors))
		for i, failure := range result.policyErrors {
			names[i] = failure.Policy
		}
		span.SetAttributes(attribute.StringSlice("ext_authz.error_policies", names))
	}
	if result.reason == "cost_exhausted" || result.reason == "canceled" || err != nil {
		span.SetStatus(otelcodes.Error, result.reason)
		span.RecordError(errors.New(result.reason))
	}
	s.logCheck(ctx, span.SpanContext(), inputs.Tenant, inputs.Role, result, level)
	if result.decision == "allow" {
		return allowedResponse(), nil
	}
	return deniedResponse(), nil
}

func (s *Service) evaluate(ctx context.Context, inputs expression.Inputs, rules []rule) checkResult {
	result := checkResult{decision: "deny", reason: "no_match"}
	var totalCost uint64
	for _, rule := range rules {
		if ctx.Err() != nil {
			result.reason = "canceled"
			return result
		}
		if totalCost >= expression.RequestCostLimit {
			result.reason = "cost_exhausted"
			return result
		}
		evalCtx, span := s.tracer.Start(ctx, "policy.evaluate")
		allowed, cost, err := rule.program.Eval(evalCtx, inputs)
		totalCost += cost
		if totalCost > expression.RequestCostLimit {
			err = expression.ErrCostLimit
		}
		outcome := "no_match"
		if err != nil || totalCost > expression.RequestCostLimit || ctx.Err() != nil {
			outcome = "error"
		} else if allowed {
			outcome = "match"
		}
		span.SetAttributes(attribute.String("authz.policy", rule.name), attribute.String("authz.outcome", outcome), attribute.Int64("cel.cost", int64(cost)))
		if outcome == "error" {
			span.SetStatus(otelcodes.Error, "policy evaluation failed")
			span.SetAttributes(attribute.String("authz.error_reason", expression.FailureReason(err)))
		}
		span.End()
		result.evaluations = append(result.evaluations, evaluation{name: rule.name, outcome: outcome})
		if outcome == "error" {
			result.policyErrors = append(result.policyErrors, policyError{Policy: rule.name, Reason: expression.FailureReason(err)})
		}
		if ctx.Err() != nil {
			result.reason = "canceled"
			return result
		}
		if totalCost > expression.RequestCostLimit {
			result.reason = "cost_exhausted"
			return result
		}
		if outcome == "match" {
			result.decision, result.reason = "allow", "matched_policy"
			result.matched = []string{rule.name}
			return result
		}
	}
	return result
}

func allowedResponse() *authv3.CheckResponse {
	return &authv3.CheckResponse{Status: status.New(codes.OK, "").Proto(), HttpResponse: &authv3.CheckResponse_OkResponse{OkResponse: &authv3.OkHttpResponse{}}}
}
func deniedResponse() *authv3.CheckResponse {
	return &authv3.CheckResponse{Status: status.New(codes.PermissionDenied, "Access denied").Proto(), HttpResponse: &authv3.CheckResponse_DeniedResponse{DeniedResponse: &authv3.DeniedHttpResponse{Status: &typev3.HttpStatus{Code: typev3.StatusCode_Forbidden}, Body: "Access denied"}}}
}
