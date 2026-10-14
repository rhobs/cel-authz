package authz

import (
	"context"
	"strings"
	"time"

	casbinv2 "github.com/casbin/casbin/v2"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"rhobs-authz-new/internal/pkg/observability"
	"rhobs-authz-new/pkg/api"
)

// Service implements Envoy's v3 authorization API with a temporary allow-all decision.
type Service struct {
	authv3.UnimplementedAuthorizationServer
	config      api.API
	enforcer    *casbinv2.Enforcer
	tracer      trace.Tracer
	propagators propagation.TextMapPropagator
	metrics     *observability.Metrics
}

func NewService(config api.API, enforcer *casbinv2.Enforcer, tracer trace.Tracer, propagators propagation.TextMapPropagator, metrics *observability.Metrics) *Service {
	return &Service{config: config, enforcer: enforcer, tracer: tracer, propagators: propagators, metrics: metrics}
}

func (s *Service) Check(ctx context.Context, request *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	started := time.Now()
	ctx = s.extractTraceContext(ctx, request)
	_, span := s.tracer.Start(ctx, "ext_authz.Check", trace.WithSpanKind(trace.SpanKindServer))
	defer span.End()

	span.SetAttributes(attribute.String("ext_authz.decision", "allow"))
	s.metrics.ObserveCheck("allow", time.Since(started))
	return &authv3.CheckResponse{
		Status: status.New(codes.OK, "").Proto(),
		HttpResponse: &authv3.CheckResponse_OkResponse{
			OkResponse: &authv3.OkHttpResponse{},
		},
	}, nil
}

func (s *Service) extractTraceContext(ctx context.Context, request *authv3.CheckRequest) context.Context {
	if incoming, ok := metadata.FromIncomingContext(ctx); ok {
		carrier := make(propagation.MapCarrier, len(incoming))
		for name, values := range incoming {
			carrier[strings.ToLower(name)] = strings.Join(values, ",")
		}
		ctx = s.propagators.Extract(ctx, carrier)
	}

	if headers := request.GetAttributes().GetRequest().GetHttp().GetHeaders(); len(headers) > 0 {
		carrier := make(propagation.MapCarrier, len(headers))
		for name, value := range headers {
			carrier[strings.ToLower(name)] = value
		}
		ctx = s.propagators.Extract(ctx, carrier)
	}
	return ctx
}
