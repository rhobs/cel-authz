package authz

import (
	"context"
	"fmt"
	"testing"

	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc/codes"

	"rhobs-ext-authz/internal/pkg/observability"
	"rhobs-ext-authz/pkg/api"
)

func BenchmarkCheck(b *testing.B) {
	for _, grants := range []int{10, 1000} {
		for _, subjects := range []int{1, 10} {
			for _, allowed := range []bool{true, false} {
				name := fmt.Sprintf("grants=%d/subjects=%d/allow=%t", grants, subjects, allowed)
				b.Run(name, func(b *testing.B) {
					config := loadInputsConfig(b)
					config.Groups = nil
					config.Tenants[0].Grants = make([]api.Grant, grants)
					for i := range grants {
						config.Tenants[0].Grants[i] = api.Grant{
							Subject: api.SubjectRef{Source: "primary", Kind: api.SubjectKindGroup, Namespace: "role", ID: fmt.Sprintf("group-%d", i)},
							Role:    "telemetry:read",
						}
					}
					roles := make([]any, subjects)
					for i := range subjects {
						roles[i] = fmt.Sprintf("ungranted-%d", i)
					}
					wantCode := codes.PermissionDenied
					if allowed {
						roles[subjects-1] = "group-0"
						wantCode = codes.OK
					}
					request := newInputRequest()
					setInputJWT(b, request, map[string]any{
						"iss": "https://idp.example.test/", "realm_access": map[string]any{"roles": roles},
					})
					service := NewService(config, compiledEnforcer(b, config),
						noop.NewTracerProvider().Tracer("benchmark"), observability.NewMetrics(), false)
					ctx := context.Background()
					b.ReportAllocs()
					for b.Loop() {
						response, err := service.Check(ctx, request)
						if err != nil || response.GetStatus().GetCode() != int32(wantCode) {
							b.Fatalf("Check() = %v, %v; want %s", response, err, wantCode)
						}
					}
				})
			}
		}
	}
}
