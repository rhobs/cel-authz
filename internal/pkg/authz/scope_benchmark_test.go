package authz

import (
	"context"
	"fmt"
	"testing"

	"google.golang.org/grpc/codes"

	"cel-authz/pkg/api"
)

func BenchmarkTenantDispatch(b *testing.B) {
	for _, tenants := range []int{1, 100, 1000} {
		for _, allowed := range []bool{true, false} {
			b.Run(fmt.Sprintf("tenants=%d/allow=%t", tenants, allowed), func(b *testing.B) {
				match := "false"
				want := codes.PermissionDenied
				if allowed {
					match = "true"
					want = codes.OK
				}
				config := configWithPolicies(b, []api.Policy{{Name: "reader", Match: match}})
				config.Tenants = make([]api.Tenant, tenants)
				for i := range tenants {
					config.Tenants[i] = api.Tenant{Name: fmt.Sprintf("tenant-%d", i), Roles: []api.Role{{Name: "metrics:read", Policies: []api.Policy{{Name: "reader", Match: match}}}}}
				}
				service := newService(b, config, nil)
				request := newRequest(b)
				setRequestAttributes(b, request, map[string]any{"tenant_id": fmt.Sprintf("tenant-%d", tenants-1), "role": "metrics:read"})
				b.ReportAllocs()
				for b.Loop() {
					response, err := service.Check(context.Background(), request)
					if err != nil || response.GetStatus().GetCode() != int32(want) {
						b.Fatal("incorrect scoped benchmark decision")
					}
				}
			})
		}
	}
}
