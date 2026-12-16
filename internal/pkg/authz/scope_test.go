package authz

import (
	"fmt"
	"strings"
	"sync"
	"testing"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc/codes"

	"cel-authz/pkg/api"
)

func setRequestAttributes(t testing.TB, request *authv3.CheckRequest, attributes map[string]any) {
	t.Helper()
	request.Attributes.MetadataContext.FilterMetadata["authz.test"] = object(t, map[string]any{"attributes": attributes})
}

func TestTenantAndRoleSelectOnlyTheirPolicies(t *testing.T) {
	for _, test := range []struct {
		tenant, role, policy string
		want                 codes.Code
	}{
		{"prod-west", "metrics:read", "selected-deny", codes.PermissionDenied},
		{"prod-west", "metrics:write", "writer", codes.OK},
		{"other", "metrics:read", "other-tenant", codes.OK},
	} {
		t.Run(test.tenant+"/"+test.role, func(t *testing.T) {
			config := configWithPolicies(t, []api.Policy{{Name: "selected-deny", Match: "false"}})
			config.Tenants[0].Roles = append(config.Tenants[0].Roles, api.Role{Name: "metrics:write", Policies: []api.Policy{{Name: "writer", Match: "true"}}})
			config.Tenants = append([]api.Tenant{{Name: "other", Roles: []api.Role{{Name: "metrics:read", Policies: []api.Policy{{Name: "other-tenant", Match: "true"}}}}}}, config.Tenants...)
			service, exporter := tracedService(t, config)
			request := newRequest(t)
			setRequestAttributes(t, request, map[string]any{"tenant_id": test.tenant, "role": test.role})
			check(t, service, request, test.want)
			if len(exporter.GetSpans()) != 2 {
				t.Fatal("evaluated policies outside selected scope")
			}
			text := metricsText(t, service)
			for _, name := range []string{"selected-deny", "writer", "other-tenant"} {
				if strings.Contains(text, fmt.Sprintf("policy=%q", name)) != (name == test.policy) {
					t.Fatalf("incorrect evaluation of %s", name)
				}
			}
		})
	}
}

func TestOtherTenantsCannotConsumeRequestBudget(t *testing.T) {
	config := configWithPolicies(t, []api.Policy{{Name: "allow", Match: "true"}})
	var expensive []api.Policy
	for i := range 20 {
		expensive = append(expensive, api.Policy{Name: fmt.Sprintf("expensive-%d", i), Match: `attributes.items.exists(x, x < 0.0)`})
	}
	config.Tenants = append([]api.Tenant{{Name: "other", Roles: []api.Role{{Name: "metrics:read", Policies: expensive}}}}, config.Tenants...)
	service, exporter := tracedService(t, config)
	request := newRequest(t)
	items := make([]any, 10000)
	for i := range items {
		items[i] = 1.0
	}
	setRequestAttributes(t, request, map[string]any{"tenant_id": "prod-west", "role": "metrics:read", "items": items})
	check(t, service, request, codes.OK)
	if len(exporter.GetSpans()) != 2 || strings.Contains(metricsText(t, service), `policy="expensive-`) {
		t.Fatal("unrelated policies consumed request work")
	}
}

func TestRejectedSelectorsDoNotRunCEL(t *testing.T) {
	for _, test := range []struct {
		name                string
		tenant, role        any
		reason, labelTenant string
	}{
		{"missing tenant", nil, "metrics:read", "invalid_tenant", ""},
		{"empty tenant", "", "metrics:read", "invalid_tenant", ""},
		{"tenant type", 42, "metrics:read", "invalid_tenant", ""},
		{"tenant whitespace", " prod-west", "metrics:read", "invalid_tenant", ""},
		{"tenant control", "prod\nwest", "metrics:read", "invalid_tenant", ""},
		{"tenant length", strings.Repeat("a", 257), "metrics:read", "invalid_tenant", ""},
		{"unknown tenant", "caller-controlled-tenant", "metrics:read", "unknown_tenant", ""},
		{"missing role", "prod-west", nil, "invalid_role", "prod-west"},
		{"empty role", "prod-west", "", "invalid_role", "prod-west"},
		{"role type", "prod-west", []any{"metrics:read"}, "invalid_role", "prod-west"},
		{"role whitespace", "prod-west", "metrics:read ", "invalid_role", "prod-west"},
		{"role control", "prod-west", "metrics\nread", "invalid_role", "prod-west"},
		{"role length", "prod-west", strings.Repeat("a", 257), "invalid_role", "prod-west"},
		{"unknown role", "prod-west", "caller-controlled-role", "unknown_role", "prod-west"},
	} {
		t.Run(test.name, func(t *testing.T) {
			service, exporter := tracedService(t, configWithPolicies(t, []api.Policy{{Name: "unconditional", Match: "true"}}))
			request := newRequest(t)
			setRequestAttributes(t, request, map[string]any{"tenant_id": test.tenant, "role": test.role})
			check(t, service, request, codes.PermissionDenied)
			if len(exporter.GetSpans()) != 1 {
				t.Fatal("ran CEL for rejected selectors")
			}
			attrs := spanAttributes(rootSpan(t, exporter).Attributes)
			if attrs["ext_authz.reason"].AsString() != test.reason {
				t.Fatal("wrong selector rejection reason")
			}
			text := metricsText(t, service)
			want := fmt.Sprintf("cel_authz_input_errors_total{reason=%q,role=\"\",tenant=%q} 1", test.reason, test.labelTenant)
			if !strings.Contains(text, want) {
				t.Fatalf("missing bounded selector metric %s", want)
			}
			if strings.Contains(text, "caller-controlled") || strings.Contains(text, `policy="unconditional"`) {
				t.Fatal("unrecognized selectors reached metrics or policy evaluation")
			}
		})
	}
}

func TestSelectorFieldMappings(t *testing.T) {
	config := configWithPolicies(t, []api.Policy{{Name: "allow", Match: "true"}})
	config.DataSources.Attributes.Tenant = "target"
	config.DataSources.Attributes.Role = "operation"
	service := newService(t, config, nil)
	request := newRequest(t)
	setRequestAttributes(t, request, map[string]any{"target": "prod-west", "operation": "metrics:read", "tenant_id": "other", "role": "metrics:write"})
	check(t, service, request, codes.OK)
	if !strings.Contains(metricsText(t, service), `role="metrics:read",tenant="prod-west"`) {
		t.Fatal("ignored configured selector mappings")
	}
}

func TestConcurrentScopeSelection(t *testing.T) {
	config := configWithPolicies(t, []api.Policy{{Name: "reader", Match: "true"}})
	config.Tenants = append(config.Tenants, api.Tenant{Name: "other", Roles: []api.Role{{Name: "metrics:read", Policies: []api.Policy{{Name: "reader", Match: "false"}}}}})
	service := newService(t, config, nil)
	var workers sync.WaitGroup
	for range 4 {
		for _, allowed := range []bool{false, true} {
			request := newRequest(t)
			tenant := "other"
			want := codes.PermissionDenied
			if allowed {
				tenant = "prod-west"
				want = codes.OK
			}
			setRequestAttributes(t, request, map[string]any{"tenant_id": tenant, "role": "metrics:read"})
			workers.Go(func() {
				for range 20 {
					check(t, service, request, want)
				}
			})
		}
	}
	workers.Wait()
	text := metricsText(t, service)
	for _, want := range []string{
		`outcome="match",policy="reader",role="metrics:read",tenant="prod-west"} 80`,
		`outcome="no_match",policy="reader",role="metrics:read",tenant="other"} 80`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("scope results crossed between concurrent requests: %s", want)
		}
	}
}

func TestJWTDoesNotSelectTenantOrRequiredRole(t *testing.T) {
	service := newService(t, configWithPolicies(t, []api.Policy{{Name: "allow", Match: "true"}}), nil)
	request := newRequest(t)
	setRequestAttributes(t, request, map[string]any{"tenant_id": "prod-west"})
	request.Attributes.MetadataContext.FilterMetadata["envoy.filters.http.jwt_authn"] = object(t, map[string]any{"provider": map[string]any{"tenant_id": "prod-west", "role": "metrics:read"}})
	check(t, service, request, codes.PermissionDenied)
	if strings.Contains(metricsText(t, service), `policy="allow"`) {
		t.Fatal("JWT selected required role instead of trusted attributes")
	}
}
