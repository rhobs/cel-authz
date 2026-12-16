package authz

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/structpb"
	"gopkg.in/yaml.v3"

	"cel-authz/internal/pkg/observability"
	"cel-authz/pkg/api"
)

func loadConfig(t testing.TB) api.API {
	t.Helper()
	data, err := os.ReadFile("testdata/inputs.api.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var config api.API
	if err := yaml.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	return config
}
func configWithPolicies(t testing.TB, policies []api.Policy) api.API {
	t.Helper()
	config := loadConfig(t)
	config.Tenants[0].Roles[0].Policies = policies
	config.DataSources.JWT = nil
	return config
}
func newService(t testing.TB, config api.API, tracer trace.Tracer) *Service {
	t.Helper()
	policy, err := Compile(config)
	if err != nil {
		t.Fatal(err)
	}
	metrics, err := observability.NewMetrics()
	if err != nil {
		t.Fatal(err)
	}
	if tracer == nil {
		tracer = noop.NewTracerProvider().Tracer("test")
	}
	service := NewService(policy, tracer, metrics)
	service.logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	return service
}
func object(t testing.TB, values map[string]any) *structpb.Struct {
	t.Helper()
	v, err := structpb.NewStruct(values)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
func newRequest(t testing.TB) *authv3.CheckRequest {
	t.Helper()
	return &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		MetadataContext: &corev3.Metadata{FilterMetadata: map[string]*structpb.Struct{
			"authz.test":                   object(t, map[string]any{"attributes": map[string]any{"tenant_id": "prod-west", "role": "metrics:read"}}),
			"envoy.filters.http.jwt_authn": object(t, map[string]any{"provider": map[string]any{"iss": "https://idp.example.test/", "organization_id": "org/acme"}}),
		}},
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{Method: "GET", Path: "/metrics/query?token=query-private", Headers: map[string]string{"authorization": "Bearer header-private"}}},
	}}
}
func check(t testing.TB, s *Service, request *authv3.CheckRequest, want codes.Code) {
	t.Helper()
	response, err := s.Check(context.Background(), request)
	if err != nil || response.GetStatus().GetCode() != int32(want) {
		t.Fatalf("Check code = %v, error = %v; want %s", response.GetStatus().GetCode(), err, want)
	}
	if want == codes.OK && response.GetOkResponse() == nil {
		t.Fatal("missing allow response")
	}
	if want != codes.OK && (response.GetDeniedResponse().GetStatus().GetCode() != 403 || response.GetDeniedResponse().GetBody() != "Access denied") {
		t.Fatal("invalid denial response")
	}
}
func metricsText(t testing.TB, s *Service) string {
	t.Helper()
	recorder := httptest.NewRecorder()
	s.metrics.Handler().ServeHTTP(recorder, httptest.NewRequest("GET", "/metrics", nil))
	return recorder.Body.String()
}
func TestCheck(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*authv3.CheckRequest)
		want   codes.Code
	}{
		{name: "allow", want: codes.OK},
		{name: "different tenant", change: func(r *authv3.CheckRequest) {
			r.Attributes.MetadataContext.FilterMetadata["authz.test"] = object(t, map[string]any{"attributes": map[string]any{"tenant_id": "other", "role": "metrics:read"}})
		}, want: codes.PermissionDenied},
		{name: "different issuer", change: func(r *authv3.CheckRequest) {
			r.Attributes.MetadataContext.FilterMetadata["envoy.filters.http.jwt_authn"] = object(t, map[string]any{"provider": map[string]any{"iss": "https://other.test/", "organization_id": "org/acme"}})
		}, want: codes.PermissionDenied},
		{name: "missing JWT", change: func(r *authv3.CheckRequest) {
			delete(r.Attributes.MetadataContext.FilterMetadata, "envoy.filters.http.jwt_authn")
		}, want: codes.PermissionDenied},
		{name: "missing attributes", change: func(r *authv3.CheckRequest) { delete(r.Attributes.MetadataContext.FilterMetadata, "authz.test") }, want: codes.PermissionDenied},
		{name: "malformed metadata", change: func(r *authv3.CheckRequest) {
			r.Attributes.MetadataContext.FilterMetadata["authz.test"] = object(t, map[string]any{"attributes": "private-input"})
		}, want: codes.PermissionDenied},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := newService(t, loadConfig(t), nil)
			r := newRequest(t)
			if test.change != nil {
				test.change(r)
			}
			check(t, s, r, test.want)
		})
	}
	check(t, newService(t, loadConfig(t), nil), nil, codes.PermissionDenied)
}
func TestIndependentAllowPolicies(t *testing.T) {
	for _, test := range []struct {
		name      string
		rules     []api.Policy
		want      codes.Code
		evaluated []string
		skipped   []string
	}{
		{name: "scoped unconditional grant", rules: []api.Policy{{Name: "unconditional", Match: "true"}}, want: codes.OK, evaluated: []string{`outcome="match",policy="unconditional"`}},
		{name: "all nonmatches deny", rules: []api.Policy{{Name: "none", Match: "false"}}, want: codes.PermissionDenied, evaluated: []string{`outcome="no_match",policy="none"`}},
		{name: "match skips later error", rules: []api.Policy{{Name: "match", Match: "true"}, {Name: "error", Match: `envoy.missing == "value"`}}, want: codes.OK, evaluated: []string{`outcome="match",policy="match"`}, skipped: []string{"error"}},
		{name: "error cannot block later match", rules: []api.Policy{{Name: "error", Match: `envoy.missing == "value"`}, {Name: "match", Match: "true"}}, want: codes.OK, evaluated: []string{`outcome="error",policy="error"`, `outcome="match",policy="match"`}},
		{name: "nonmatch continues", rules: []api.Policy{{Name: "none", Match: "false"}, {Name: "match", Match: "true"}}, want: codes.OK, evaluated: []string{`outcome="no_match",policy="none"`, `outcome="match",policy="match"`}},
		{name: "all errors deny", rules: []api.Policy{{Name: "first", Match: `envoy.first == "value"`}, {Name: "second", Match: `envoy.second == "value"`}}, want: codes.PermissionDenied, evaluated: []string{`outcome="error",policy="first"`, `outcome="error",policy="second"`}},
		{name: "errors and nonmatches deny", rules: []api.Policy{{Name: "error", Match: `envoy.missing == "value"`}, {Name: "none", Match: "false"}}, want: codes.PermissionDenied, evaluated: []string{`outcome="error",policy="error"`, `outcome="no_match",policy="none"`}},
		{name: "first match skips later match", rules: []api.Policy{{Name: "first", Match: "true"}, {Name: "second", Match: "true"}}, want: codes.OK, evaluated: []string{`outcome="match",policy="first"`}, skipped: []string{"second"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := newService(t, configWithPolicies(t, test.rules), nil)
			check(t, s, newRequest(t), test.want)
			text := metricsText(t, s)
			for _, want := range test.evaluated {
				if !strings.Contains(text, "cel_authz_policy_evaluations_total{"+want+`,role="metrics:read",tenant="prod-west"} 1`) {
					t.Errorf("missing evaluation %s", want)
				}
			}
			for _, name := range test.skipped {
				if strings.Contains(text, fmt.Sprintf("policy=%q", name)) {
					t.Errorf("evaluated policy %q after an allow", name)
				}
			}
		})
	}
}
func TestConcurrentChecks(t *testing.T) {
	s := newService(t, loadConfig(t), nil)
	r := newRequest(t)
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			for range 20 {
				check(t, s, r, codes.OK)
			}
		})
	}
	workers.Wait()
	text := metricsText(t, s)
	if !strings.Contains(text, `cel_authz_policy_evaluations_total{outcome="match",policy="metrics-read",role="metrics:read",tenant="prod-west"} 160`) {
		t.Fatal("concurrent evaluations were not counted correctly")
	}
}
func TestCompileRejectsInvalidPrograms(t *testing.T) {
	for _, source := range []string{"42", "attributes.role", "jwt.", `request.method == "GET"`} {
		config := loadConfig(t)
		config.Tenants[0].Roles[0].Policies[0].Match = source
		if _, err := Compile(config); err == nil {
			t.Fatalf("accepted %q", source)
		}
	}
	config := loadConfig(t)
	config.DataSources.JWT = nil
	if _, err := Compile(config); err == nil {
		t.Fatal("accepted JWT program without a source")
	}
}
func TestCanceledChecksDeny(t *testing.T) {
	s := newService(t, configWithPolicies(t, []api.Policy{{Name: "public", Match: "true"}}), nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	response, err := s.Check(ctx, newRequest(t))
	if err != nil || response.GetStatus().GetCode() != int32(codes.PermissionDenied) {
		t.Fatal("canceled request was allowed")
	}
}

func TestCumulativePolicyBudget(t *testing.T) {
	config := loadConfig(t)
	config.Tenants[0].Roles[0].Policies = nil
	for i := range 50 {
		config.Tenants[0].Roles[0].Policies = append(config.Tenants[0].Roles[0].Policies, api.Policy{Name: fmt.Sprintf("rule-%d", i), Match: `attributes.items.exists(x, x < 0.0)`})
	}
	config.Tenants[0].Roles[0].Policies = append(config.Tenants[0].Roles[0].Policies, api.Policy{Name: "unreachable-allow", Match: "true"})
	s := newService(t, config, nil)
	r := newRequest(t)
	items := make([]any, 1000)
	for i := range items {
		items[i] = 1.0
	}
	r.Attributes.MetadataContext.FilterMetadata["authz.test"] = object(t, map[string]any{"attributes": map[string]any{"items": items, "tenant_id": "prod-west", "role": "metrics:read"}})
	check(t, s, r, codes.PermissionDenied)
	if !strings.Contains(metricsText(t, s), `outcome="error"`) {
		t.Fatal("cumulative cost exhaustion was not recorded")
	}
	if strings.Contains(metricsText(t, s), `policy="unreachable-allow"`) {
		t.Fatal("continued after request budget exhaustion")
	}
}
func TestPolicyCostExhaustionDoesNotBlockMatch(t *testing.T) {
	config := loadConfig(t)
	config.Tenants[0].Roles[0].Policies = []api.Policy{
		{Name: "expensive", Match: `attributes.items.exists(x, x < 0.0)`},
		{Name: "allow", Match: "true"},
	}
	s := newService(t, config, nil)
	request := newRequest(t)
	items := make([]any, 10000)
	for i := range items {
		items[i] = 1.0
	}
	request.Attributes.MetadataContext.FilterMetadata["authz.test"] = object(t, map[string]any{"attributes": map[string]any{"items": items, "tenant_id": "prod-west", "role": "metrics:read"}})
	check(t, s, request, codes.OK)
	text := metricsText(t, s)
	for _, want := range []string{
		`outcome="error",policy="expensive",role="metrics:read",tenant="prod-west"} 1`,
		`outcome="match",policy="allow",role="metrics:read",tenant="prod-west"} 1`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing evaluation %s", want)
		}
	}
}

func TestInvalidInputsCannotBeAllowedByPolicy(t *testing.T) {
	config := loadConfig(t)
	config.Tenants[0].Roles[0].Policies = []api.Policy{{Name: "allow", Match: "true"}}
	s := newService(t, config, nil)
	request := newRequest(t)
	request.Attributes.MetadataContext.FilterMetadata["authz.test"] = object(t, map[string]any{"attributes": "invalid"})
	check(t, s, request, codes.PermissionDenied)
	if strings.Contains(metricsText(t, s), `policy="allow"`) {
		t.Fatal("evaluated policy with invalid inputs")
	}
}
