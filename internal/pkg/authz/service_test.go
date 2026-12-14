package authz

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	casbinv2 "github.com/casbin/casbin/v2"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"go.opentelemetry.io/otel/attribute"
	otelcodes "go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"

	"rhobs-ext-authz/internal/pkg/casbin"
	"rhobs-ext-authz/internal/pkg/observability"
	"rhobs-ext-authz/pkg/api"
)

func TestCheckAllowsAndRecordsTelemetry(t *testing.T) {
	config := loadInputsConfig(t)
	service, exporter, metrics := newTracedService(t, config, compiledEnforcer(t, config), false)
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		"traceparent", "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01",
		"tracestate", "vendor=state",
	))
	request := newInputRequest()
	request.Attributes.Request.Http.Id = "request-42"
	request.Attributes.Request.Http.Path = "/api/v1/telemetry/42?token=query-secret"
	request.Attributes.Request.Http.Headers = map[string]string{
		"Traceparent":   "00-11111111111111111111111111111111-2222222222222222-01",
		"Authorization": "Bearer header-secret",
	}
	setInputJWT(t, request, map[string]any{
		"iss": "https://idp.example.test/", "organization_id": "org/acme", "secret": "jwt-secret",
	})

	response, err := service.Check(ctx, request)
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if response.GetStatus().GetCode() != int32(codes.OK) || response.GetOkResponse() == nil {
		t.Fatalf("Check() response = %v, want allow", response)
	}

	check := onlyCheckSpan(t, exporter)
	if got := check.Parent.TraceID().String(); got != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Errorf("parent trace ID = %q, want gRPC trace context", got)
	}
	if got := check.Parent.SpanID().String(); got != "bbbbbbbbbbbbbbbb" {
		t.Errorf("parent span ID = %q, want Envoy gRPC span", got)
	}
	if got := check.Parent.TraceState().Get("vendor"); got != "state" {
		t.Errorf("parent tracestate = %q, want Envoy tracestate", got)
	}
	attrs := attributesByKey(check.Attributes)
	wantAttrs := map[string]string{
		"ext_authz.decision":   "allow",
		"ext_authz.reason":     "matched_grant",
		"ext_authz.tenant":     "prod",
		"ext_authz.role":       casbin.RoleKey("telemetry:read"),
		"ext_authz.jwt.issuer": "https://idp.example.test/",
		"http.request.method":  "GET",
	}
	if got, want := len(attrs), len(wantAttrs)+1; got != want {
		t.Errorf("span has %d attributes, want %d: %v", got, want, attrs)
	}
	for key, want := range wantAttrs {
		if got, exists := attrs[key]; !exists || got.AsString() != want {
			t.Errorf("span attribute %q = %v, want %q", key, got, want)
		}
	}
	if got := attrs["ext_authz.subject_count"].AsInt64(); got != 1 {
		t.Errorf("subject count = %d, want 1", got)
	}
	if len(check.Events) != 0 {
		t.Errorf("allow span has unexpected events: %v", check.Events)
	}
	for _, secret := range []string{"header-secret", "jwt-secret", "query-secret", "org/acme", "org%2Facme", "/api/v1/telemetry/42"} {
		if strings.Contains(fmt.Sprint(check), secret) {
			t.Errorf("trace contains %q", secret)
		}
	}

	metricText := scrapeMetrics(t, metrics)
	if !strings.Contains(metricText, `jwt_ext_authz_total{decision="allow",tenant="prod"} 1`) {
		t.Errorf("metrics are missing the allowed check counter: %s", metricText)
	}
	if strings.Contains(metricText, "jwt_ext_authz_errors_total{") {
		t.Error("an allowed check must not increment the error counter")
	}
	for _, private := range []string{"header-secret", "jwt-secret", "query-secret", "org/acme", "telemetry:read"} {
		if strings.Contains(metricText, private) {
			t.Errorf("metrics contain private input %q", private)
		}
	}
}

func TestCheckUsesRoleAttribute(t *testing.T) {
	config := loadInputsConfig(t)
	service, exporter, _ := newTracedService(t, config, compiledEnforcer(t, config), false)
	request := newInputRequest()
	response, err := service.Check(context.Background(), request)
	if err != nil || response.GetOkResponse() == nil {
		t.Fatalf("Check() = %v, %v, want allow", response, err)
	}
	attrs := attributesByKey(onlyCheckSpan(t, exporter).Attributes)
	if got, want := attrs["ext_authz.role"].AsString(), casbin.RoleKey("telemetry:read"); got != want {
		t.Errorf("span role = %q, want %q", got, want)
	}
}

func TestCheckAllowsLaterSubject(t *testing.T) {
	config := loadInputsConfig(t)
	service, exporter, metrics := newTracedService(t, config, compiledEnforcer(t, config), true)
	request := newInputRequest()
	setInputJWT(t, request, map[string]any{
		"iss": "https://idp.example.test/", "email": "ungranted@example.test", "email_verified": true,
		"realm_access": map[string]any{"roles": []any{"telemetry-reader"}}, "private_claim": "jwt-secret",
	})
	response, err := service.Check(context.Background(), request)
	if err != nil || response.GetOkResponse() == nil {
		t.Fatalf("Check() = %v, %v, want allow", response, err)
	}
	check := onlyCheckSpan(t, exporter)
	attrs := attributesByKey(check.Attributes)
	if got := attrs["ext_authz.matched_subject"].AsString(); got != casbin.SubjectKey(api.SubjectRef{
		Source: "primary", Kind: api.SubjectKindGroup, Namespace: "role", ID: "telemetry-reader",
	}) {
		t.Errorf("matched subject = %q, want telemetry-reader group", got)
	}
	wantSubjects := []string{
		casbin.SubjectKey(api.SubjectRef{Source: "primary", Kind: api.SubjectKindPrincipal, Namespace: "email", ID: "ungranted@example.test"}),
		casbin.SubjectKey(api.SubjectRef{Source: "primary", Kind: api.SubjectKindGroup, Namespace: "role", ID: "telemetry-reader"}),
	}
	if got := attrs["ext_authz.subject_keys"].AsStringSlice(); !slices.Equal(got, wantSubjects) {
		t.Errorf("subject keys = %v, want %v", got, wantSubjects)
	}
	if strings.Contains(fmt.Sprint(check), "jwt-secret") {
		t.Error("trace contains raw JWT claim")
	}
	if metricText := scrapeMetrics(t, metrics); !strings.Contains(metricText, `jwt_ext_authz_total{decision="allow",tenant="prod"} 1`) {
		t.Error("a check matching a later subject must increment the total counter once")
	}
}

func TestCheckSeparatesIssuers(t *testing.T) {
	for _, grant := range []string{"principal", "local group"} {
		t.Run(grant, func(t *testing.T) {
			config := loadInputsConfig(t)
			config.RoleMappings[1].Issuer = "https://partner.example.test/"
			config.RoleMappings[1].Subjects = config.RoleMappings[0].Subjects
			if grant == "principal" {
				config.Tenants[0].Grants = config.Tenants[0].Grants[:1]
			} else {
				config.Tenants[0].Grants = config.Tenants[0].Grants[1:]
			}
			service := NewService(config, compiledEnforcer(t, config),
				noop.NewTracerProvider().Tracer("test"), observability.NewMetrics(), false)
			for _, test := range []struct {
				issuer string
				code   codes.Code
			}{
				{issuer: config.RoleMappings[0].Issuer, code: codes.OK},
				{issuer: config.RoleMappings[1].Issuer, code: codes.PermissionDenied},
			} {
				request := newInputRequest()
				setInputJWT(t, request, map[string]any{
					"iss": test.issuer, "organization_id": "org/acme",
					"realm_access": map[string]any{"roles": []any{"telemetry-reader"}},
				})
				response, err := service.Check(t.Context(), request)
				if err != nil || response.GetStatus().GetCode() != int32(test.code) {
					t.Errorf("Check(issuer=%q) = %v, %v; want %s", test.issuer, response, err, test.code)
				}
			}
		})
	}
}

func TestCheckDeniesInvalidInputsAndMissingGrants(t *testing.T) {
	tests := []struct {
		name      string
		request   func() *authv3.CheckRequest
		body      string
		reason    string
		wantError string
	}{
		{
			name: "no grant",
			request: func() *authv3.CheckRequest {
				request := newInputRequest()
				setInputAttributes(t, request, map[string]any{"tenant_id": "other", "role": "telemetry:read"})
				return request
			},
			body: "Access denied", reason: "no_grant",
		},
		{
			name: "missing tenant",
			request: func() *authv3.CheckRequest {
				request := newInputRequest()
				setInputJWT(t, request, "not-json-secret")
				setInputAttributes(t, request, map[string]any{"role": "telemetry:read"})
				return request
			},
			body: "Invalid authorization context", reason: "invalid_tenant", wantError: "attributes.tenant: value is required",
		},
		{
			name: "missing JWT",
			request: func() *authv3.CheckRequest {
				request := newInputRequest()
				delete(request.Attributes.MetadataContext.FilterMetadata, "envoy.filters.http.jwt_authn")
				return request
			},
			body: "Invalid authorization context", reason: "invalid_jwt", wantError: "jwt: no non-empty source",
		},
		{
			name: "no usable subject",
			request: func() *authv3.CheckRequest {
				request := newInputRequest()
				setInputJWT(t, request, map[string]any{
					"iss": "https://idp.example.test/", "email": "reader@example.test", "email_verified": false,
				})
				return request
			},
			body: "Invalid authorization context", reason: "no_subjects", wantError: "jwt: no usable subjects",
		},
		{
			name: "missing role",
			request: func() *authv3.CheckRequest {
				request := newInputRequest()
				setInputAttributes(t, request, map[string]any{"tenant_id": "prod"})
				return request
			},
			body: "Invalid authorization context", reason: "invalid_role", wantError: "attributes.role: value is required",
		},
		{
			name: "missing attributes",
			request: func() *authv3.CheckRequest {
				request := newInputRequest()
				delete(request.Attributes.MetadataContext.FilterMetadata, "authz.test")
				return request
			},
			body: "Invalid authorization context", reason: "invalid_attributes", wantError: "attributes: no non-empty source",
		},
		{
			name: "unknown issuer",
			request: func() *authv3.CheckRequest {
				request := newInputRequest()
				setInputJWT(t, request, map[string]any{"iss": "https://unknown.example.test/", "organization_id": "org/acme"})
				return request
			},
			body: "Invalid authorization context", reason: "unknown_issuer", wantError: "jwt: no role mapping matches iss claim",
		},
		{
			name:      "nil request",
			request:   func() *authv3.CheckRequest { return nil },
			body:      "Invalid authorization context",
			reason:    "invalid_request",
			wantError: "check request is nil",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := loadInputsConfig(t)
			service, exporter, metrics := newTracedService(t, config, compiledEnforcer(t, config), false)
			response, err := service.Check(context.Background(), test.request())
			if err != nil {
				t.Fatalf("Check() error = %v", err)
			}
			check := onlyCheckSpan(t, exporter)
			expectDenied(t, response, check, test.body, test.reason)
			if test.wantError != "" {
				expectTraceError(t, check, test.wantError)
			} else if check.Status.Code == otelcodes.Error || len(check.Events) != 0 {
				t.Errorf("ordinary deny has an error: %v, %v", check.Status, check.Events)
			}
			if test.name == "no grant" {
				attrs := attributesByKey(check.Attributes)
				if got := attrs["ext_authz.tenant"].AsString(); got != "other" {
					t.Errorf("span tenant = %q, want other", got)
				}
				if got := attrs["ext_authz.subject_count"].AsInt64(); got != 1 {
					t.Errorf("subject count = %d, want 1", got)
				}
				if _, exists := attrs["ext_authz.subject_keys"]; exists {
					t.Error("default trace contains subject identifiers")
				}
			}
			if test.name == "no usable subject" {
				attrs := attributesByKey(check.Attributes)
				for key, want := range map[string]string{
					"ext_authz.tenant":     "prod",
					"ext_authz.role":       casbin.RoleKey("telemetry:read"),
					"ext_authz.jwt.issuer": "https://idp.example.test/",
				} {
					if got := attrs[key].AsString(); got != want {
						t.Errorf("span attribute %q = %q, want %q", key, got, want)
					}
				}
				if _, exists := attrs["ext_authz.subject_keys"]; exists {
					t.Error("trace has subject keys when none were resolved")
				}
			}
			tenant := "prod"
			switch test.reason {
			case "no_grant":
				tenant = "other"
			case "invalid_tenant", "invalid_attributes", "invalid_request":
				tenant = ""
			}
			metricText := scrapeMetrics(t, metrics)
			if !strings.Contains(metricText, fmt.Sprintf("jwt_ext_authz_total{decision=\"deny\",tenant=%q} 1", tenant)) {
				t.Errorf("metrics are missing the denied check counter: %s", metricText)
			}
			if test.wantError != "" {
				if !strings.Contains(metricText, fmt.Sprintf("jwt_ext_authz_errors_total{reason=%q,tenant=%q} 1", test.reason, tenant)) {
					t.Errorf("metrics are missing the %s error counter: %s", test.reason, metricText)
				}
			} else if strings.Contains(metricText, "jwt_ext_authz_errors_total{") {
				t.Error("a normal denial must not increment the error counter")
			}
		})
	}
}

func TestCheckEnforcerErrorHardStops(t *testing.T) {
	config := loadInputsConfig(t)
	enforcer := &failingEnforcer{}
	service, exporter, metrics := newTracedService(t, config, enforcer, false)
	request := newInputRequest()
	setInputJWT(t, request, map[string]any{
		"iss": "https://idp.example.test/", "organization_id": "org/acme",
		"email": "reader@example.test", "email_verified": true,
	})
	response, err := service.Check(context.Background(), request)
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	check := onlyCheckSpan(t, exporter)
	expectDenied(t, response, check, "Access denied", "evaluation_error")
	if enforcer.calls != 1 {
		t.Errorf("enforcer calls = %d, want 1", enforcer.calls)
	}
	expectTraceError(t, check, "policy evaluation failed")
	metricText := scrapeMetrics(t, metrics)
	for _, line := range []string{
		`jwt_ext_authz_total{decision="deny",tenant="prod"} 1`,
		`jwt_ext_authz_errors_total{reason="evaluation_error",tenant="prod"} 1`,
	} {
		if !strings.Contains(metricText, line) {
			t.Errorf("policy evaluation failure metrics missing %q", line)
		}
	}
	if _, exists := attributesByKey(check.Attributes)["ext_authz.error_subject"]; exists {
		t.Error("default error trace contains a subject identifier")
	}

}

func TestCheckConcurrent(t *testing.T) {
	config := loadInputsConfig(t)
	metrics := observability.NewMetrics()
	service := NewService(config, compiledEnforcer(t, config), noop.NewTracerProvider().Tracer("test"), metrics, false)
	groupRequest := newInputRequest()
	setInputJWT(t, groupRequest, map[string]any{
		"iss": "https://idp.example.test/", "realm_access": map[string]any{"roles": []any{"telemetry-reader"}},
	})
	deniedRequest := newInputRequest()
	setInputJWT(t, deniedRequest, map[string]any{
		"iss": "https://idp.example.test/", "organization_id": "org/ungranted",
	})
	invalidRequest := newInputRequest()
	setInputAttributes(t, invalidRequest, map[string]any{"role": "telemetry:read"})
	cases := []struct {
		request *authv3.CheckRequest
		code    codes.Code
	}{
		{newInputRequest(), codes.OK},
		{groupRequest, codes.OK},
		{deniedRequest, codes.PermissionDenied},
		{invalidRequest, codes.PermissionDenied},
	}
	var checks sync.WaitGroup
	for range 8 {
		checks.Go(func() {
			for range 10 {
				for _, test := range cases {
					response, err := service.Check(context.Background(), test.request)
					if err != nil || response.GetStatus().GetCode() != int32(test.code) {
						t.Errorf("concurrent Check() = %v, %v; want %s", response, err, test.code)
						return
					}
				}
			}
		})
	}
	checks.Wait()
	metricText := scrapeMetrics(t, metrics)
	for _, line := range []string{
		`jwt_ext_authz_total{decision="allow",tenant="prod"} 160`,
		`jwt_ext_authz_total{decision="deny",tenant="prod"} 80`,
		`jwt_ext_authz_total{decision="deny",tenant=""} 80`,
		`jwt_ext_authz_errors_total{reason="invalid_tenant",tenant=""} 80`,
	} {
		if !slices.Contains(strings.Split(metricText, "\n"), line) {
			t.Errorf("concurrent check metrics missing %q", line)
		}
	}
}

func TestNewServicePanicsWithoutEnforcer(t *testing.T) {
	for _, test := range []struct {
		name     string
		enforcer policyEnforcer
	}{
		{name: "nil interface"},
		{name: "nil Casbin pointer", enforcer: (*casbinv2.Enforcer)(nil)},
	} {
		t.Run(test.name, func(t *testing.T) {
			defer func() {
				if got := recover(); got != "policy enforcer must not be nil" {
					t.Errorf("NewService panic = %v, want a missing enforcer panic", got)
				}
			}()
			NewService(api.API{}, test.enforcer, nil, nil, false)
		})
	}
}

type failingEnforcer struct {
	calls int
}

func TestInputErrorReason(t *testing.T) {
	for _, test := range []struct {
		err  error
		want string
	}{
		{err: ErrInvalidRequest, want: "invalid_request"},
		{err: ErrInvalidAttributes, want: "invalid_attributes"},
		{err: ErrInvalidTenant, want: "invalid_tenant"},
		{err: ErrInvalidRole, want: "invalid_role"},
		{err: ErrInvalidJWT, want: "invalid_jwt"},
		{err: ErrUnknownIssuer, want: "unknown_issuer"},
		{err: ErrNoSubjects, want: "no_subjects"},
		{err: errors.New(ErrInvalidJWT.Error()), want: "evaluation_error"},
	} {
		t.Run(test.want+"/"+test.err.Error(), func(t *testing.T) {
			wrapped := fmt.Errorf("resolver: %w", fmt.Errorf("metadata: %w", test.err))
			if got := inputErrorReason(wrapped).String(); got != test.want {
				t.Errorf("input error reason = %q, want %q", got, test.want)
			}
		})
	}
}

func (e *failingEnforcer) Enforce(...any) (bool, error) {
	e.calls++
	return false, errors.New("policy matcher failed")
}

func newTracedService(t *testing.T, config api.API, enforcer policyEnforcer, includeSubjects bool) (*Service, *tracetest.InMemoryExporter, *observability.Metrics) {
	t.Helper()
	exporter := tracetest.NewInMemoryExporter()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	t.Cleanup(func() {
		if err := provider.Shutdown(context.Background()); err != nil {
			t.Errorf("shut down tracer: %v", err)
		}
	})
	metrics := observability.NewMetrics()
	return NewService(config, enforcer, provider.Tracer("test"), metrics, includeSubjects), exporter, metrics
}

func compiledEnforcer(t testing.TB, config api.API) *casbinv2.Enforcer {
	t.Helper()
	model, policy, err := casbin.Compile(config)
	if err != nil {
		t.Fatalf("compile policy: %v", err)
	}
	enforcer, err := casbin.NewEnforcer(model, policy, casbin.DefaultMaxHierarchyLevel)
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}
	return enforcer
}

func onlyCheckSpan(t *testing.T, exporter *tracetest.InMemoryExporter) tracetest.SpanStub {
	t.Helper()
	spans := exporter.GetSpans()
	if len(spans) != 1 || spans[0].Name != "ext_authz.Check" {
		t.Fatalf("recorded spans = %v, want one ext_authz.Check span", spans)
	}
	return spans[0]
}

func attributesByKey(attrs []attribute.KeyValue) map[string]attribute.Value {
	byKey := make(map[string]attribute.Value, len(attrs))
	for _, attr := range attrs {
		byKey[string(attr.Key)] = attr.Value
	}
	return byKey
}

func expectDenied(t *testing.T, response *authv3.CheckResponse, check tracetest.SpanStub, body, reason string) {
	t.Helper()
	if response.GetStatus().GetCode() != int32(codes.PermissionDenied) || response.GetDeniedResponse() == nil || response.GetErrorResponse() != nil {
		t.Fatalf("Check() response = %v, want a normal deny", response)
	}
	denied := response.GetDeniedResponse()
	if denied.GetStatus().GetCode() != typev3.StatusCode_Forbidden || denied.GetBody() != body {
		t.Errorf("denied response = %v, want 403 with %q", denied, body)
	}
	if got := attributesByKey(check.Attributes)["ext_authz.reason"].AsString(); got != reason {
		t.Errorf("span reason = %q, want %q", got, reason)
	}
	if got := attributesByKey(check.Attributes)["ext_authz.decision"].AsString(); got != "deny" {
		t.Errorf("span decision = %q, want deny", got)
	}
	for _, header := range denied.GetHeaders() {
		if header.GetHeader().GetKey() == "x-rhobs-authz-trace-id" {
			t.Error("denied response includes a custom trace ID header")
		}
	}
}

func expectTraceError(t *testing.T, check tracetest.SpanStub, message string) {
	t.Helper()
	if check.Status.Code != otelcodes.Error {
		t.Errorf("span status = %v, want error", check.Status)
	}
	if len(check.Events) != 1 || check.Events[0].Name != "exception" {
		t.Fatalf("span events = %v, want one error event", check.Events)
	}
	if got := attributesByKey(check.Events[0].Attributes)["exception.message"].AsString(); !strings.Contains(got, message) {
		t.Errorf("trace error = %q, want %q", got, message)
	}
}

func scrapeMetrics(t *testing.T, metrics *observability.Metrics) string {
	t.Helper()
	recorder := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("metrics status = %d, want 200", recorder.Code)
	}
	return recorder.Body.String()
}
