package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	collectortracev1 "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonv1 "go.opentelemetry.io/proto/otlp/common/v1"
	tracev1 "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/structpb"

	"rhobs-authz-new/internal/pkg/observability"
)

const (
	integrationAPIConfigPath = "testdata/integration.api.yaml"
	integrationServiceName   = "rhobs-authz-test"
	integrationParentSpanID  = "bbbbbbbbbbbbbbbb"

	metricsReadRole  = "role/metrics:read"
	metricsWriteRole = "role/metrics:write"
	logsReadRole     = "role/logs:read"
	logsWriteRole    = "role/logs:write"

	organizationSubject = "subject/principal/organization/org%2Facme"
	writerGroupSubject  = "subject/group/role/metrics-writer"
)

type traceCollector struct {
	collectortracev1.UnimplementedTraceServiceServer
	exports chan *collectortracev1.ExportTraceServiceRequest
}

func (c *traceCollector) Export(_ context.Context, request *collectortracev1.ExportTraceServiceRequest) (*collectortracev1.ExportTraceServiceResponse, error) {
	c.exports <- request
	return &collectortracev1.ExportTraceServiceResponse{}, nil
}

type integrationServer struct {
	grpcListener net.Listener
	httpListener net.Listener
	client       authv3.AuthorizationClient
	httpClient   *http.Client
	adminURL     string
	cancel       context.CancelFunc
	done         chan error
}

type checkScenario struct {
	name           string
	change         func(*testing.T, *authv3.CheckRequest)
	allowed        bool
	reason         string
	role           string
	matchedSubject string
	subjectKeys    []string
	tenant         string
	issuer         string
	path           string
	noHTTP         bool
}

func TestIntegrationChecksMetricsProbesAndOTLP(t *testing.T) {
	collector, traceConfig := startTraceCollector(t)
	server := startIntegrationServer(t, traceConfig)

	if status, _ := getHTTP(t, server.httpClient, server.adminURL+"/livez"); status != http.StatusOK {
		t.Errorf("liveness status = %d, want 200", status)
	}
	if status, _ := getHTTP(t, server.httpClient, server.adminURL+"/missing"); status != http.StatusNotFound {
		t.Errorf("unknown admin route status = %d, want 404", status)
	}

	scenarios := integrationCheckScenarios()
	expectedSpans := make(map[string]checkScenario, len(scenarios))
	var allowed, denied int
	for index, scenario := range scenarios {
		traceID := fmt.Sprintf("%032x", index+1)
		expectedSpans[traceID] = scenario
		t.Run(scenario.name, func(t *testing.T) {
			request := newIntegrationRequest(t)
			if scenario.change != nil {
				scenario.change(t, request)
			}
			response := server.check(t, request, traceID)
			assertCheckResponse(t, response, scenario, traceID)
		})
		if scenario.allowed {
			allowed++
		} else {
			denied++
		}
	}

	status, metrics := getHTTP(t, server.httpClient, server.adminURL+"/metrics")
	if status != http.StatusOK {
		t.Fatalf("metrics status = %d, want 200", status)
	}
	for _, line := range []string{
		fmt.Sprintf("ext_authz_checks_total{decision=\"allow\"} %d", allowed),
		fmt.Sprintf("ext_authz_checks_total{decision=\"deny\"} %d", denied),
		fmt.Sprintf("ext_authz_check_duration_seconds_count %d", len(scenarios)),
	} {
		if !slices.Contains(strings.Split(metrics, "\n"), line) {
			t.Errorf("metrics missing %q:\n%s", line, metrics)
		}
	}

	if err := server.stop(t); err != nil {
		t.Fatalf("server stopped with error: %v", err)
	}
	spans := exportedChecks(t, collector)
	if len(spans) != len(expectedSpans) {
		t.Errorf("exported %d Check spans, want %d", len(spans), len(expectedSpans))
	}
	for traceID, scenario := range expectedSpans {
		span := spans[traceID]
		if span == nil {
			t.Errorf("%s: no exported Check span for trace %s", scenario.name, traceID)
			continue
		}
		t.Run(scenario.name+" trace", func(t *testing.T) {
			assertExportedCheck(t, span, scenario, traceID)
		})
	}
}

func integrationCheckScenarios() []checkScenario {
	return []checkScenario{
		{
			name:    "principal route",
			allowed: true, reason: "matched_grant", role: metricsReadRole,
			matchedSubject: organizationSubject, tenant: "prod-west",
		},
		{
			name: "HEAD route",
			change: func(_ *testing.T, request *authv3.CheckRequest) {
				request.Attributes.Request.Http.Method = "HEAD"
			},
			allowed: true, reason: "matched_grant", role: metricsReadRole,
			matchedSubject: organizationSubject,
		},
		{
			name: "placeholder route and query string",
			change: func(_ *testing.T, request *authv3.CheckRequest) {
				request.Attributes.Request.Http.Path = "/api/v1/metrics/42?token=query-secret"
			},
			allowed: true, reason: "matched_grant", role: metricsReadRole,
			matchedSubject: organizationSubject, path: "/api/v1/metrics/42",
		},
		{
			name: "later JWT group subject",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				request.Attributes.Request.Http.Method = "POST"
				setIntegrationJWT(t, request, map[string]any{
					"iss":             "https://idp.example.test/",
					"organization_id": "org/other",
					"realm_access": map[string]any{
						"roles": []any{"other", "metrics-writer", "metrics-writer", 7},
					},
				})
			},
			allowed: true, reason: "matched_grant", role: metricsWriteRole,
			matchedSubject: writerGroupSubject,
			subjectKeys: []string{
				"subject/principal/organization/org%2Fother",
				"subject/group/role/other",
				writerGroupSubject,
			},
		},
		{
			name: "nested local group",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				request.Attributes.Request.Http.Path = "/api/v1/logs/log-1"
				setIntegrationJWT(t, request, map[string]any{
					"iss":          "https://idp.example.test/",
					"realm_access": map[string]any{"roles": []any{"logs-reader"}},
				})
			},
			allowed: true, reason: "matched_grant", role: logsReadRole,
			matchedSubject: "subject/group/role/logs-reader",
		},
		{
			name: "local group principal",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				request.Attributes.Request.Http.Path = "/api/v1/logs/log-1"
				setIntegrationJWT(t, request, map[string]any{
					"iss": "https://idp.example.test/", "user_id": "u123",
				})
			},
			allowed: true, reason: "matched_grant", role: logsReadRole,
			matchedSubject: "subject/principal/user/u123",
		},
		{
			name: "verified email",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				setIntegrationJWT(t, request, map[string]any{
					"iss": "https://idp.example.test/", "organization_id": "org/other",
					"email": "reader@example.test", "email_verified": true,
				})
			},
			allowed: true, reason: "matched_grant", role: metricsReadRole,
			matchedSubject: "subject/principal/email/reader@example.test",
		},
		{
			name: "partner issuer",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				setIntegrationJWT(t, request, map[string]any{
					"iss": "https://partner.example.test/", "account_id": "partner-account",
				})
			},
			allowed: true, reason: "matched_grant", role: metricsReadRole,
			matchedSubject: "subject/principal/partner/partner-account",
			issuer:         "https://partner.example.test/",
		},
		{
			name: "fallback tenant and JSON JWT",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				delete(request.Attributes.ContextExtensions, "tenant")
				setIntegrationTenantMetadata(t, request, "prod-west")
				setIntegrationJWT(t, request, "{\"iss\":\"https://idp.example.test/\",\"organization_id\":\"org/acme\"}")
			},
			allowed: true, reason: "matched_grant", role: metricsReadRole,
			matchedSubject: organizationSubject, tenant: "prod-west",
		},
		{
			name: "first non-empty sources win",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				request.Attributes.Request.Http.Method = "POST"
				request.Attributes.Request.Http.Path = "/api/v1/metrics/query?token=query-secret"
				request.Attributes.Request.Http.Headers = map[string]string{
					"Authorization": "Bearer header-secret",
				}
				setIntegrationTenantMetadata(t, request, "sandbox")
				setIntegrationJWTContext(t, request, map[string]any{
					"iss": "https://idp.example.test/", "organization_id": "org/acme",
					"realm_access": map[string]any{"roles": []any{"metrics-writer"}},
					"private":      "jwt-secret",
				})
			},
			allowed: true, reason: "matched_grant", role: metricsWriteRole,
			matchedSubject: writerGroupSubject, tenant: "prod-west",
			path: "/api/v1/metrics/query",
		},
		{
			name: "direct role without a route",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				request.Attributes.Request = nil
				request.Attributes.ContextExtensions["resource"] = "logs"
				request.Attributes.ContextExtensions["action"] = "write"
				setIntegrationJWT(t, request, map[string]any{
					"iss": "https://idp.example.test/", "user_id": "direct-user",
				})
			},
			allowed: true, reason: "matched_grant", role: logsWriteRole,
			matchedSubject: "subject/principal/user/direct-user", noHTTP: true,
		},
		{
			name: "different role granted in sandbox",
			change: func(_ *testing.T, request *authv3.CheckRequest) {
				request.Attributes.ContextExtensions["tenant"] = "sandbox"
				request.Attributes.Request.Http.Method = "POST"
			},
			allowed: true, reason: "matched_grant", role: metricsWriteRole,
			matchedSubject: organizationSubject, tenant: "sandbox",
		},
		{
			name: "role has no grant",
			change: func(_ *testing.T, request *authv3.CheckRequest) {
				request.Attributes.Request.Http.Method = "POST"
			},
			reason: "no_grant", role: metricsWriteRole,
		},
		{
			name: "grant is tenant scoped",
			change: func(_ *testing.T, request *authv3.CheckRequest) {
				request.Attributes.ContextExtensions["tenant"] = "sandbox"
			},
			reason: "no_grant", role: metricsReadRole, tenant: "sandbox",
		},
		{
			name: "direct inputs override HTTP route",
			change: func(_ *testing.T, request *authv3.CheckRequest) {
				request.Attributes.ContextExtensions["resource"] = "metrics"
				request.Attributes.ContextExtensions["action"] = "write"
			},
			reason: "no_grant", role: metricsWriteRole,
		},
		{
			name: "unverified email has no grant",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				setIntegrationJWT(t, request, map[string]any{
					"iss": "https://idp.example.test/", "organization_id": "org/other",
					"email": "reader@example.test", "email_verified": false,
				})
			},
			reason: "no_grant", role: metricsReadRole,
			subjectKeys: []string{"subject/principal/organization/org%2Fother"},
		},
		{
			name: "missing tenant",
			change: func(_ *testing.T, request *authv3.CheckRequest) {
				delete(request.Attributes.ContextExtensions, "tenant")
			},
			reason: "invalid_context",
		},
		{
			name: "missing JWT",
			change: func(_ *testing.T, request *authv3.CheckRequest) {
				delete(request.Attributes.MetadataContext.FilterMetadata, "envoy.filters.http.jwt_authn")
			},
			reason: "invalid_context", role: metricsReadRole,
		},
		{
			name: "malformed preferred JWT",
			change: func(_ *testing.T, request *authv3.CheckRequest) {
				request.Attributes.ContextExtensions["jwt_payload"] = "not-json-secret"
			},
			reason: "invalid_context", role: metricsReadRole,
		},
		{
			name: "unknown JWT issuer",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				setIntegrationJWT(t, request, map[string]any{
					"iss": "https://unknown.example.test/", "organization_id": "org/acme",
				})
			},
			reason: "invalid_context", role: metricsReadRole,
		},
		{
			name: "no usable subject",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				setIntegrationJWT(t, request, map[string]any{
					"iss":   "https://idp.example.test/",
					"email": "reader@example.test", "email_verified": false,
				})
			},
			reason: "invalid_context", role: metricsReadRole,
		},
		{
			name: "partial direct input",
			change: func(_ *testing.T, request *authv3.CheckRequest) {
				request.Attributes.ContextExtensions["resource"] = "metrics"
			},
			reason: "invalid_context",
		},
		{
			name: "unknown direct action",
			change: func(_ *testing.T, request *authv3.CheckRequest) {
				request.Attributes.ContextExtensions["resource"] = "metrics"
				request.Attributes.ContextExtensions["action"] = "delete"
			},
			reason: "invalid_context",
		},
		{
			name: "unmatched HTTP method",
			change: func(_ *testing.T, request *authv3.CheckRequest) {
				request.Attributes.Request.Http.Method = "PATCH"
			},
			reason: "invalid_context",
		},
		{
			name: "relative HTTP path",
			change: func(_ *testing.T, request *authv3.CheckRequest) {
				request.Attributes.Request.Http.Path = "api/v1/metrics/query"
			},
			reason: "invalid_context",
		},
	}
}

func TestIntegrationStopsWhenListenerFails(t *testing.T) {
	_, traceConfig := startTraceCollector(t)
	for _, component := range []string{"gRPC", "HTTP"} {
		t.Run(component, func(t *testing.T) {
			server := startIntegrationServer(t, traceConfig)
			var listener net.Listener
			if component == "gRPC" {
				listener = server.grpcListener
			} else {
				listener = server.httpListener
			}
			if err := listener.Close(); err != nil {
				t.Fatalf("close %s listener: %v", component, err)
			}
			err := server.wait(t)
			if err == nil || !strings.Contains(err.Error(), component+" server stopped:") {
				t.Errorf("server error = %v, want unexpected %s stop", err, component)
			}
		})
	}
}

func TestRunReportsBusyListeners(t *testing.T) {
	busy := listenOnLocalPort(t)
	for _, test := range []struct {
		name     string
		grpcAddr string
		httpAddr string
		want     string
	}{
		{name: "gRPC", grpcAddr: busy.Addr().String(), httpAddr: "127.0.0.1:0", want: "listen for gRPC checks"},
		{name: "HTTP", grpcAddr: "127.0.0.1:0", httpAddr: busy.Addr().String(), want: "listen for HTTP probes and metrics"},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := Run(context.Background(), Config{
				APIConfigPath: integrationAPIConfigPath,
				GRPCAddr:      test.grpcAddr,
				HTTPAddr:      test.httpAddr,
				Trace: observability.TraceConfig{
					ServiceName: integrationServiceName,
					Endpoint:    "127.0.0.1:4317",
					Insecure:    true,
					Timeout:     time.Second,
					SampleRatio: 1,
				},
			})
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("Run() error = %v, want %q", err, test.want)
			}
		})
	}
}

func startTraceCollector(t *testing.T) (*traceCollector, observability.TraceConfig) {
	t.Helper()
	listener := listenOnLocalPort(t)
	collector := &traceCollector{exports: make(chan *collectortracev1.ExportTraceServiceRequest, 64)}
	collectorServer := grpc.NewServer()
	collectortracev1.RegisterTraceServiceServer(collectorServer, collector)
	go func() { _ = collectorServer.Serve(listener) }()
	t.Cleanup(collectorServer.Stop)
	return collector, observability.TraceConfig{
		ServiceName: integrationServiceName,
		Endpoint:    listener.Addr().String(),
		Insecure:    true,
		Timeout:     3 * time.Second,
		SampleRatio: 1,
	}
}

func startIntegrationServer(t *testing.T, traceConfig observability.TraceConfig) *integrationServer {
	t.Helper()
	authorization, err := prepareAuthorization(integrationAPIConfigPath)
	if err != nil {
		t.Fatalf("prepare integration authorization: %v", err)
	}
	grpcListener := listenOnLocalPort(t)
	httpListener := listenOnLocalPort(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, grpcListener, httpListener, traceConfig, authorization)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("server cleanup: %v", err)
			}
		case <-time.After(7 * time.Second):
			t.Error("server did not stop")
		}
	})

	httpClient := &http.Client{Timeout: time.Second}
	adminURL := "http://" + httpListener.Addr().String()
	waitForReadiness(t, httpClient, adminURL+"/readyz")
	conn, err := grpc.NewClient(grpcListener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("create gRPC client: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &integrationServer{
		grpcListener: grpcListener,
		httpListener: httpListener,
		client:       authv3.NewAuthorizationClient(conn),
		httpClient:   httpClient,
		adminURL:     adminURL,
		cancel:       cancel,
		done:         done,
	}
}

func (s *integrationServer) check(t *testing.T, request *authv3.CheckRequest, traceID string) *authv3.CheckResponse {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, "traceparent", "00-"+traceID+"-"+integrationParentSpanID+"-01")
	response, err := s.client.Check(ctx, request)
	if err != nil {
		t.Fatalf("Check() gRPC error = %v", err)
	}
	return response
}

func (s *integrationServer) stop(t *testing.T) error {
	t.Helper()
	s.cancel()
	return s.wait(t)
}

func (s *integrationServer) wait(t *testing.T) error {
	t.Helper()
	select {
	case err := <-s.done:
		return err
	case <-time.After(7 * time.Second):
		t.Fatal("server did not stop")
		return nil
	}
}

func newIntegrationRequest(t *testing.T) *authv3.CheckRequest {
	t.Helper()
	return &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		ContextExtensions: map[string]string{"tenant": "prod-west"},
		MetadataContext: &corev3.Metadata{FilterMetadata: map[string]*structpb.Struct{
			"envoy.filters.http.jwt_authn": newMetadataStruct(t, map[string]any{
				"rhobs_authz": map[string]any{
					"iss": "https://idp.example.test/", "organization_id": "org/acme",
				},
			}),
		}},
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
			Method: "GET", Path: "/api/v1/metrics/query",
		}},
	}}
}

func setIntegrationJWT(t *testing.T, request *authv3.CheckRequest, payload any) {
	t.Helper()
	request.Attributes.MetadataContext.FilterMetadata["envoy.filters.http.jwt_authn"] =
		newMetadataStruct(t, map[string]any{"rhobs_authz": payload})
}

func setIntegrationJWTContext(t *testing.T, request *authv3.CheckRequest, claims map[string]any) {
	t.Helper()
	encoded, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("encode JWT claims: %v", err)
	}
	request.Attributes.ContextExtensions["jwt_payload"] = string(encoded)
}

func setIntegrationTenantMetadata(t *testing.T, request *authv3.CheckRequest, tenant any) {
	t.Helper()
	request.Attributes.MetadataContext.FilterMetadata["authz.test"] =
		newMetadataStruct(t, map[string]any{"tenant": tenant})
}

func newMetadataStruct(t *testing.T, values map[string]any) *structpb.Struct {
	t.Helper()
	object, err := structpb.NewStruct(values)
	if err != nil {
		t.Fatalf("create dynamic metadata: %v", err)
	}
	return object
}

func assertCheckResponse(t *testing.T, response *authv3.CheckResponse, scenario checkScenario, traceID string) {
	t.Helper()
	if scenario.allowed {
		if response.GetStatus().GetCode() != int32(codes.OK) ||
			response.GetOkResponse() == nil || response.GetDeniedResponse() != nil {
			t.Errorf("Check() response = %v, want allow", response)
		}
		return
	}

	body := "Access denied"
	if scenario.reason == "invalid_context" {
		body = "Invalid authorization context"
	}
	denied := response.GetDeniedResponse()
	if response.GetStatus().GetCode() != int32(codes.PermissionDenied) ||
		response.GetStatus().GetMessage() != body ||
		denied.GetStatus().GetCode() != typev3.StatusCode_Forbidden ||
		denied.GetBody() != body {
		t.Errorf("Check() response = %v, want HTTP 403 with %q", response, body)
	}
	var traceHeader string
	for _, header := range denied.GetHeaders() {
		if header.GetHeader().GetKey() == "x-rhobs-authz-trace-id" {
			traceHeader = header.GetHeader().GetValue()
		}
	}
	if traceHeader != traceID {
		t.Errorf("denied trace ID = %q, want %q", traceHeader, traceID)
	}
}

func exportedChecks(t *testing.T, collector *traceCollector) map[string]*tracev1.Span {
	t.Helper()
	checks := make(map[string]*tracev1.Span)
	for {
		select {
		case export := <-collector.exports:
			for _, resourceSpans := range export.GetResourceSpans() {
				resource := exportedAttributes(resourceSpans.GetResource().GetAttributes())
				if name := resource["service.name"].GetStringValue(); name != integrationServiceName {
					t.Errorf("exported service name = %q, want %q", name, integrationServiceName)
				}
				for _, scopeSpans := range resourceSpans.GetScopeSpans() {
					for _, span := range scopeSpans.GetSpans() {
						if span.GetName() != "ext_authz.Check" {
							t.Errorf("exported span name = %q, want ext_authz.Check", span.GetName())
							continue
						}
						traceID := hex.EncodeToString(span.GetTraceId())
						if checks[traceID] != nil {
							t.Errorf("duplicate Check span for trace %s", traceID)
						}
						checks[traceID] = span
					}
				}
			}
		default:
			return checks
		}
	}
}

func exportedAttributes(attributes []*commonv1.KeyValue) map[string]*commonv1.AnyValue {
	byKey := make(map[string]*commonv1.AnyValue, len(attributes))
	for _, attribute := range attributes {
		byKey[attribute.GetKey()] = attribute.GetValue()
	}
	return byKey
}

func assertExportedCheck(t *testing.T, span *tracev1.Span, scenario checkScenario, traceID string) {
	t.Helper()
	if got := hex.EncodeToString(span.GetTraceId()); got != traceID {
		t.Errorf("span trace ID = %q, want %q", got, traceID)
	}
	if got := hex.EncodeToString(span.GetParentSpanId()); got != integrationParentSpanID {
		t.Errorf("span parent ID = %q, want %q", got, integrationParentSpanID)
	}
	if span.GetKind() != tracev1.Span_SPAN_KIND_SERVER {
		t.Errorf("span kind = %v, want server", span.GetKind())
	}

	attributes := exportedAttributes(span.GetAttributes())
	decision := "deny"
	if scenario.allowed {
		decision = "allow"
	}
	for key, want := range map[string]string{
		"ext_authz.decision": decision,
		"ext_authz.reason":   scenario.reason,
	} {
		if got := attributes[key].GetStringValue(); got != want {
			t.Errorf("span %s = %q, want %q", key, got, want)
		}
	}
	for key, want := range map[string]string{
		"ext_authz.role":            scenario.role,
		"ext_authz.tenant":          scenario.tenant,
		"ext_authz.jwt.issuer":      scenario.issuer,
		"ext_authz.matched_subject": scenario.matchedSubject,
		"url.path":                  scenario.path,
	} {
		if want != "" && attributes[key].GetStringValue() != want {
			t.Errorf("span %s = %q, want %q", key, attributes[key].GetStringValue(), want)
		}
	}
	if !scenario.allowed {
		if _, exists := attributes["ext_authz.matched_subject"]; exists {
			t.Error("denied span has a matched subject")
		}
	}
	if scenario.subjectKeys != nil {
		var subjects []string
		for _, value := range attributes["ext_authz.subject_keys"].GetArrayValue().GetValues() {
			subjects = append(subjects, value.GetStringValue())
		}
		if !slices.Equal(subjects, scenario.subjectKeys) {
			t.Errorf("span subjects = %v, want %v", subjects, scenario.subjectKeys)
		}
	}
	if scenario.noHTTP {
		for _, key := range []string{"http.request.method", "url.path"} {
			if _, exists := attributes[key]; exists {
				t.Errorf("direct Check span has %s", key)
			}
		}
	}
	if scenario.reason == "invalid_context" {
		if span.GetStatus().GetCode() != tracev1.Status_STATUS_CODE_ERROR ||
			span.GetStatus().GetMessage() != "input resolution failed" ||
			len(span.GetEvents()) == 0 {
			t.Errorf("invalid context span status = %v, events = %v", span.GetStatus(), span.GetEvents())
		}
	} else if span.GetStatus().GetCode() == tracev1.Status_STATUS_CODE_ERROR || len(span.GetEvents()) != 0 {
		t.Errorf("normal decision span has error status = %v, events = %v", span.GetStatus(), span.GetEvents())
	}
	for _, secret := range []string{"query-secret", "header-secret", "jwt-secret", "not-json-secret"} {
		if strings.Contains(fmt.Sprint(span), secret) {
			t.Errorf("span contains %q", secret)
		}
	}
}

func listenOnLocalPort(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on local port: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener
}

func waitForReadiness(t *testing.T, client *http.Client, url string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		response, err := client.Get(url)
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("readiness probe did not become healthy")
}

func getHTTP(t *testing.T, client *http.Client, url string) (int, string) {
	t.Helper()
	response, err := client.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read %s: %v", url, err)
	}
	return response.StatusCode, string(body)
}
