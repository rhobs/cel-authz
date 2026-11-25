package server

import (
	"context"
	"encoding/hex"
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

	"rhobs-ext-authz/internal/pkg/casbin"
	"rhobs-ext-authz/internal/pkg/observability"
)

const (
	integrationAPIConfigPath = "testdata/integration.api.yaml"
	integrationServiceName   = "rhobs-ext-authz-test"
	integrationParentSpanID  = "bbbbbbbbbbbbbbbb"

	metricsReadRole  = "role/metrics:read"
	metricsWriteRole = "role/metrics:write"
	logsReadRole     = "role/logs:read"
	logsWriteRole    = "role/logs:write"

	organizationSubject = "subject/primary/principal/organization/org%2Facme"
	writerGroupSubject  = "subject/primary/group/role/metrics-writer"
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
	noHTTP         bool
	invalidInputs  bool
	noTenant       bool
}

func TestIntegrationChecksMetricsProbesAndOTLP(t *testing.T) {
	for _, includeSubjects := range []bool{false, true} {
		t.Run(fmt.Sprintf("include_subjects=%t", includeSubjects), func(t *testing.T) {
			testIntegrationChecksMetricsProbesAndOTLP(t, includeSubjects)
		})
	}
}

func testIntegrationChecksMetricsProbesAndOTLP(t *testing.T, includeSubjects bool) {
	collector, traceConfig := startTraceCollector(t)
	traceConfig.IncludeSubjects = includeSubjects
	server := startIntegrationServer(t, traceConfig)

	if status, _ := getHTTP(t, server.httpClient, server.adminURL+"/livez"); status != http.StatusOK {
		t.Errorf("liveness status = %d, want 200", status)
	}
	if status, _ := getHTTP(t, server.httpClient, server.adminURL+"/missing"); status != http.StatusNotFound {
		t.Errorf("unknown admin route status = %d, want 404", status)
	}

	scenarios := integrationCheckScenarios()
	expectedSpans := make(map[string]checkScenario, len(scenarios))
	expectedChecks := make(map[[2]string]int)
	expectedErrors := make(map[[2]string]int)
	for index, scenario := range scenarios {
		traceID := fmt.Sprintf("%032x", index+1)
		expectedSpans[traceID] = scenario
		t.Run(scenario.name, func(t *testing.T) {
			request := newIntegrationRequest(t)
			if scenario.change != nil {
				scenario.change(t, request)
			}
			response := server.check(t, request, traceID)
			assertCheckResponse(t, response, scenario)
		})
		tenant := scenario.tenant
		if tenant == "" {
			tenant = "prod-west"
		}
		if scenario.noTenant {
			tenant = ""
		}
		decision := "deny"
		if scenario.allowed {
			decision = "allow"
		}
		expectedChecks[[2]string{decision, tenant}]++
		if scenario.invalidInputs {
			expectedErrors[[2]string{scenario.reason, tenant}]++
		}
	}

	status, metrics := getHTTP(t, server.httpClient, server.adminURL+"/metrics")
	if status != http.StatusOK {
		t.Fatalf("metrics status = %d, want 200", status)
	}
	for result, count := range expectedChecks {
		line := fmt.Sprintf("jwt_ext_authz_total{decision=%q,tenant=%q} %d", result[0], result[1], count)
		if !slices.Contains(strings.Split(metrics, "\n"), line) {
			t.Errorf("metrics missing %q:\n%s", line, metrics)
		}
	}
	for result, count := range expectedErrors {
		line := fmt.Sprintf("jwt_ext_authz_errors_total{reason=%q,tenant=%q} %d", result[0], result[1], count)
		if !slices.Contains(strings.Split(metrics, "\n"), line) {
			t.Errorf("metrics missing %q:\n%s", line, metrics)
		}
	}
	if got := strings.Count(metrics, "\njwt_ext_authz_errors_total{"); got != len(expectedErrors) {
		t.Errorf("metrics have %d error series, want %d", got, len(expectedErrors))
	}
	for _, removed := range []string{"ext_authz_checks_total", "ext_authz_check_duration_seconds"} {
		if strings.Contains(metrics, removed) {
			t.Errorf("metrics still expose %s", removed)
		}
	}
	for _, retained := range []string{"go_goroutines ", "process_start_time_seconds "} {
		if !strings.Contains(metrics, retained) {
			t.Errorf("metrics are missing %s", retained)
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
			assertExportedCheck(t, span, scenario, traceID, includeSubjects)
		})
	}
}

func integrationCheckScenarios() []checkScenario {
	return []checkScenario{
		{
			name:    "role from attributes",
			allowed: true, reason: "matched_grant", role: metricsReadRole,
			matchedSubject: organizationSubject, tenant: "prod-west",
		},
		{
			name: "role grant for JWT group",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				setIntegrationAttribute(request, "role", "metrics:write")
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
				"subject/primary/principal/organization/org%2Fother",
				"subject/primary/group/role/other",
				writerGroupSubject,
			},
		},
		{
			name: "nested local group",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				setIntegrationAttribute(request, "role", "logs:read")
				setIntegrationJWT(t, request, map[string]any{
					"iss":          "https://idp.example.test/",
					"realm_access": map[string]any{"roles": []any{"logs-reader"}},
				})
			},
			allowed: true, reason: "matched_grant", role: logsReadRole,
			matchedSubject: "subject/primary/group/role/logs-reader",
		},
		{
			name: "local group principal",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				setIntegrationAttribute(request, "role", "logs:read")
				setIntegrationJWT(t, request, map[string]any{
					"iss": "https://idp.example.test/", "user_id": "u123",
				})
			},
			allowed: true, reason: "matched_grant", role: logsReadRole,
			matchedSubject: "subject/primary/principal/user/u123",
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
			matchedSubject: "subject/primary/principal/email/reader@example.test",
		},
		{
			name: "partner issuer",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				setIntegrationJWT(t, request, map[string]any{
					"iss": "https://partner.example.test/", "account_id": "partner-account",
				})
			},
			allowed: true, reason: "matched_grant", role: metricsReadRole,
			matchedSubject: "subject/partner/principal/partner/partner-account",
			issuer:         "https://partner.example.test/",
		},
		{
			name: "organization grant is issuer scoped",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				setIntegrationJWT(t, request, map[string]any{
					"iss": "https://partner.example.test/", "organization_id": "org/acme",
				})
			},
			reason: "no_grant", role: metricsReadRole, issuer: "https://partner.example.test/",
			subjectKeys: []string{"subject/partner/principal/organization/org%2Facme"},
		},
		{
			name: "email grant is issuer scoped",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				setIntegrationJWT(t, request, map[string]any{
					"iss": "https://partner.example.test/", "email": "reader@example.test", "email_verified": true,
				})
			},
			reason: "no_grant", role: metricsReadRole, issuer: "https://partner.example.test/",
			subjectKeys: []string{"subject/partner/principal/email/reader@example.test"},
		},
		{
			name: "user grant is issuer scoped",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				setIntegrationAttribute(request, "role", "logs:write")
				setIntegrationJWT(t, request, map[string]any{
					"iss": "https://partner.example.test/", "user_id": "direct-user",
				})
			},
			reason: "no_grant", role: logsWriteRole, issuer: "https://partner.example.test/",
			subjectKeys: []string{"subject/partner/principal/user/direct-user"},
		},
		{
			name: "external group grant is issuer scoped",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				setIntegrationAttribute(request, "role", "metrics:write")
				setIntegrationJWT(t, request, map[string]any{
					"iss":          "https://partner.example.test/",
					"realm_access": map[string]any{"roles": []any{"metrics-writer"}},
				})
			},
			reason: "no_grant", role: metricsWriteRole, issuer: "https://partner.example.test/",
			subjectKeys: []string{"subject/partner/group/role/metrics-writer"},
		},
		{
			name: "nested group membership is issuer scoped",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				setIntegrationAttribute(request, "role", "logs:read")
				setIntegrationJWT(t, request, map[string]any{
					"iss":          "https://partner.example.test/",
					"realm_access": map[string]any{"roles": []any{"logs-reader"}},
				})
			},
			reason: "no_grant", role: logsReadRole, issuer: "https://partner.example.test/",
			subjectKeys: []string{"subject/partner/group/role/logs-reader"},
		},
		{
			name: "local group principal membership is issuer scoped",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				setIntegrationAttribute(request, "role", "logs:read")
				setIntegrationJWT(t, request, map[string]any{
					"iss": "https://partner.example.test/", "user_id": "u123",
				})
			},
			reason: "no_grant", role: logsReadRole, issuer: "https://partner.example.test/",
			subjectKeys: []string{"subject/partner/principal/user/u123"},
		},
		{
			name: "local group explicitly shares access across issuers",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				setIntegrationAttribute(request, "role", "logs:read")
				setIntegrationJWT(t, request, map[string]any{
					"iss":          "https://partner.example.test/",
					"realm_access": map[string]any{"roles": []any{"partner-logs-reader"}},
				})
			},
			allowed: true, reason: "matched_grant", role: logsReadRole, issuer: "https://partner.example.test/",
			matchedSubject: "subject/partner/group/role/partner-logs-reader",
		},
		{
			name: "attributes tenant and JSON JWT",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				setIntegrationTenantMetadata(t, request, "prod-west")
				setIntegrationJWT(t, request, "{\"iss\":\"https://idp.example.test/\",\"organization_id\":\"org/acme\"}")
			},
			allowed: true, reason: "matched_grant", role: metricsReadRole,
			matchedSubject: organizationSubject, tenant: "prod-west",
		},
		{
			name: "role and tenant come from attributes",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				request.Attributes.Request.Http.Method = "POST"
				request.Attributes.Request.Http.Path = "/api/v1/metrics/query?token=query-secret"
				request.Attributes.Request.Http.Headers = map[string]string{
					"Authorization": "Bearer header-secret",
				}
				setIntegrationAttribute(request, "tenant_id", "sandbox")
				setIntegrationAttribute(request, "role", "metrics:write")
				setIntegrationJWT(t, request, map[string]any{
					"iss": "https://idp.example.test/", "organization_id": "org/acme",
					"realm_access": map[string]any{"roles": []any{"metrics-writer"}},
					"private":      "jwt-secret",
				})
			},
			allowed: true, reason: "matched_grant", role: metricsWriteRole,
			matchedSubject: organizationSubject, tenant: "sandbox",
		},
		{
			name: "direct role attribute without HTTP request",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				request.Attributes.Request = nil
				setIntegrationAttribute(request, "role", "logs:write")
				setIntegrationJWT(t, request, map[string]any{
					"iss": "https://idp.example.test/", "user_id": "direct-user",
				})
			},
			allowed: true, reason: "matched_grant", role: logsWriteRole,
			matchedSubject: "subject/primary/principal/user/direct-user", noHTTP: true,
		},
		{
			name: "role has no grant",
			change: func(_ *testing.T, request *authv3.CheckRequest) {
				setIntegrationAttribute(request, "role", "does:not:exist")
			},
			reason: "no_grant", role: "role/does:not:exist",
		},
		{
			name: "grant is tenant scoped",
			change: func(_ *testing.T, request *authv3.CheckRequest) {
				setIntegrationAttribute(request, "tenant_id", "sandbox")
			},
			reason: "no_grant", role: metricsReadRole, tenant: "sandbox",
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
			subjectKeys: []string{"subject/primary/principal/organization/org%2Fother"},
		},
		{
			name: "missing tenant",
			change: func(_ *testing.T, request *authv3.CheckRequest) {
				setIntegrationAttribute(request, "tenant_id", nil)
			},
			reason: "invalid_tenant", invalidInputs: true, noTenant: true,
		},
		{
			name: "missing JWT",
			change: func(_ *testing.T, request *authv3.CheckRequest) {
				delete(request.Attributes.MetadataContext.FilterMetadata, "envoy.filters.http.jwt_authn")
			},
			reason: "invalid_jwt", role: metricsReadRole, invalidInputs: true,
		},
		{
			name: "malformed JWT",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				setIntegrationJWT(t, request, "not-json-secret")
			},
			reason: "invalid_jwt", role: metricsReadRole, invalidInputs: true,
		},
		{
			name: "unknown JWT issuer",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				setIntegrationJWT(t, request, map[string]any{
					"iss": "https://unknown.example.test/", "organization_id": "org/acme",
				})
			},
			reason: "unknown_issuer", role: metricsReadRole, invalidInputs: true,
		},
		{
			name: "no usable subject",
			change: func(t *testing.T, request *authv3.CheckRequest) {
				setIntegrationJWT(t, request, map[string]any{
					"iss":   "https://idp.example.test/",
					"email": "reader@example.test", "email_verified": false,
				})
			},
			reason: "no_subjects", role: metricsReadRole, invalidInputs: true,
		},
		{
			name: "missing role",
			change: func(_ *testing.T, request *authv3.CheckRequest) {
				setIntegrationAttribute(request, "role", nil)
			},
			reason: "invalid_role", invalidInputs: true,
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
				APIConfigPath:     integrationAPIConfigPath,
				MaxHierarchyLevel: casbin.DefaultMaxHierarchyLevel,
				GRPCAddr:          test.grpcAddr,
				HTTPAddr:          test.httpAddr,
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
	authorization, err := prepareAuthorization(integrationAPIConfigPath, casbin.DefaultMaxHierarchyLevel)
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
		MetadataContext: &corev3.Metadata{FilterMetadata: map[string]*structpb.Struct{
			"authz.test": newMetadataStruct(t, map[string]any{
				"attributes": map[string]any{"tenant_id": "prod-west", "role": "metrics:read"},
			}),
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

func setIntegrationTenantMetadata(t *testing.T, request *authv3.CheckRequest, tenant any) {
	t.Helper()
	setIntegrationAttribute(request, "tenant_id", tenant)
}

func setIntegrationAttribute(request *authv3.CheckRequest, key string, value any) {
	metadata := request.Attributes.MetadataContext.FilterMetadata["authz.test"]
	attributes := metadata.GetFields()["attributes"].GetStructValue().AsMap()
	attributes[key] = value
	updated, err := structpb.NewStruct(map[string]any{"attributes": attributes})
	if err != nil {
		panic(err)
	}
	request.Attributes.MetadataContext.FilterMetadata["authz.test"] = updated
}

func newMetadataStruct(t *testing.T, values map[string]any) *structpb.Struct {
	t.Helper()
	object, err := structpb.NewStruct(values)
	if err != nil {
		t.Fatalf("create dynamic metadata: %v", err)
	}
	return object
}

func assertCheckResponse(t *testing.T, response *authv3.CheckResponse, scenario checkScenario) {
	t.Helper()
	if scenario.allowed {
		if response.GetStatus().GetCode() != int32(codes.OK) ||
			response.GetOkResponse() == nil || response.GetDeniedResponse() != nil {
			t.Errorf("Check() response = %v, want allow", response)
		}
		return
	}

	body := "Access denied"
	if scenario.invalidInputs {
		body = "Invalid authorization context"
	}
	denied := response.GetDeniedResponse()
	if response.GetStatus().GetCode() != int32(codes.PermissionDenied) ||
		response.GetStatus().GetMessage() != body ||
		denied.GetStatus().GetCode() != typev3.StatusCode_Forbidden ||
		denied.GetBody() != body {
		t.Errorf("Check() response = %v, want HTTP 403 with %q", response, body)
	}
	for _, header := range denied.GetHeaders() {
		if header.GetHeader().GetKey() == "x-rhobs-authz-trace-id" {
			t.Error("denied response includes a custom trace ID header")
		}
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

func assertExportedCheck(t *testing.T, span *tracev1.Span, scenario checkScenario, traceID string, includeSubjects bool) {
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
		"ext_authz.role":       scenario.role,
		"ext_authz.tenant":     scenario.tenant,
		"ext_authz.jwt.issuer": scenario.issuer,
	} {
		if want != "" && attributes[key].GetStringValue() != want {
			t.Errorf("span %s = %q, want %q", key, attributes[key].GetStringValue(), want)
		}
	}
	if _, exists := attributes["ext_authz.subject_count"]; !exists {
		t.Error("span is missing the subject count")
	}
	if _, exists := attributes["url.path"]; exists {
		t.Error("authorization span contains a raw request path")
	}
	if includeSubjects {
		if want := scenario.matchedSubject; want != "" && attributes["ext_authz.matched_subject"].GetStringValue() != want {
			t.Errorf("matched subject = %q, want %q", attributes["ext_authz.matched_subject"].GetStringValue(), want)
		}
	} else {
		for _, key := range []string{"ext_authz.subject_keys", "ext_authz.matched_subject", "ext_authz.error_subject"} {
			if _, exists := attributes[key]; exists {
				t.Errorf("default span contains %s", key)
			}
		}
		for _, identifier := range []string{"subject/", "org/acme", "org%2Facme", "reader@example.test", "direct-user"} {
			if strings.Contains(fmt.Sprint(span), identifier) {
				t.Errorf("default span contains subject identifier %q", identifier)
			}
		}
	}
	if !scenario.allowed {
		if _, exists := attributes["ext_authz.matched_subject"]; exists {
			t.Error("denied span has a matched subject")
		}
	}
	if includeSubjects && scenario.subjectKeys != nil {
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
	if scenario.invalidInputs {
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
