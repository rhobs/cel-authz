package server

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	collectortracev1 "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonv1 "go.opentelemetry.io/proto/otlp/common/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/structpb"

	"cel-authz/internal/pkg/observability"
)

const (
	integrationConfigFile   = "testdata/integration.api.yaml"
	integrationServiceName  = "cel-authz-test"
	integrationParentSpanID = "bbbbbbbbbbbbbbbb"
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
	grpcListener, httpListener net.Listener
	client                     authv3.AuthorizationClient
	httpClient                 *http.Client
	adminURL                   string
	cancel                     context.CancelFunc
	done                       chan error
}

func TestIntegrationChecksMetricsProbesAndOTLP(t *testing.T) {
	collector, traceConfig := startTraceCollector(t)
	server := startIntegrationServer(t, traceConfig)
	for _, path := range []string{"/livez", "/readyz", "/metrics"} {
		if status, _ := getHTTP(t, server.httpClient, server.adminURL+path); status != 200 {
			t.Fatalf("%s status = %d", path, status)
		}
	}
	for i, scenario := range []struct {
		tenant  string
		allowed bool
	}{{"prod-west", true}, {"sandbox", false}, {"caller-controlled-tenant", false}} {
		request := newIntegrationRequest(t)
		request.Attributes.MetadataContext.FilterMetadata["authz.test"] = newMetadataStruct(t, map[string]any{"attributes": map[string]any{"tenant_id": scenario.tenant, "role": "metrics:read"}})
		response := server.check(t, request, fmt.Sprintf("%032x", i+1))
		if (response.GetOkResponse() != nil) != scenario.allowed {
			t.Fatal("incorrect scoped gRPC decision")
		}
	}

	_, text := getHTTP(t, server.httpClient, server.adminURL+"/metrics")
	for _, want := range []string{
		`cel_authz_policy_evaluations_total{outcome="match",policy="metrics-read",role="metrics:read",tenant="prod-west"} 1`,
		`cel_authz_policy_evaluations_total{outcome="error",policy="broken-allow",role="metrics:read",tenant="prod-west"} 1`,
		`cel_authz_policy_evaluations_total{outcome="no_match",policy="metrics-read",role="metrics:read",tenant="sandbox"} 1`,
		`cel_authz_input_errors_total{reason="unknown_tenant",role="",tenant=""} 1`,
		"go_goroutines ", "process_start_time_seconds ",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("metrics missing %s", want)
		}
	}
	for _, unwanted := range []string{"jwt_ext_authz_total", "check_duration_seconds", "grpc_server_handling"} {
		if strings.Contains(text, unwanted) {
			t.Fatalf("unexpected duplicate metric %s", unwanted)
		}
	}
	if err := server.stop(t); err != nil {
		t.Fatal(err)
	}
	checks, policies := 0, 0
	for len(collector.exports) > 0 {
		export := <-collector.exports
		for _, resource := range export.GetResourceSpans() {
			if exportedAttributes(resource.GetResource().GetAttributes())["service.name"].GetStringValue() != integrationServiceName {
				t.Fatal("incorrect exported service")
			}
			for _, scope := range resource.GetScopeSpans() {
				for _, span := range scope.GetSpans() {
					switch span.GetName() {
					case "ext_authz.Check":
						checks++
						id := hex.EncodeToString(span.GetTraceId())
						if id != fmt.Sprintf("%032x", 1) && id != fmt.Sprintf("%032x", 2) && id != fmt.Sprintf("%032x", 3) {
							t.Fatal("trace ID was not propagated")
						}
						if hex.EncodeToString(span.GetParentSpanId()) != integrationParentSpanID {
							t.Fatal("incorrect parent span")
						}
						attrs := exportedAttributes(span.GetAttributes())
						expectedTenant := map[string]string{fmt.Sprintf("%032x", 1): "prod-west", fmt.Sprintf("%032x", 2): "sandbox", fmt.Sprintf("%032x", 3): ""}[id]
						if attrs["ext_authz.tenant"].GetStringValue() != expectedTenant {
							t.Fatal("incorrect scoped trace attribute")
						}
						if strings.Contains(fmt.Sprint(span), "caller-controlled-tenant") {
							t.Fatal("unrecognized selector reached trace")
						}
					case "policy.evaluate":
						policies++
					}
				}
			}
		}
	}
	if checks != 3 || policies != 3 {
		t.Fatalf("exported checks=%d, policies=%d", checks, policies)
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
				ConfigFile: integrationConfigFile,
				GRPCAddr:   test.grpcAddr,
				HTTPAddr:   test.httpAddr,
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
	authorization, err := prepareAuthorization(integrationConfigFile)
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
				"authz": map[string]any{
					"iss": "https://idp.example.test/", "organization_id": "org/acme",
				},
			}),
		}},
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
			Method: "GET", Path: "/api/v1/metrics/query",
		}},
	}}
}

func newMetadataStruct(t *testing.T, values map[string]any) *structpb.Struct {
	t.Helper()
	object, err := structpb.NewStruct(values)
	if err != nil {
		t.Fatalf("create dynamic metadata: %v", err)
	}
	return object
}

func exportedAttributes(attributes []*commonv1.KeyValue) map[string]*commonv1.AnyValue {
	byKey := make(map[string]*commonv1.AnyValue, len(attributes))
	for _, attribute := range attributes {
		byKey[attribute.GetKey()] = attribute.GetValue()
	}
	return byKey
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
