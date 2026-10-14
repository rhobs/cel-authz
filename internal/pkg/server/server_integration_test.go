//go:build integration

package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	collectortracev1 "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"rhobs-authz-new/internal/pkg/observability"
)

type traceCollector struct {
	collectortracev1.UnimplementedTraceServiceServer
	exports chan *collectortracev1.ExportTraceServiceRequest
}

func (c *traceCollector) Export(_ context.Context, request *collectortracev1.ExportTraceServiceRequest) (*collectortracev1.ExportTraceServiceResponse, error) {
	c.exports <- request
	return &collectortracev1.ExportTraceServiceResponse{}, nil
}

func TestIntegrationCheckMetricsProbesAndOTLP(t *testing.T) {
	collectorListener := listenOnLocalPort(t)
	collector := &traceCollector{exports: make(chan *collectortracev1.ExportTraceServiceRequest, 1)}
	collectorServer := grpc.NewServer()
	collectortracev1.RegisterTraceServiceServer(collectorServer, collector)
	go func() { _ = collectorServer.Serve(collectorListener) }()
	t.Cleanup(func() { collectorServer.Stop() })

	traceConfig := observability.TraceConfig{
		ServiceName: "rhobs-authz-test",
		Endpoint:    collectorListener.Addr().String(),
		Insecure:    true,
		Timeout:     3 * time.Second,
		SampleRatio: 1,
	}

	grpcListener := listenOnLocalPort(t)
	httpListener := listenOnLocalPort(t)
	authorization, err := prepareAuthorization("../../../example.api.yaml")
	if err != nil {
		t.Fatalf("prepare authorization: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serverDone := make(chan error, 1)
	go func() {
		serverDone <- serve(ctx, grpcListener, httpListener, traceConfig, authorization)
		close(serverDone)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-serverDone:
		case <-time.After(7 * time.Second):
			t.Error("server did not stop")
		}
	})

	httpClient := &http.Client{Timeout: time.Second}
	adminURL := "http://" + httpListener.Addr().String()
	waitForReadiness(t, httpClient, adminURL+"/readyz")
	if statusCode, _ := getHTTP(t, httpClient, adminURL+"/livez"); statusCode != http.StatusOK {
		t.Fatalf("liveness status = %d, want 200", statusCode)
	}

	conn, err := grpc.NewClient(grpcListener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("create gRPC client: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	callCtx, stopCall := context.WithTimeout(context.Background(), 3*time.Second)
	defer stopCall()
	response, err := authv3.NewAuthorizationClient(conn).Check(callCtx, &authv3.CheckRequest{})
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if response.GetStatus().GetCode() != 0 || response.GetOkResponse() == nil {
		t.Fatalf("Check() response = %v, want allow", response)
	}

	statusCode, metrics := getHTTP(t, httpClient, adminURL+"/metrics")
	if statusCode != http.StatusOK || !strings.Contains(metrics, `ext_authz_checks_total{decision="allow"} 1`) {
		t.Fatalf("metrics status = %d, body = %q, want one allow check", statusCode, metrics)
	}

	cancel()
	select {
	case err := <-serverDone:
		if err != nil {
			t.Fatalf("server stopped with error: %v", err)
		}
	case <-time.After(7 * time.Second):
		t.Fatal("server did not stop")
	}

	select {
	case export := <-collector.exports:
		if !exportHasCheckSpan(export) {
			t.Fatalf("OTLP export did not contain ext_authz.Check for rhobs-authz-test")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("collector did not receive a trace")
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

func exportHasCheckSpan(export *collectortracev1.ExportTraceServiceRequest) bool {
	for _, resourceSpans := range export.GetResourceSpans() {
		serviceNameMatches := false
		for _, attribute := range resourceSpans.GetResource().GetAttributes() {
			if attribute.GetKey() == "service.name" && attribute.GetValue().GetStringValue() == "rhobs-authz-test" {
				serviceNameMatches = true
			}
		}
		if !serviceNameMatches {
			continue
		}
		for _, scopeSpans := range resourceSpans.GetScopeSpans() {
			for _, span := range scopeSpans.GetSpans() {
				if span.GetName() == "ext_authz.Check" {
					return true
				}
			}
		}
	}
	return false
}
