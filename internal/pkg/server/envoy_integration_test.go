//go:build integration

package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"text/template"
	"time"

	tracev1 "go.opentelemetry.io/proto/otlp/trace/v1"
)

type envoyTestConfig struct {
	AuthzPort     string
	UpstreamPort  string
	CollectorPort string
	JWKS          string
}

type envoyTraceScenario struct {
	name    string
	token   string
	sampled bool
	status  int
	body    string
	reason  string
	traceID string
}

type envoyTestSpan struct {
	service string
	span    *tracev1.Span
}

func TestEnvoyAuthorizationAndTracing(t *testing.T) {
	collector, traceConfig := startTraceCollector(t)
	traceConfig.SampleRatio = 0
	server := startIntegrationServer(t, traceConfig)
	var upstreamRequests atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamRequests.Add(1)
		_, _ = io.WriteString(w, "upstream response")
	}))
	t.Cleanup(upstream.Close)

	key, jwks := newEnvoySigningKey(t)
	allowedToken := signEnvoyJWT(t, key, "org/acme")
	invalidToken := allowedToken[:strings.LastIndex(allowedToken, ".")+1] +
		base64.RawURLEncoding.EncodeToString(make([]byte, key.Size()))
	proxyURL, envoyAdminURL := startEnvoy(t, envoyTestConfig{
		AuthzPort:     envoyTestPort(t, server.grpcListener.Addr().String()),
		UpstreamPort:  envoyTestPort(t, upstream.Listener.Addr().String()),
		CollectorPort: envoyTestPort(t, traceConfig.Endpoint),
		JWKS:          jwks,
	})
	scenarios := []envoyTraceScenario{
		{name: "unsampled allow", token: allowedToken, status: http.StatusOK, body: "upstream response"},
		{name: "allow", token: allowedToken, sampled: true, status: http.StatusOK, body: "upstream response", reason: "matched_policy"},
		{name: "no grant", token: signEnvoyJWT(t, key, "org/other"), sampled: true, status: http.StatusForbidden, body: "Access denied", reason: "no_match"},
		{name: "invalid signature", token: invalidToken, sampled: true, status: http.StatusUnauthorized},
		{name: "missing JWT", sampled: true, status: http.StatusUnauthorized},
	}
	client := &http.Client{Timeout: 3 * time.Second}
	t.Cleanup(client.CloseIdleConnections)
	for i := range scenarios {
		scenario := &scenarios[i]
		scenario.traceID = fmt.Sprintf("%032x", i+1)
		t.Run(scenario.name, func(t *testing.T) {
			request, err := http.NewRequest(http.MethodGet, proxyURL+"/api/v1/metrics/query", nil)
			if err != nil {
				t.Fatal(err)
			}
			flags := "00"
			if scenario.sampled {
				flags = "01"
			}
			request.Header.Set("traceparent", "00-"+scenario.traceID+"-"+integrationParentSpanID+"-"+flags)
			request.Header.Set("tracestate", "test=envoy")
			if scenario.token != "" {
				request.Header.Set("Authorization", "Bearer "+scenario.token)
			}
			response, err := client.Do(request)
			if err != nil {
				t.Fatalf("request through Envoy: %v", err)
			}
			defer func() { _ = response.Body.Close() }()
			body, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != scenario.status {
				t.Errorf("status = %d, want %d; body: %s", response.StatusCode, scenario.status, body)
			}
			if scenario.body != "" && string(body) != scenario.body {
				t.Errorf("body = %q, want %q", body, scenario.body)
			}
			if response.Header.Get("x-authz-trace-id") != "" {
				t.Error("response includes a custom trace ID header")
			}
		})
	}
	if got := upstreamRequests.Load(); got != 2 {
		t.Errorf("upstream received %d requests, want only the two allowed requests", got)
	}
	assertEnvoyAuthorizationMetrics(t, client, envoyAdminURL)
	status, metrics := getHTTP(t, server.httpClient, server.adminURL+"/metrics")
	if status != http.StatusOK {
		t.Fatalf("metrics status = %d", status)
	}
	for _, line := range []string{
		`cel_authz_policy_evaluations_total{outcome="match",policy="metrics-read",role="metrics:read",tenant="prod-west"} 2`,
		`cel_authz_policy_evaluations_total{outcome="error",policy="broken-allow",role="metrics:read",tenant="prod-west"} 3`,
		`cel_authz_policy_evaluations_total{outcome="no_match",policy="metrics-read",role="metrics:read",tenant="prod-west"} 1`,
	} {
		if !strings.Contains(metrics, line) {
			t.Errorf("service metrics missing %q", line)
		}
	}
	if got := strings.Count(metrics, "\ncel_authz_policy_evaluations_total{"); got != 3 {
		t.Errorf("service exposes %d policy series, want three; JWT rejections must stop at Envoy", got)
	}
	if strings.Contains(metrics, "cel_authz_input_errors_total{") {
		t.Error("normal denials must not count as errors; JWT rejections must stop at Envoy")
	}
	if err := server.stop(t); err != nil {
		t.Fatalf("stop authorization server: %v", err)
	}
	traces := waitForEnvoyTraces(t, collector, scenarios)
	for _, scenario := range scenarios {
		t.Run(scenario.name+" trace", func(t *testing.T) {
			assertEnvoyTrace(t, traces[scenario.traceID], scenario)
		})
	}
	t.Run("authorization service unavailable", func(t *testing.T) {
		request, err := http.NewRequest(http.MethodGet, proxyURL+"/api/v1/metrics/query", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+allowedToken)
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("request through Envoy after authorization shutdown: %v", err)
		}
		defer func() { _ = response.Body.Close() }()
		if response.StatusCode != http.StatusForbidden {
			t.Errorf("status = %d, want 403 when authorization is unavailable", response.StatusCode)
		}
		if got := upstreamRequests.Load(); got != 2 {
			t.Errorf("upstream received %d requests, want 2 after authorization shutdown", got)
		}
	})
}

func assertEnvoyAuthorizationMetrics(t *testing.T, client *http.Client, adminURL string) {
	t.Helper()
	status, body := getHTTP(t, client, adminURL+"/stats?format=json&filter=ext_authz")
	if status != http.StatusOK {
		t.Fatalf("Envoy stats status = %d", status)
	}
	var stats struct {
		Stats []struct {
			Name  string `json:"name"`
			Value uint64 `json:"value"`
		} `json:"stats"`
	}
	if err := json.Unmarshal([]byte(body), &stats); err != nil {
		t.Fatalf("decode Envoy stats: %v", err)
	}
	for name, want := range map[string]uint64{"ok": 2, "denied": 1, "error": 0} {
		found := false
		for _, stat := range stats.Stats {
			if strings.HasSuffix(stat.Name, ".ext_authz."+name) {
				found = true
				if stat.Value != want {
					t.Errorf("Envoy %s = %d, want %d", stat.Name, stat.Value, want)
				}
			}
		}
		if !found {
			t.Errorf("Envoy did not expose ext_authz.%s", name)
		}
	}
}

func newEnvoySigningKey(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate test signing key: %v", err)
	}
	jwks, err := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "alg": "RS256", "kid": "envoy-test", "use": "sig",
		"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return key, string(jwks)
}

func signEnvoyJWT(t *testing.T, key *rsa.PrivateKey, organization string) string {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"iss": "https://idp.example.test/", "organization_id": organization,
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	unsigned := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"envoy-test"}`)) + "." +
		base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(unsigned))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign test JWT: %v", err)
	}
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func startEnvoy(t *testing.T, config envoyTestConfig) (string, string) {
	t.Helper()
	binary, err := exec.LookPath("envoy")
	if err != nil {
		t.Fatalf("integration tests require envoy on PATH: %v", err)
	}
	tmpl, err := template.ParseFiles("testdata/envoy.yaml.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	var rendered bytes.Buffer
	if err := tmpl.Execute(&rendered, config); err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	configPath := filepath.Join(directory, "envoy.yaml")
	if err := os.WriteFile(configPath, rendered.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(directory, "envoy.log")
	log, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	adminPath := filepath.Join(directory, "admin.address")
	command := exec.CommandContext(ctx, binary, "--config-path", configPath,
		"--concurrency", "1", "--disable-hot-restart", "--log-level", "error",
		"--admin-address-path", adminPath)
	command.Stdout, command.Stderr = log, log
	command.WaitDelay = 3 * time.Second
	if err := command.Start(); err != nil {
		cancel()
		_ = log.Close()
		t.Fatalf("start Envoy: %v", err)
	}
	done := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = command.Wait()
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("Envoy did not stop")
		}
		_ = log.Close()
		if t.Failed() {
			output, _ := os.ReadFile(logPath)
			t.Logf("Envoy log:\n%s", output)
		}
	})
	timeout := time.NewTimer(10 * time.Second)
	defer timeout.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	var adminURL string
	for adminURL == "" {
		select {
		case <-done:
			t.Fatalf("Envoy exited during startup: %v", waitErr)
		case <-timeout.C:
			t.Fatal("Envoy did not publish its admin address")
		case <-ticker.C:
			address, err := os.ReadFile(adminPath)
			if err == nil && strings.TrimSpace(string(address)) != "" {
				adminURL = "http://" + strings.TrimSpace(string(address))
			}
		}
	}
	client := &http.Client{Timeout: time.Second}
	t.Cleanup(client.CloseIdleConnections)
	waitForReadiness(t, client, adminURL+"/ready")
	status, body := getHTTP(t, client, adminURL+"/listeners?format=json")
	if status != http.StatusOK {
		t.Fatalf("Envoy listeners status = %d", status)
	}
	var listeners struct {
		Statuses []struct {
			Name    string `json:"name"`
			Address struct {
				Socket struct {
					Address string `json:"address"`
					Port    int    `json:"port_value"`
				} `json:"socket_address"`
			} `json:"local_address"`
		} `json:"listener_statuses"`
	}
	if err := json.Unmarshal([]byte(body), &listeners); err != nil {
		t.Fatalf("decode Envoy listeners: %v", err)
	}
	for _, listener := range listeners.Statuses {
		if listener.Name == "ingress" && listener.Address.Socket.Port != 0 {
			address := listener.Address.Socket
			return "http://" + net.JoinHostPort(address.Address, strconv.Itoa(address.Port)), adminURL
		}
	}
	t.Fatal("Envoy ingress listener is missing")
	return "", ""
}

func envoyTestPort(t *testing.T, address string) string {
	t.Helper()
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func waitForEnvoyTraces(t *testing.T, collector *traceCollector, scenarios []envoyTraceScenario) map[string][]envoyTestSpan {
	t.Helper()
	traces := make(map[string][]envoyTestSpan)
	timeout := time.NewTimer(15 * time.Second)
	defer timeout.Stop()
	for {
		complete := true
		for _, scenario := range scenarios {
			if !scenario.sampled {
				continue
			}
			var envoyServer, check bool
			for _, exported := range traces[scenario.traceID] {
				envoyServer = envoyServer || exported.service == "envoy-integration-test" && exported.span.GetKind() == tracev1.Span_SPAN_KIND_SERVER
				check = check || exported.service == integrationServiceName
			}
			complete = complete && envoyServer && (scenario.reason == "" || check)
		}
		if complete && len(collector.exports) == 0 {
			return traces
		}
		select {
		case export := <-collector.exports:
			for _, resource := range export.GetResourceSpans() {
				service := exportedAttributes(resource.GetResource().GetAttributes())["service.name"].GetStringValue()
				for _, scope := range resource.GetScopeSpans() {
					for _, span := range scope.GetSpans() {
						id := hex.EncodeToString(span.GetTraceId())
						traces[id] = append(traces[id], envoyTestSpan{service: service, span: span})
					}
				}
			}
		case <-timeout.C:
			t.Fatalf("timed out waiting for Envoy and authorization traces; received %d traces", len(traces))
		}
	}
}

func assertEnvoyTrace(t *testing.T, spans []envoyTestSpan, scenario envoyTraceScenario) {
	t.Helper()
	if !scenario.sampled {
		if len(spans) != 0 {
			t.Errorf("unsampled request exported %d spans", len(spans))
		}
		return
	}
	byID := make(map[string]envoyTestSpan)
	var checks []*tracev1.Span
	for _, exported := range spans {
		byID[hex.EncodeToString(exported.span.GetSpanId())] = exported
		if exported.service == integrationServiceName && exported.span.GetName() == "ext_authz.Check" {
			checks = append(checks, exported.span)
		}
	}
	if scenario.reason == "" {
		if len(checks) != 0 {
			t.Errorf("invalid JWT reached authorization: %d Check spans", len(checks))
		}
		return
	}
	if len(checks) != 1 {
		t.Fatalf("received %d authorization spans, want one", len(checks))
	}
	check := checks[0]
	attributes := exportedAttributes(check.GetAttributes())
	for _, key := range []string{"url.path", "ext_authz.subject_keys", "ext_authz.matched_subject", "ext_authz.error_subject"} {
		if _, exists := attributes[key]; exists {
			t.Errorf("default authorization span contains %s", key)
		}
	}
	if got := attributes["ext_authz.tenant"].GetStringValue(); got != "prod-west" {
		t.Errorf("tenant trace attribute = %q", got)
	}
	if check.GetKind() != tracev1.Span_SPAN_KIND_SERVER || check.GetTraceState() != "test=envoy" {
		t.Errorf("authorization span kind = %v, tracestate = %q", check.GetKind(), check.GetTraceState())
	}
	if got := exportedAttributes(check.GetAttributes())["ext_authz.reason"].GetStringValue(); got != scenario.reason {
		t.Errorf("authorization reason = %q, want %q", got, scenario.reason)
	}
	parent := byID[hex.EncodeToString(check.GetParentSpanId())]
	if parent.service != "envoy-integration-test" || parent.span.GetKind() != tracev1.Span_SPAN_KIND_CLIENT {
		t.Fatal("authorization span is not a child of Envoy's gRPC client span")
	}
	ingress := byID[hex.EncodeToString(parent.span.GetParentSpanId())]
	if ingress.service != "envoy-integration-test" || ingress.span.GetKind() != tracev1.Span_SPAN_KIND_SERVER ||
		hex.EncodeToString(ingress.span.GetParentSpanId()) != integrationParentSpanID {
		t.Error("Envoy's span chain does not continue the incoming trace")
	}
}
