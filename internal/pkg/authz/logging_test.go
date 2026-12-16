package authz

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	otelcodes "go.opentelemetry.io/otel/codes"
	"google.golang.org/grpc/codes"

	"cel-authz/pkg/api"
)

func TestScopeTelemetryAndPrivacy(t *testing.T) {
	s, exporter := tracedService(t, loadConfig(t))
	var output bytes.Buffer
	s.logger = slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug}))
	request := newRequest(t)
	request.Attributes.MetadataContext.FilterMetadata["envoy.filters.http.jwt_authn"] = object(t, map[string]any{"provider": map[string]any{"iss": "https://idp.example.test/", "organization_id": "org/acme", "private": "jwt-private"}})
	if _, err := s.Check(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if err := json.Unmarshal(output.Bytes(), &record); err != nil {
		t.Fatal(err)
	}
	if record["tenant"] != "prod-west" || record["role"] != "metrics:read" {
		t.Fatal("missing scope log fields")
	}
	attrs := spanAttributes(rootSpan(t, exporter).Attributes)
	if attrs["ext_authz.tenant"].AsString() != "prod-west" || attrs["ext_authz.role"].AsString() != "metrics:read" {
		t.Fatal("missing scope trace attributes")
	}
	encoded, err := json.Marshal(exporter.GetSpans())
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"query-private", "header-private", "jwt-private", "org/acme"} {
		if strings.Contains(output.String()+string(encoded), private) {
			t.Fatalf("private request input reached telemetry: %s", private)
		}
	}
	text := metricsText(t, s)
	if !strings.Contains(text, `cel_authz_policy_evaluations_total{outcome="match",policy="metrics-read",role="metrics:read",tenant="prod-west"} 1`) {
		t.Fatal("missing scope metric labels")
	}
	for _, unwanted := range []string{"jwt_ext_authz_total", "check_duration", "telemetry_errors"} {
		if strings.Contains(text, unwanted) {
			t.Fatalf("unexpected metric %s", unwanted)
		}
	}
}
func TestPolicyErrorDiagnosticsAreSanitized(t *testing.T) {
	for _, allow := range []bool{false, true} {
		name := "deny"
		if allow {
			name = "allow after errors"
		}
		t.Run(name, func(t *testing.T) {
			config := loadConfig(t)
			config.Tenants[0].Roles[0].Policies = []api.Policy{
				{Name: "broken-type", Match: `attributes.bad.startsWith("x")`},
				{Name: "missing-field", Match: `jwt.absent == "value"`},
			}
			if allow {
				config.Tenants[0].Roles[0].Policies = append(config.Tenants[0].Roles[0].Policies, api.Policy{Name: "allow", Match: "true"})
			}
			s, exporter := tracedService(t, config)
			var output bytes.Buffer
			s.logger = slog.New(slog.NewJSONHandler(&output, nil))
			request := newRequest(t)
			request.Attributes.MetadataContext.FilterMetadata["authz.test"] = object(t, map[string]any{"attributes": map[string]any{"bad": []any{"private-value"}, "tenant_id": "prod-west", "role": "metrics:read"}})
			want := codes.PermissionDenied
			if allow {
				want = codes.OK
			}
			check(t, s, request, want)
			var record struct {
				Level    string `json:"level"`
				Decision string `json:"decision"`
				Reason   string `json:"reason"`
				Errors   []struct {
					Policy string `json:"policy"`
					Reason string `json:"reason"`
				} `json:"policy_errors"`
			}
			if err := json.Unmarshal(output.Bytes(), &record); err != nil {
				t.Fatal(err)
			}
			if len(record.Errors) != 2 || record.Errors[0].Policy != "broken-type" || record.Errors[1].Policy != "missing-field" || record.Errors[0].Reason != "evaluation_error" || record.Errors[1].Reason != "evaluation_error" || record.Level != "ERROR" {
				t.Fatalf("missing policy failure diagnostics: %+v", record)
			}
			decision, reason := "deny", "no_match"
			if allow {
				decision, reason = "allow", "matched_policy"
			}
			if record.Decision != decision || record.Reason != reason {
				t.Fatalf("incorrect final decision in log: %+v", record)
			}
			root := rootSpan(t, exporter)
			attrs := spanAttributes(root.Attributes)
			if attrs["ext_authz.decision"].AsString() != decision || len(attrs["ext_authz.error_policies"].AsStringSlice()) != 2 {
				t.Fatal("incorrect trace decision or missing failures")
			}
			if allow && root.Status.Code == otelcodes.Error {
				t.Fatal("handled policy failure marked successful authorization span as failed")
			}
			failures := 0
			for _, span := range exporter.GetSpans() {
				if span.Name == "policy.evaluate" && span.Status.Code == otelcodes.Error {
					failures++
				}
			}
			if failures != 2 {
				t.Fatal("missing policy failure spans")
			}
			for _, policy := range []string{"broken-type", "missing-field"} {
				if !strings.Contains(metricsText(t, s), `outcome="error",policy="`+policy+`"`) {
					t.Fatalf("missing error metric for %s", policy)
				}
			}
			encoded, err := json.Marshal(exporter.GetSpans())
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(output.String()+string(encoded), "private-value") {
				t.Fatal("private input leaked through failure diagnostics")
			}
		})
	}
}
