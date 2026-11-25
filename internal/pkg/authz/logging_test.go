package authz

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"google.golang.org/grpc/metadata"
)

func TestCheckLogging(t *testing.T) {
	for _, test := range []struct {
		name            string
		minimum         slog.Level
		deny            bool
		invalid         bool
		fail            bool
		unsampled       bool
		includeSubjects bool
		wantLevel       string
		wantReason      string
	}{
		{name: "allow is quiet at info", minimum: slog.LevelInfo},
		{name: "denial is quiet at info", minimum: slog.LevelInfo, deny: true},
		{name: "invalid input is quiet at info", minimum: slog.LevelInfo, invalid: true},
		{name: "allow at debug", minimum: slog.LevelDebug, wantLevel: "DEBUG", wantReason: "matched_grant"},
		{name: "denial at debug", minimum: slog.LevelDebug, deny: true, wantLevel: "DEBUG", wantReason: "no_grant"},
		{name: "invalid input at debug", minimum: slog.LevelDebug, invalid: true, wantLevel: "DEBUG", wantReason: "invalid_request"},
		{name: "evaluation failure at info", minimum: slog.LevelInfo, fail: true, wantLevel: "ERROR", wantReason: "evaluation_error"},
		{name: "subject tracing keeps logs private", minimum: slog.LevelDebug, fail: true, includeSubjects: true, wantLevel: "ERROR", wantReason: "evaluation_error"},
		{name: "unsampled denial", minimum: slog.LevelDebug, deny: true, unsampled: true, wantLevel: "DEBUG", wantReason: "no_grant"},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := loadInputsConfig(t)
			var enforcer policyEnforcer = compiledEnforcer(t, config)
			if test.fail {
				enforcer = sensitiveErrorEnforcer{}
			}
			service, exporter, _ := newTracedService(t, config, enforcer, test.includeSubjects)
			var output bytes.Buffer
			service.logger = slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: test.minimum}))
			request := newInputRequest()
			request.Attributes.Request.Http.Path = "/query?token=query-private"
			request.Attributes.Request.Http.Headers = map[string]string{"authorization": "Bearer header-private"}
			setInputJWT(t, request, map[string]any{
				"iss": "https://idp.example.test/", "organization_id": "org/acme", "private": "jwt-private",
			})
			if test.deny {
				setInputAttributes(t, request, map[string]any{"tenant_id": "other", "role": "telemetry:read"})
			} else if test.invalid {
				request = nil
			}
			flags := "01"
			if test.unsampled {
				flags = "00"
			}
			const traceID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
				"traceparent", "00-"+traceID+"-bbbbbbbbbbbbbbbb-"+flags,
			))
			if _, err := service.Check(ctx, request); err != nil {
				t.Fatal(err)
			}
			if test.wantLevel == "" {
				if output.Len() != 0 {
					t.Error("routine check produced a log at info")
				}
				return
			}
			decoder := json.NewDecoder(&output)
			var record map[string]any
			if err := decoder.Decode(&record); err != nil {
				t.Fatalf("decode check log: %v", err)
			}
			for key, want := range map[string]string{
				"level": test.wantLevel, "reason": test.wantReason, "trace_id": traceID,
			} {
				if record[key] != want {
					t.Errorf("log %s = %v, want %q", key, record[key], want)
				}
			}
			if _, exists := record["duration_ms"]; exists {
				t.Error("check log includes a duration")
			}
			if !test.invalid {
				tenant := "prod"
				if test.deny {
					tenant = "other"
				}
				if record["tenant"] != tenant || record["role"] != "role/telemetry:read" || record["subject_count"] != float64(1) {
					t.Errorf("incorrect check context: %v", record)
				}
			}
			if test.unsampled {
				if len(exporter.GetSpans()) != 0 {
					t.Error("unsampled check exported a span")
				}
			} else if span := onlyCheckSpan(t, exporter); record["span_id"] != span.SpanContext.SpanID().String() {
				t.Error("check log does not identify the authorization span")
			}
			encoded, err := json.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			for _, private := range []string{"query-private", "header-private", "jwt-private", "org/acme", "raw-enforcer-detail"} {
				if strings.Contains(string(encoded), private) {
					t.Errorf("check log includes private input %q", private)
				}
			}
			if err := decoder.Decode(&record); err != io.EOF {
				t.Error("check produced more than one log record")
			}
		})
	}
}

type sensitiveErrorEnforcer struct{}

func (sensitiveErrorEnforcer) Enforce(...any) (bool, error) {
	return false, errors.New("raw-enforcer-detail for org/acme")
}
