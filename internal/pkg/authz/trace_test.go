package authz

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"

	"rhobs-ext-authz/internal/pkg/casbin"
	"rhobs-ext-authz/pkg/api"
)

func TestCheckTraceSubjectPrivacy(t *testing.T) {
	for _, includeSubjects := range []bool{false, true} {
		for _, test := range []struct {
			name       string
			allow      bool
			fail       bool
			noSubjects bool
			nilRequest bool
			reason     string
		}{
			{name: "allow", allow: true, reason: "matched_grant"},
			{name: "deny", reason: "no_grant"},
			{name: "evaluation error", fail: true, reason: "evaluation_error"},
			{name: "no subjects", noSubjects: true, reason: "no_subjects"},
			{name: "nil request", nilRequest: true, reason: "invalid_request"},
		} {
			t.Run(fmt.Sprintf("include_subjects=%t/%s", includeSubjects, test.name), func(t *testing.T) {
				config := loadInputsConfig(t)
				var enforcer policyEnforcer = compiledEnforcer(t, config)
				if test.fail {
					enforcer = sensitiveErrorEnforcer{}
				}
				service, exporter, _ := newTracedService(t, config, enforcer, includeSubjects)
				request := newInputRequest()
				request.Attributes.Request.Http.Path = "/users/path-private?token=query-private"
				request.Attributes.Request.Http.Headers = map[string]string{"authorization": "Bearer header-private"}
				claims := map[string]any{
					"iss": "https://idp.example.test/", "organization_id": "org/acme",
					"email": "reader@example.test", "email_verified": true, "private": "jwt-private",
				}
				wantCount := int64(2)
				if test.noSubjects {
					delete(claims, "organization_id")
					claims["email_verified"] = false
					wantCount = 0
				}
				setInputJWT(t, request, claims)
				if test.name == "deny" {
					setInputAttributes(t, request, map[string]any{"tenant_id": "other", "role": "telemetry:read"})
				}
				if test.nilRequest {
					request = nil
					wantCount = 0
				}
				response, err := service.Check(context.Background(), request)
				wantCode := codes.PermissionDenied
				if test.allow {
					wantCode = codes.OK
				}
				if err != nil || response.GetStatus().GetCode() != int32(wantCode) {
					t.Fatalf("Check() = %v, %v; want %s", response, err, wantCode)
				}
				span := onlyCheckSpan(t, exporter)
				attrs := attributesByKey(span.Attributes)
				if count, exists := attrs["ext_authz.subject_count"]; !exists || count.AsInt64() != wantCount {
					t.Errorf("subject count = %v, want %d", count, wantCount)
				}
				if got := attrs["ext_authz.reason"].AsString(); got != test.reason {
					t.Errorf("reason = %q, want %q", got, test.reason)
				}
				for key, want := range map[string]bool{
					"ext_authz.subject_keys":    includeSubjects && wantCount > 0,
					"ext_authz.matched_subject": includeSubjects && test.allow,
					"ext_authz.error_subject":   includeSubjects && test.fail,
					"url.path":                  false,
				} {
					if _, exists := attrs[key]; exists != want {
						t.Errorf("attribute %s present = %t, want %t", key, exists, want)
					}
				}
				if includeSubjects && wantCount > 0 {
					if got := len(attrs["ext_authz.subject_keys"].AsStringSlice()); got != int(wantCount) {
						t.Errorf("subject key count = %d, want %d", got, wantCount)
					}
					key := "ext_authz.matched_subject"
					if test.fail {
						key = "ext_authz.error_subject"
					}
					if test.allow || test.fail {
						want := casbin.SubjectKey(api.SubjectRef{Source: "primary", Kind: api.SubjectKindPrincipal, Namespace: "organization", ID: "org/acme"})
						if got := attrs[key].AsString(); got != want {
							t.Errorf("%s = %q, want %q", key, got, want)
						}
					}
				}
				if test.fail {
					expectTraceError(t, span, "policy evaluation failed")
				}
				privateValues := []string{"path-private", "query-private", "header-private", "jwt-private", "raw-enforcer-detail"}
				if !includeSubjects {
					privateValues = append(privateValues, "org/acme", "org%2Facme", "reader@example.test")
				}
				for _, private := range privateValues {
					if strings.Contains(fmt.Sprint(span), private) {
						t.Errorf("trace contains private value %q", private)
					}
				}
			})
		}
	}
}
