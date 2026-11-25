package authz

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/protobuf/types/known/structpb"
	"gopkg.in/yaml.v3"

	"rhobs-ext-authz/internal/pkg/casbin"
	"rhobs-ext-authz/pkg/api"
)

const baseJWTPayload = `{"iss":"https://idp.example.test/","organization_id":"org/acme"}`

func TestResolveInputsReadsMetadataAttributesAndJWT(t *testing.T) {
	config := loadInputsConfig(t)
	request := newInputRequest()
	setInputJWT(t, request, map[string]any{
		"iss": "https://idp.example.test/", "organization_id": "org/acme",
		"email": "reader@example.test", "email_verified": true,
		"realm_access": map[string]any{"roles": []any{"telemetry-reader", "telemetry-reader", 12}},
		"user_id":      "u123",
	})

	inputs, err := ResolveInputs(config, request)
	if err != nil {
		t.Fatalf("ResolveInputs() error = %v", err)
	}
	assertInputs(t, inputs, "prod", "telemetry:read", []api.SubjectRef{
		{Source: "primary", Kind: api.SubjectKindPrincipal, Namespace: "organization", ID: "org/acme"},
		{Source: "primary", Kind: api.SubjectKindPrincipal, Namespace: "email", ID: "reader@example.test"},
		{Source: "primary", Kind: api.SubjectKindGroup, Namespace: "role", ID: "telemetry-reader"},
		{Source: "secondary", Kind: api.SubjectKindPrincipal, Namespace: "user", ID: "u123"},
	})
}

func TestResolveInputsUsesConfiguredRoleAttribute(t *testing.T) {
	config := loadInputsConfig(t)
	config.DataSources.Attributes.Role = "requested_role"
	request := newInputRequest()
	setInputAttributes(t, request, map[string]any{
		"tenant_id": "prod", "requested_role": "telemetry:write",
	})

	inputs, err := ResolveInputs(config, request)
	if err != nil {
		t.Fatalf("ResolveInputs() error = %v", err)
	}
	assertInputs(t, inputs, "prod", "telemetry:write", []api.SubjectRef{
		{Source: "primary", Kind: api.SubjectKindPrincipal, Namespace: "organization", ID: "org/acme"},
	})
}

func TestResolveInputsSeparatesMappingsForSameIssuer(t *testing.T) {
	config := loadInputsConfig(t)
	config.RoleMappings[1].Subjects = config.RoleMappings[0].Subjects
	inputs, err := ResolveInputs(config, newInputRequest())
	if err != nil {
		t.Fatalf("ResolveInputs() error = %v", err)
	}
	assertInputs(t, inputs, "prod", "telemetry:read", []api.SubjectRef{
		{Source: "primary", Kind: api.SubjectKindPrincipal, Namespace: "organization", ID: "org/acme"},
		{Source: "secondary", Kind: api.SubjectKindPrincipal, Namespace: "organization", ID: "org/acme"},
	})
}

func TestResolveInputsRoleAttributeCompilesToPolicyCheck(t *testing.T) {
	config := loadInputsConfig(t)
	request := newInputRequest()
	inputs, err := ResolveInputs(config, request)
	if err != nil {
		t.Fatalf("ResolveInputs() error = %v", err)
	}

	model, policy, err := casbin.Compile(config)
	if err != nil {
		t.Fatalf("compile API config: %v", err)
	}
	enforcer, err := casbin.NewEnforcer(model, policy, casbin.DefaultMaxHierarchyLevel)
	if err != nil {
		t.Fatalf("load Casbin policy: %v", err)
	}
	allowed, err := enforcer.Enforce(inputs.SubjectKeys[0], inputs.Tenant, inputs.RoleKey)
	if err != nil {
		t.Fatalf("enforce input role: %v", err)
	}
	if !allowed {
		t.Error("role from attributes did not match the grant")
	}
}

func TestResolveInputsRejectsInvalidAttributes(t *testing.T) {
	tests := []struct {
		name       string
		attributes any
		want       string
		wantErr    error
	}{
		{name: "missing attributes object", attributes: nil, want: "attributes: no non-empty source", wantErr: ErrInvalidAttributes},
		{name: "attributes must be an object", attributes: "role=telemetry:read", want: "attributes: value must be an object", wantErr: ErrInvalidAttributes},
		{name: "missing tenant", attributes: map[string]any{"role": "telemetry:read"}, want: "attributes.tenant: value is required", wantErr: ErrInvalidTenant},
		{name: "missing role", attributes: map[string]any{"tenant_id": "prod"}, want: "attributes.role: value is required", wantErr: ErrInvalidRole},
		{name: "role must be a string", attributes: map[string]any{"tenant_id": "prod", "role": 3}, want: "attributes.role: value must be a string", wantErr: ErrInvalidRole},
		{name: "tenant must be a string", attributes: map[string]any{"tenant_id": true, "role": "telemetry:read"}, want: "attributes.tenant: value must be a string", wantErr: ErrInvalidTenant},
		{name: "role rejects whitespace", attributes: map[string]any{"tenant_id": "prod", "role": " telemetry:read"}, want: "attributes.role: value must not have surrounding whitespace", wantErr: ErrInvalidRole},
		{name: "tenant rejects whitespace", attributes: map[string]any{"tenant_id": " prod", "role": "telemetry:read"}, want: "attributes.tenant: value must not have surrounding whitespace", wantErr: ErrInvalidTenant},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := newInputRequest()
			if test.attributes == nil {
				request.Attributes.MetadataContext.FilterMetadata["authz.test"] = mustStruct(t, map[string]any{})
			} else {
				request.Attributes.MetadataContext.FilterMetadata["authz.test"] = mustStruct(t, map[string]any{
					"attributes": test.attributes,
				})
			}
			if _, err := ResolveInputs(loadInputsConfig(t), request); !errors.Is(err, test.wantErr) || !strings.Contains(err.Error(), test.want) {
				t.Errorf("ResolveInputs() error = %v, want %v with detail %q", err, test.wantErr, test.want)
			}
		})
	}
}

func TestResolveInputsReadsJWTMetadataObjectOrJSON(t *testing.T) {
	for _, test := range []struct {
		name    string
		payload any
	}{
		{name: "object", payload: map[string]any{"iss": "https://idp.example.test/", "organization_id": "org/acme"}},
		{name: "JSON string", payload: baseJWTPayload},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := newInputRequest()
			setInputJWT(t, request, test.payload)
			if _, err := ResolveInputs(loadInputsConfig(t), request); err != nil {
				t.Fatalf("ResolveInputs() error = %v", err)
			}
		})
	}
}

func TestResolveInputsRejectsInvalidJWTMetadata(t *testing.T) {
	tests := []struct {
		name    string
		payload any
		want    string
		wantErr error
	}{
		{name: "missing", payload: nil, want: "jwt: no non-empty source", wantErr: ErrInvalidJWT},
		{name: "malformed JSON", payload: "not-json-secret", want: "jwt: payload must be a JSON object", wantErr: ErrInvalidJWT},
		{name: "JSON array", payload: `[]`, want: "jwt: payload must be a JSON object", wantErr: ErrInvalidJWT},
		{name: "empty object", payload: "{}", want: "jwt: payload must be a non-empty object", wantErr: ErrInvalidJWT},
		{name: "wrong type", payload: true, want: "jwt: payload must be an object or JSON object string", wantErr: ErrInvalidJWT},
		{name: "missing issuer", payload: map[string]any{"organization_id": "org/acme"}, want: "jwt: iss claim must be a non-empty string", wantErr: ErrInvalidJWT},
		{name: "unknown issuer", payload: map[string]any{"iss": "https://unknown.example.test/", "organization_id": "org/acme"}, want: "jwt: no role mapping matches iss claim", wantErr: ErrUnknownIssuer},
		{name: "no subjects", payload: map[string]any{"iss": "https://idp.example.test/"}, want: "jwt: no usable subjects", wantErr: ErrNoSubjects},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := newInputRequest()
			if test.payload == nil {
				delete(request.Attributes.MetadataContext.FilterMetadata, "envoy.filters.http.jwt_authn")
			} else {
				setInputJWT(t, request, test.payload)
			}
			_, err := ResolveInputs(loadInputsConfig(t), request)
			if !errors.Is(err, test.wantErr) || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("ResolveInputs() error = %v, want %v with detail %q", err, test.wantErr, test.want)
			}
			if strings.Contains(err.Error(), "not-json-secret") {
				t.Errorf("error includes JWT payload: %v", err)
			}
		})
	}
	if _, err := ResolveInputs(loadInputsConfig(t), nil); !errors.Is(err, ErrInvalidRequest) || !strings.Contains(err.Error(), "check request is nil") {
		t.Errorf("ResolveInputs(nil) error = %v, want nil request error", err)
	}
}

func newInputRequest() *authv3.CheckRequest {
	return &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		MetadataContext: &corev3.Metadata{FilterMetadata: map[string]*structpb.Struct{
			"authz.test": newTestStruct(map[string]any{
				"attributes": map[string]any{"tenant_id": "prod", "role": "telemetry:read"},
			}),
			"envoy.filters.http.jwt_authn": newTestStruct(map[string]any{
				"authz_test": map[string]any{"iss": "https://idp.example.test/", "organization_id": "org/acme"},
			}),
		}},
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
			Method: "GET", Path: "/api/v1/telemetry/42?view=full",
		}},
	}}
}

func setInputJWT(t testing.TB, request *authv3.CheckRequest, payload any) {
	t.Helper()
	request.Attributes.MetadataContext.FilterMetadata["envoy.filters.http.jwt_authn"] = mustStruct(t, map[string]any{
		"authz_test": payload,
	})
}

func setInputAttributes(t *testing.T, request *authv3.CheckRequest, attributes map[string]any) {
	t.Helper()
	request.Attributes.MetadataContext.FilterMetadata["authz.test"] = mustStruct(t, map[string]any{
		"attributes": attributes,
	})
}

func loadInputsConfig(t testing.TB) api.API {
	t.Helper()
	contents, err := os.ReadFile("testdata/inputs.api.yaml")
	if err != nil {
		t.Fatalf("read authz test config: %v", err)
	}
	var config api.API
	if err := yaml.Unmarshal(contents, &config); err != nil {
		t.Fatalf("decode authz test config: %v", err)
	}
	if err := config.Valid(); err != nil {
		t.Fatalf("validate authz test config: %v", err)
	}
	return config
}

func mustStruct(t testing.TB, values map[string]any) *structpb.Struct {
	t.Helper()
	object, err := structpb.NewStruct(values)
	if err != nil {
		t.Fatalf("create dynamic metadata: %v", err)
	}
	return object
}

func newTestStruct(values map[string]any) *structpb.Struct {
	object, err := structpb.NewStruct(values)
	if err != nil {
		panic(err)
	}
	return object
}

func assertInputs(t *testing.T, got ResolvedInputs, tenant, role string, subjects []api.SubjectRef) {
	t.Helper()
	wantSubjects := make([]string, len(subjects))
	for index, subject := range subjects {
		wantSubjects[index] = casbin.SubjectKey(subject)
	}
	if got.Tenant != tenant || got.RoleKey != casbin.RoleKey(role) || !slices.Equal(got.SubjectKeys, wantSubjects) {
		t.Errorf("ResolveInputs() = %+v, want tenant %q, role %q, subjects %v", got, tenant, casbin.RoleKey(role), wantSubjects)
	}
}
