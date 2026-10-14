package authz

import (
	"os"
	"slices"
	"strings"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/protobuf/types/known/structpb"
	"gopkg.in/yaml.v3"

	"rhobs-authz-new/internal/pkg/casbin"
	"rhobs-authz-new/pkg/api"
)

const baseJWTPayload = `{"iss":"https://idp.example.test/","organization_id":"org/acme"}`

func TestResolveInputsMapsContextClaimsToCasbinKeys(t *testing.T) {
	config := loadInputsConfig(t)
	request := newInputRequest()
	request.Attributes.ContextExtensions["method"] = "POST"
	request.Attributes.ContextExtensions["path"] = "/api/v1/telemetry"
	request.Attributes.ContextExtensions["jwt_payload"] = `{"iss":"https://idp.example.test/","organization_id":"org/acme","email":"reader@example.test","email_verified":true,"realm_access":{"roles":["telemetry-reader","telemetry-reader","",12]},"user_id":"u123"}`
	request.Attributes.MetadataContext = &corev3.Metadata{FilterMetadata: map[string]*structpb.Struct{
		"authz.test": mustStruct(t, map[string]any{"tenant": "other"}),
		"envoy.filters.http.jwt_authn": mustStruct(t, map[string]any{
			"authz_test": map[string]any{"iss": "https://idp.example.test/", "organization_id": "other"},
		}),
	}}

	inputs, err := ResolveInputs(config, request)
	if err != nil {
		t.Fatalf("ResolveInputs() error = %v", err)
	}
	assertInputs(t, inputs, "prod", "telemetry:read", []api.SubjectRef{
		{Kind: api.SubjectKindPrincipal, Namespace: "organization", ID: "org/acme"},
		{Kind: api.SubjectKindPrincipal, Namespace: "email", ID: "reader@example.test"},
		{Kind: api.SubjectKindGroup, Namespace: "role", ID: "telemetry-reader"},
		{Kind: api.SubjectKindPrincipal, Namespace: "user", ID: "u123"},
	})
}

func TestResolveInputsUsesFallbackSourcesAndCompiledPolicy(t *testing.T) {
	config := loadInputsConfig(t)
	request := &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		ContextExtensions: map[string]string{
			"tenant": "",
			"method": "GET",
			"path":   "/api/v1/telemetry/42?view=full",
		},
		MetadataContext: &corev3.Metadata{FilterMetadata: map[string]*structpb.Struct{
			"authz.test": mustStruct(t, map[string]any{"tenant": "prod"}),
			"envoy.filters.http.jwt_authn": mustStruct(t, map[string]any{
				"authz_test": map[string]any{
					"iss":          "https://idp.example.test/",
					"realm_access": map[string]any{"roles": []any{"telemetry-reader"}},
				},
			}),
		}},
	}}

	inputs, err := ResolveInputs(config, request)
	if err != nil {
		t.Fatalf("ResolveInputs() error = %v", err)
	}
	assertInputs(t, inputs, "prod", "telemetry:read", []api.SubjectRef{
		{Kind: api.SubjectKindGroup, Namespace: "role", ID: "telemetry-reader"},
	})

	model, policy, err := casbin.Compile(config)
	if err != nil {
		t.Fatalf("compile API config: %v", err)
	}
	enforcer, err := casbin.NewEnforcer(model, policy)
	if err != nil {
		t.Fatalf("load Casbin policy: %v", err)
	}
	for _, test := range []struct {
		tenant string
		want   bool
	}{
		{tenant: "prod", want: true},
		{tenant: "other", want: false},
	} {
		allowed, err := enforcer.Enforce(inputs.SubjectKeys[0], test.tenant, inputs.RoleKey)
		if err != nil {
			t.Fatalf("Enforce() error = %v", err)
		}
		if allowed != test.want {
			t.Errorf("Enforce() for tenant %q = %t, want %t", test.tenant, allowed, test.want)
		}
	}
}

func TestResolveInputsDirectResourceAction(t *testing.T) {
	config := loadInputsConfig(t)
	request := newInputRequest()
	request.Attributes.Request = nil
	request.Attributes.ContextExtensions["resource"] = "telemetry"
	request.Attributes.ContextExtensions["action"] = "read"

	inputs, err := ResolveInputs(config, request)
	if err != nil {
		t.Fatalf("ResolveInputs() error = %v", err)
	}
	assertInputs(t, inputs, "prod", "telemetry:read", []api.SubjectRef{
		{Kind: api.SubjectKindPrincipal, Namespace: "organization", ID: "org/acme"},
	})

	model, policy, err := casbin.Compile(config)
	if err != nil {
		t.Fatalf("compile API config: %v", err)
	}
	enforcer, err := casbin.NewEnforcer(model, policy)
	if err != nil {
		t.Fatalf("load Casbin policy: %v", err)
	}
	allowed, err := enforcer.Enforce(inputs.SubjectKeys[0], inputs.Tenant, inputs.RoleKey)
	if err != nil {
		t.Fatalf("enforce direct resource/action: %v", err)
	}
	if !allowed {
		t.Error("direct resource/action did not resolve to the granted role")
	}
}

func TestResolveInputsDirectRequiresJWT(t *testing.T) {
	for _, test := range []struct {
		name       string
		directOnly bool
	}{
		{name: "direct only", directOnly: true},
		{name: "both pairs"},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := loadInputsConfig(t)
			if test.directOnly {
				config.DataSources.MethodSource = nil
				config.DataSources.PathSource = nil
				for action, role := range config.Resources[0].Roles {
					role.Paths = nil
					config.Resources[0].Roles[action] = role
				}
			}
			if err := config.Valid(); err != nil {
				t.Fatalf("validate direct config: %v", err)
			}
			request := newInputRequest()
			request.Attributes.Request = nil
			request.Attributes.ContextExtensions["resource"] = "telemetry"
			request.Attributes.ContextExtensions["action"] = "read"

			inputs, err := ResolveInputs(config, request)
			if err != nil {
				t.Fatalf("ResolveInputs() error = %v", err)
			}
			assertInputs(t, inputs, "prod", "telemetry:read", []api.SubjectRef{
				{Kind: api.SubjectKindPrincipal, Namespace: "organization", ID: "org/acme"},
			})
			if test.directOnly {
				if _, _, err := casbin.Compile(config); err != nil {
					t.Fatalf("compile direct-only config: %v", err)
				}
			}
			delete(request.Attributes.ContextExtensions, "jwt_payload")
			if _, err := ResolveInputs(config, request); err == nil || !strings.Contains(err.Error(), "jwt_payload_source: no non-empty source") {
				t.Fatalf("ResolveInputs() without JWT = %v", err)
			}
			request.Attributes.MetadataContext = &corev3.Metadata{FilterMetadata: map[string]*structpb.Struct{
				"envoy.filters.http.jwt_authn": mustStruct(t, map[string]any{
					"authz_test": map[string]any{"iss": "https://idp.example.test/", "organization_id": "org/acme"},
				}),
			}}
			inputs, err = ResolveInputs(config, request)
			if err != nil {
				t.Fatalf("ResolveInputs() with JWT metadata error = %v", err)
			}
			assertInputs(t, inputs, "prod", "telemetry:read", []api.SubjectRef{
				{Kind: api.SubjectKindPrincipal, Namespace: "organization", ID: "org/acme"},
			})
			delete(request.Attributes.ContextExtensions, "tenant")
			if _, err := ResolveInputs(config, request); err == nil || !strings.Contains(err.Error(), "tenant_source: no non-empty source") {
				t.Fatalf("ResolveInputs() without tenant = %v", err)
			}
			if test.directOnly {
				request.Attributes.ContextExtensions["tenant"] = "prod"
				delete(request.Attributes.ContextExtensions, "resource")
				delete(request.Attributes.ContextExtensions, "action")
				if _, err := ResolveInputs(config, request); err == nil || !strings.Contains(err.Error(), "resource and action must both be provided") {
					t.Fatalf("ResolveInputs() without resource/action = %v", err)
				}
			}
		})
	}
}

func TestResolveInputsDirectUsesConfiguredSourcesAndRoleName(t *testing.T) {
	config := loadInputsConfig(t)
	config.DataSources.ResourceSource = &api.SourceList{AnyOf: []api.DataSource{
		api.ContextExtensionSource{Key: "preferred_resource"},
		api.ContextExtensionSource{Key: "resource"},
	}}
	config.DataSources.ActionSource = &api.SourceList{AnyOf: []api.DataSource{
		api.ContextExtensionSource{Key: "action"},
		api.ContextExtensionSource{Key: "fallback_action"},
	}}
	role := config.Resources[0].Roles["read"]
	role.Name = "telemetry:view"
	config.Resources[0].Roles["read"] = role
	for index := range config.Grants {
		if config.Grants[index].Role == "telemetry:read" {
			config.Grants[index].Role = "telemetry:view"
		}
	}
	if err := config.Valid(); err != nil {
		t.Fatalf("validate direct-check config: %v", err)
	}
	request := newInputRequest()
	request.Attributes.Request = nil
	request.Attributes.ContextExtensions["resource"] = "telemetry"
	request.Attributes.ContextExtensions["action"] = "read"
	request.Attributes.ContextExtensions["fallback_action"] = "write"
	request.Attributes.ContextExtensions["role"] = "telemetry:write"

	inputs, err := ResolveInputs(config, request)
	if err != nil {
		t.Fatalf("ResolveInputs() error = %v", err)
	}
	assertInputs(t, inputs, "prod", "telemetry:view", []api.SubjectRef{
		{Kind: api.SubjectKindPrincipal, Namespace: "organization", ID: "org/acme"},
	})
}

func TestResolveInputsIgnoresUnconfiguredInputs(t *testing.T) {
	config := loadInputsConfig(t)
	config.DataSources.ResourceSource = nil
	config.DataSources.ActionSource = nil
	request := newInputRequest()
	request.Attributes.ContextExtensions["resource"] = "missing"
	request.Attributes.ContextExtensions["action"] = "write"
	request.Attributes.ContextExtensions["role"] = "telemetry:write"

	inputs, err := ResolveInputs(config, request)
	if err != nil {
		t.Fatalf("ResolveInputs() error = %v", err)
	}
	assertInputs(t, inputs, "prod", "telemetry:read", []api.SubjectRef{
		{Kind: api.SubjectKindPrincipal, Namespace: "organization", ID: "org/acme"},
	})
}

func TestResolveInputsRejectsInvalidDirectInputs(t *testing.T) {
	tests := []struct {
		name   string
		change func(*authv3.CheckRequest)
		want   string
	}{
		{name: "resource without action", change: func(request *authv3.CheckRequest) {
			request.Attributes.ContextExtensions["resource"] = "telemetry"
		}, want: "resource and action must both be provided"},
		{name: "action without resource", change: func(request *authv3.CheckRequest) {
			request.Attributes.ContextExtensions["action"] = "read"
		}, want: "resource and action must both be provided"},
		{name: "mixed method and path", change: func(request *authv3.CheckRequest) {
			request.Attributes.Request = &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
				Method: "GET", Path: "/api/v1/telemetry/42",
			}}
			request.Attributes.ContextExtensions["resource"] = "telemetry"
			request.Attributes.ContextExtensions["action"] = "read"
		}, want: "mutually exclusive"},
		{name: "mixed method only", change: func(request *authv3.CheckRequest) {
			request.Attributes.Request = &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{Method: "GET"}}
			request.Attributes.ContextExtensions["resource"] = "telemetry"
			request.Attributes.ContextExtensions["action"] = "read"
		}, want: "mutually exclusive"},
		{name: "mixed path only", change: func(request *authv3.CheckRequest) {
			request.Attributes.Request = &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{Path: "/api/v1/telemetry/42"}}
			request.Attributes.ContextExtensions["resource"] = "telemetry"
			request.Attributes.ContextExtensions["action"] = "read"
		}, want: "mutually exclusive"},
		{name: "mixed configured fallback", change: func(request *authv3.CheckRequest) {
			request.Attributes.ContextExtensions["resource"] = "telemetry"
			request.Attributes.ContextExtensions["action"] = "read"
			request.Attributes.ContextExtensions["method"] = "GET"
			request.Attributes.ContextExtensions["path"] = "/api/v1/telemetry/42"
		}, want: "mutually exclusive"},
		{name: "unknown resource", change: func(request *authv3.CheckRequest) {
			request.Attributes.ContextExtensions["resource"] = "missing"
			request.Attributes.ContextExtensions["action"] = "read"
		}, want: "unknown resource"},
		{name: "unknown action", change: func(request *authv3.CheckRequest) {
			request.Attributes.ContextExtensions["resource"] = "telemetry"
			request.Attributes.ContextExtensions["action"] = "delete"
		}, want: "unknown action"},
		{name: "resource whitespace", change: func(request *authv3.CheckRequest) {
			request.Attributes.ContextExtensions["resource"] = " telemetry"
			request.Attributes.ContextExtensions["action"] = "read"
		}, want: "resource_source.any_of[0]: value must not have surrounding whitespace"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := newInputRequest()
			request.Attributes.Request = nil
			test.change(request)
			if _, err := ResolveInputs(loadInputsConfig(t), request); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("ResolveInputs() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestResolveInputsMatchesRoutes(t *testing.T) {
	tests := []struct {
		name     string
		method   string
		path     string
		change   func(*api.API)
		wantRole string
		wantErr  string
	}{
		{name: "read with query", method: "GET", path: "/api/v1/telemetry/42?view=full", wantRole: "telemetry:read"},
		{name: "head", method: "HEAD", path: "/api/v1/telemetry/42", wantRole: "telemetry:read"},
		{name: "write", method: "POST", path: "/api/v1/telemetry", wantRole: "telemetry:write"},
		{name: "literal route", method: "GET", path: "/api/v1/telemetry", wantRole: "telemetry:read"},
		{name: "encoded slash stays in one segment", method: "GET", path: "/api/v1/telemetry/a%2Fb", wantRole: "telemetry:read"},
		{
			name: "raw path attribute", method: "GET", path: "/api/v1/telemetry/42?view=full", wantRole: "telemetry:read",
			change: func(config *api.API) {
				config.DataSources.PathSource.AnyOf = []api.DataSource{api.RequestAttributeSource{Attribute: "request.http.path"}}
			},
		},
		{
			name: "duplicate rules with same role", method: "GET", path: "/api/v1/telemetry/42", wantRole: "telemetry:read",
			change: func(config *api.API) {
				role := config.Resources[0].Roles["read"]
				role.Paths = append(role.Paths, api.PathRule{Path: "/api/v1/telemetry/{other}", Methods: []string{"GET"}})
				config.Resources[0].Roles["read"] = role
			},
		},
		{name: "extra segment", method: "GET", path: "/api/v1/telemetry/42/extra", wantErr: "no role matches"},
		{name: "empty placeholder", method: "GET", path: "/api/v1/telemetry/", wantErr: "no role matches"},
		{name: "method case", method: "get", path: "/api/v1/telemetry/42", wantErr: "no role matches"},
		{name: "unknown path", method: "GET", path: "/api/v1/unknown", wantErr: "no role matches"},
		{
			name: "ambiguous literal and placeholder", method: "GET", path: "/api/v1/telemetry/special", wantErr: "multiple roles match",
			change: func(config *api.API) {
				config.Resources[0].Roles["special"] = api.Role{
					Name:  "telemetry:special",
					Paths: []api.PathRule{{Path: "/api/v1/telemetry/special", Methods: []string{"GET"}}},
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := loadInputsConfig(t)
			if test.change != nil {
				test.change(&config)
			}
			request := newInputRequest()
			request.Attributes.Request.Http.Method = test.method
			request.Attributes.Request.Http.Path = test.path
			inputs, err := ResolveInputs(config, request)
			if test.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantErr) {
					t.Fatalf("ResolveInputs() error = %v, want %q", err, test.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ResolveInputs() error = %v", err)
			}
			assertInputs(t, inputs, "prod", test.wantRole, []api.SubjectRef{
				{Kind: api.SubjectKindPrincipal, Namespace: "organization", ID: "org/acme"},
			})
		})
	}
}

func TestResolveInputsMapsJWTClaims(t *testing.T) {
	tests := []struct {
		name     string
		payload  string
		change   func(*api.API)
		subjects []api.SubjectRef
		wantErr  string
	}{
		{
			name: "email condition true", payload: `{"iss":"https://idp.example.test/","email":"reader@example.test","email_verified":true}`,
			subjects: []api.SubjectRef{{Kind: api.SubjectKindPrincipal, Namespace: "email", ID: "reader@example.test"}},
		},
		{
			name: "email condition false", payload: `{"iss":"https://idp.example.test/","email":"reader@example.test","email_verified":false}`,
			change:   func(config *api.API) { config.RoleMappings[0].Subjects[1].When.Equals = false },
			subjects: []api.SubjectRef{{Kind: api.SubjectKindPrincipal, Namespace: "email", ID: "reader@example.test"}},
		},
		{
			name: "nested condition", payload: `{"iss":"https://idp.example.test/","email":"reader@example.test","flags":{"verified":true}}`,
			change: func(config *api.API) {
				config.RoleMappings[0].Subjects[1].When.Claim = &api.ClaimPath{"flags", "verified"}
			},
			subjects: []api.SubjectRef{{Kind: api.SubjectKindPrincipal, Namespace: "email", ID: "reader@example.test"}},
		},
		{
			name: "many skips invalid values", payload: `{"iss":"https://idp.example.test/","realm_access":{"roles":["telemetry-reader","other","telemetry-reader",7,"", " other "]}}`,
			subjects: []api.SubjectRef{
				{Kind: api.SubjectKindGroup, Namespace: "role", ID: "telemetry-reader"},
				{Kind: api.SubjectKindGroup, Namespace: "role", ID: "other"},
			},
		},
		{name: "missing issuer", payload: `{"organization_id":"org/acme"}`, wantErr: "iss claim"},
		{name: "different issuer", payload: `{"iss":"https://other.example.test/","organization_id":"org/acme"}`, wantErr: "no role mapping"},
		{name: "false condition skips email", payload: `{"iss":"https://idp.example.test/","email":"reader@example.test","email_verified":false}`, wantErr: "no usable subjects"},
		{name: "condition requires boolean", payload: `{"iss":"https://idp.example.test/","email":"reader@example.test","email_verified":"true"}`, wantErr: "no usable subjects"},
		{name: "many requires list", payload: `{"iss":"https://idp.example.test/","realm_access":{"roles":"telemetry-reader"}}`, wantErr: "no usable subjects"},
		{name: "subject ID requires string", payload: `{"iss":"https://idp.example.test/","organization_id":42}`, wantErr: "no usable subjects"},
		{name: "subject ID rejects whitespace", payload: `{"iss":"https://idp.example.test/","organization_id":" org/acme "}`, wantErr: "no usable subjects"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := loadInputsConfig(t)
			if test.change != nil {
				test.change(&config)
			}
			request := newInputRequest()
			request.Attributes.ContextExtensions["jwt_payload"] = test.payload
			inputs, err := ResolveInputs(config, request)
			if test.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantErr) {
					t.Fatalf("ResolveInputs() error = %v, want %q", err, test.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ResolveInputs() error = %v", err)
			}
			assertInputs(t, inputs, "prod", "telemetry:read", test.subjects)
		})
	}
}

func TestResolveInputsRejectsMissingOrMalformedSources(t *testing.T) {
	tests := []struct {
		name   string
		change func(*api.API, *authv3.CheckRequest)
		want   string
	}{
		{name: "missing tenant", change: func(_ *api.API, request *authv3.CheckRequest) {
			delete(request.Attributes.ContextExtensions, "tenant")
		}, want: "tenant_source: no non-empty source"},
		{name: "tenant with whitespace", change: func(_ *api.API, request *authv3.CheckRequest) {
			request.Attributes.ContextExtensions["tenant"] = " prod"
		}, want: "tenant_source.any_of[0]: value must not have surrounding whitespace"},
		{name: "wrong metadata type", change: func(_ *api.API, request *authv3.CheckRequest) {
			delete(request.Attributes.ContextExtensions, "tenant")
			request.Attributes.MetadataContext = &corev3.Metadata{FilterMetadata: map[string]*structpb.Struct{
				"authz.test": mustStruct(t, map[string]any{"tenant": true}),
			}}
		}, want: "tenant_source.any_of[1]: value must be a string"},
		{name: "missing method", change: func(_ *api.API, request *authv3.CheckRequest) {
			request.Attributes.Request.Http.Method = ""
		}, want: "method_source: no non-empty source"},
		{name: "missing path", change: func(_ *api.API, request *authv3.CheckRequest) {
			request.Attributes.Request.Http.Path = ""
		}, want: "path_source: no non-empty source"},
		{name: "relative path", change: func(_ *api.API, request *authv3.CheckRequest) {
			request.Attributes.Request.Http.Path = "api/v1/telemetry/42"
		}, want: "path_source: path must start with /"},
		{name: "unsupported attribute", change: func(config *api.API, _ *authv3.CheckRequest) {
			config.DataSources.PathSource.AnyOf[0] = api.RequestAttributeSource{Attribute: "request.http.host"}
		}, want: "unsupported request attribute"},
		{name: "missing payload", change: func(_ *api.API, request *authv3.CheckRequest) {
			delete(request.Attributes.ContextExtensions, "jwt_payload")
		}, want: "jwt_payload_source: no non-empty source"},
		{name: "malformed JSON", change: func(_ *api.API, request *authv3.CheckRequest) {
			request.Attributes.ContextExtensions["jwt_payload"] = "not-json"
			request.Attributes.MetadataContext = &corev3.Metadata{FilterMetadata: map[string]*structpb.Struct{
				"envoy.filters.http.jwt_authn": mustStruct(t, map[string]any{
					"authz_test": map[string]any{"iss": "https://idp.example.test/", "organization_id": "org/acme"},
				}),
			}}
		}, want: "jwt_payload_source.any_of[0]: payload must be a JSON object"},
		{name: "JSON array", change: func(_ *api.API, request *authv3.CheckRequest) {
			request.Attributes.ContextExtensions["jwt_payload"] = `[]`
		}, want: "payload must be a JSON object"},
		{name: "empty JSON object", change: func(_ *api.API, request *authv3.CheckRequest) {
			request.Attributes.ContextExtensions["jwt_payload"] = `{}`
		}, want: "payload must be a non-empty object"},
		{name: "wrong metadata payload type", change: func(_ *api.API, request *authv3.CheckRequest) {
			delete(request.Attributes.ContextExtensions, "jwt_payload")
			request.Attributes.MetadataContext = &corev3.Metadata{FilterMetadata: map[string]*structpb.Struct{
				"envoy.filters.http.jwt_authn": mustStruct(t, map[string]any{"authz_test": true}),
			}}
		}, want: "payload must be an object or JSON object string"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := loadInputsConfig(t)
			request := newInputRequest()
			test.change(&config, request)
			_, err := ResolveInputs(config, request)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("ResolveInputs() error = %v, want %q", err, test.want)
			}
			if strings.Contains(err.Error(), "not-json") {
				t.Errorf("error includes JWT payload: %v", err)
			}
		})
	}

	if _, err := ResolveInputs(loadInputsConfig(t), nil); err == nil || !strings.Contains(err.Error(), "check request is nil") {
		t.Errorf("ResolveInputs(nil) error = %v, want nil request error", err)
	}
}

func newInputRequest() *authv3.CheckRequest {
	return &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		ContextExtensions: map[string]string{"tenant": "prod", "jwt_payload": baseJWTPayload},
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
			Method: "GET",
			Path:   "/api/v1/telemetry/42?view=full",
		}},
	}}
}

func loadInputsConfig(t *testing.T) api.API {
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

func mustStruct(t *testing.T, values map[string]any) *structpb.Struct {
	t.Helper()
	object, err := structpb.NewStruct(values)
	if err != nil {
		t.Fatalf("create dynamic metadata: %v", err)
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
