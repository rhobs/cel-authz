package api

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestAPIValidFixture(t *testing.T) {
	config := loadAPI(t, "testdata/api.yaml")
	if err := config.Valid(); err != nil {
		t.Errorf("API.Valid() = %v", err)
	}
}

func TestRequestAttributeSourceAcceptsDocumentedValues(t *testing.T) {
	for _, attribute := range []string{"request.http.method", "request.http.path", "request.url_path"} {
		if err := (RequestAttributeSource{Attribute: attribute}).Valid(); err != nil {
			t.Errorf("request attribute %q is invalid: %v", attribute, err)
		}
	}
}

func TestValidReceivers(t *testing.T) {
	config := loadAPI(t, "testdata/api.yaml")
	resource := config.Resources[0]
	role := resource.Roles["read"]
	mapping := config.RoleMappings[0]
	subjectMapping := mapping.Subjects[0]
	grant := config.Grants[0]

	values := []struct {
		name  string
		value interface{ Valid() error }
	}{
		{name: "API", value: config},
		{name: "Resource", value: resource},
		{name: "Role", value: role},
		{name: "PathRule", value: role.Paths[0]},
		{name: "RoleMapping", value: mapping},
		{name: "SubjectMapping", value: subjectMapping},
		{name: "ClaimCondition", value: *subjectMapping.When},
		{name: "ClaimPath", value: subjectMapping.Claim},
		{name: "Group", value: config.Groups[0]},
		{name: "Grant", value: grant},
		{name: "SubjectRef", value: grant.Subject},
		{name: "DataSources", value: config.DataSources},
		{name: "SourceList", value: config.DataSources.PathSource},
		{name: "ContextExtensionSource", value: config.DataSources.TenantSource.AnyOf[0]},
		{name: "RequestAttributeSource", value: config.DataSources.PathSource.AnyOf[0]},
		{name: "DynamicMetadataSource", value: config.DataSources.JWTPayloadSource.AnyOf[1]},
	}
	for _, test := range values {
		t.Run(test.name, func(t *testing.T) {
			if err := test.value.Valid(); err != nil {
				t.Errorf("Valid() = %v", err)
			}
		})
	}

	if err := (ClaimCondition{Claim: &ClaimPath{"active"}, Equals: false}).Valid(); err != nil {
		t.Errorf("false claim condition = %v", err)
	}
	if err := (Group{Name: "empty", Namespace: "local"}).Valid(); err != nil {
		t.Errorf("empty local group = %v", err)
	}
	if err := (Role{Name: "telemetry:read"}).Valid(); err != nil {
		t.Errorf("role without routes = %v", err)
	}
}

func TestValidReceiversRejectInvalidValues(t *testing.T) {
	config := loadAPI(t, "testdata/api.yaml")
	role := config.Resources[0].Roles["read"]
	ref := config.Grants[0].Subject
	grant := config.Grants[0]
	claim := ClaimPath{"email"}
	tests := []struct {
		name  string
		value interface{ Valid() error }
		want  string
	}{
		{name: "resource name", value: Resource{Roles: map[string]Role{"read": role}}, want: "resource name"},
		{name: "resource roles", value: Resource{Name: "telemetry"}, want: "at least one role"},
		{name: "resource action", value: Resource{Name: "telemetry", Roles: map[string]Role{"": role}}, want: "role action"},
		{name: "role name", value: Role{Paths: role.Paths}, want: "role name"},
		{name: "path relative", value: PathRule{Path: "api/v1", Methods: []string{"GET"}}, want: "start with /"},
		{name: "path methods", value: PathRule{Path: "/api/v1"}, want: "at least one method"},
		{name: "empty method", value: PathRule{Path: "/api/v1", Methods: []string{""}}, want: "methods[0]"},
		{name: "mapping type", value: RoleMapping{Type: "opaque"}, want: "unsupported role mapping type"},
		{name: "mapping name", value: RoleMapping{Type: "jwt", Issuer: "https://idp.test", Subjects: config.RoleMappings[0].Subjects}, want: "role mapping name"},
		{name: "mapping issuer", value: RoleMapping{Type: "jwt", Name: "sso", Subjects: config.RoleMappings[0].Subjects}, want: "JWT issuer"},
		{name: "mapping subjects", value: RoleMapping{Type: "jwt", Name: "sso", Issuer: "https://idp.test"}, want: "at least one subject"},
		{name: "subject mapping kind", value: SubjectMapping{Kind: "robot", Namespace: "email", Claim: &claim}, want: "subject kind"},
		{name: "subject mapping namespace", value: SubjectMapping{Kind: SubjectKindPrincipal, Claim: &claim}, want: "subject namespace"},
		{name: "subject mapping claim", value: SubjectMapping{Kind: SubjectKindPrincipal, Namespace: "email"}, want: "claim path"},
		{name: "subject mapping condition", value: SubjectMapping{Kind: SubjectKindPrincipal, Namespace: "email", Claim: &claim, When: &ClaimCondition{}}, want: "when"},
		{name: "condition claim", value: ClaimCondition{}, want: "claim path"},
		{name: "nil claim path", value: (*ClaimPath)(nil), want: "claim path"},
		{name: "empty claim path", value: &ClaimPath{}, want: "claim path"},
		{name: "empty claim component", value: &ClaimPath{"realm_access", ""}, want: "element 1"},
		{name: "group namespace", value: Group{Name: "operators", Namespace: "external"}, want: "local namespace"},
		{name: "group member", value: Group{Name: "operators", Namespace: "local", Members: []SubjectRef{{Kind: "robot", Namespace: "email", ID: "a"}}}, want: "members[0]"},
		{name: "grant tenant", value: Grant{Subject: ref, Role: grant.Role}, want: "grant tenant"},
		{name: "grant subject", value: Grant{Tenant: "test", Role: grant.Role}, want: "subject kind"},
		{name: "grant role", value: Grant{Tenant: "test", Subject: ref}, want: "grant role"},
		{name: "subject kind", value: SubjectRef{Kind: "robot", Namespace: "email", ID: "a"}, want: "subject kind"},
		{name: "subject namespace", value: SubjectRef{Kind: SubjectKindPrincipal, ID: "a"}, want: "subject namespace"},
		{name: "subject ID", value: SubjectRef{Kind: SubjectKindPrincipal, Namespace: "email"}, want: "subject ID"},
		{name: "missing data sources", value: DataSources{}, want: "tenant_source"},
		{name: "empty source list", value: SourceList{}, want: "at least one source"},
		{name: "nil source list entry", value: SourceList{AnyOf: []DataSource{nil}}, want: "any_of[0]"},
		{name: "invalid source list entry", value: SourceList{AnyOf: []DataSource{ContextExtensionSource{}}}, want: "any_of[0]"},
		{name: "context extension key", value: ContextExtensionSource{}, want: "context extension key"},
		{name: "request attribute", value: RequestAttributeSource{}, want: "request attribute"},
		{name: "unsupported request attribute", value: RequestAttributeSource{Attribute: "request.http.host"}, want: "unsupported request attribute"},
		{name: "metadata namespace", value: DynamicMetadataSource{Key: "payload"}, want: "dynamic metadata namespace"},
		{name: "metadata key", value: DynamicMetadataSource{Namespace: "jwt_authn"}, want: "dynamic metadata key"},
		{name: "surrounding whitespace", value: SubjectRef{Kind: SubjectKindPrincipal, Namespace: " email", ID: "a"}, want: "surrounding whitespace"},
		{name: "control character", value: &ClaimPath{"a\nb"}, want: "control characters"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := test.value.Valid(); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("Valid() = %v, want an error containing %q", err, test.want)
			}
		})
	}
}

func TestAPIValidRejectsMissingRolePaths(t *testing.T) {
	for _, test := range []struct {
		name  string
		paths []PathRule
	}{
		{name: "omitted"},
		{name: "empty", paths: []PathRule{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := loadAPI(t, "testdata/api.yaml")
			config.DataSources.ResourceSource = nil
			config.DataSources.ActionSource = nil
			role := config.Resources[0].Roles["read"]
			role.Paths = test.paths
			config.Resources[0].Roles["read"] = role
			if err := config.Valid(); err == nil || !strings.Contains(err.Error(), "role must have at least one path") {
				t.Errorf("API.Valid() = %v, want a missing role path error", err)
			}
		})
	}
}

func TestAPIValidAllowsDirectRolesWithoutPaths(t *testing.T) {
	for _, test := range []struct {
		name       string
		directOnly bool
	}{
		{name: "direct only", directOnly: true},
		{name: "both pairs"},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := loadAPI(t, "testdata/api.yaml")
			if test.directOnly {
				config.DataSources.MethodSource = nil
				config.DataSources.PathSource = nil
			}
			role := config.Resources[0].Roles["read"]
			role.Paths = nil
			config.Resources[0].Roles["read"] = role
			if err := config.Valid(); err != nil {
				t.Errorf("API.Valid() = %v", err)
			}
		})
	}
}

func TestAPIValidRequestSources(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*API)
		want   string
	}{
		{name: "route pair omitted", change: func(config *API) {
			config.DataSources.MethodSource = nil
			config.DataSources.PathSource = nil
		}},
		{name: "direct only without tenant", change: func(config *API) {
			config.DataSources.MethodSource = nil
			config.DataSources.PathSource = nil
			config.DataSources.TenantSource = SourceList{}
		}, want: "tenant_source: any_of must have at least one source"},
		{name: "direct only without JWT", change: func(config *API) {
			config.DataSources.MethodSource = nil
			config.DataSources.PathSource = nil
			config.DataSources.JWTPayloadSource = SourceList{}
		}, want: "jwt_payload_source: any_of must have at least one source"},
		{name: "no source pair", change: func(config *API) {
			config.DataSources.MethodSource = nil
			config.DataSources.PathSource = nil
			config.DataSources.ResourceSource = nil
			config.DataSources.ActionSource = nil
		}, want: "at least one source pair is required"},
		{name: "method source missing", change: func(config *API) {
			config.DataSources.MethodSource = nil
		}, want: "method_source must be configured with path_source"},
		{name: "path source missing", change: func(config *API) {
			config.DataSources.PathSource = nil
		}, want: "path_source must be configured with method_source"},
		{name: "method source empty", change: func(config *API) {
			config.DataSources.MethodSource = &SourceList{}
		}, want: "method_source: any_of must have at least one source"},
		{name: "path source empty", change: func(config *API) {
			config.DataSources.PathSource = &SourceList{}
		}, want: "path_source: any_of must have at least one source"},
		{name: "both pairs without JWT", change: func(config *API) {
			config.DataSources.JWTPayloadSource = SourceList{}
		}, want: "jwt_payload_source: any_of must have at least one source"},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := loadAPI(t, "testdata/api.yaml")
			test.change(&config)
			err := config.Valid()
			if test.want == "" {
				if err != nil {
					t.Errorf("API.Valid() = %v, want valid config", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("API.Valid() = %v, want %q", err, test.want)
			}
		})
	}
}

func TestAPIValidDirectSources(t *testing.T) {
	tests := []struct {
		name   string
		change func(*API)
		want   string
	}{
		{name: "both omitted", change: func(config *API) {
			config.DataSources.ResourceSource = nil
			config.DataSources.ActionSource = nil
		}},
		{name: "resource source missing", change: func(config *API) {
			config.DataSources.ResourceSource = nil
		}, want: "resource_source must be configured with action_source"},
		{name: "action source missing", change: func(config *API) {
			config.DataSources.ActionSource = nil
		}, want: "action_source must be configured with resource_source"},
		{name: "resource source empty", change: func(config *API) {
			config.DataSources.ResourceSource = &SourceList{}
		}, want: "resource_source: any_of must have at least one source"},
		{name: "action source invalid", change: func(config *API) {
			config.DataSources.ActionSource = &SourceList{AnyOf: []DataSource{ContextExtensionSource{}}}
		}, want: "action_source: any_of[0]"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := loadAPI(t, "testdata/api.yaml")
			test.change(&config)
			err := config.Valid()
			if test.want == "" {
				if err != nil {
					t.Fatalf("API.Valid() error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("API.Valid() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestAPIValidRejectsInvalidReferences(t *testing.T) {
	tests := []struct {
		name   string
		change func(*API)
		want   string
	}{
		{
			name: "duplicate resource",
			change: func(config *API) {
				config.Resources = append(config.Resources, config.Resources[0])
			},
			want: "duplicate resource name",
		},
		{
			name: "duplicate role mapping",
			change: func(config *API) {
				config.RoleMappings = append(config.RoleMappings, config.RoleMappings[0])
			},
			want: "duplicate role mapping name",
		},
		{
			name: "duplicate group",
			change: func(config *API) {
				config.Groups = append(config.Groups, config.Groups[0])
			},
			want: "duplicate group name",
		},
		{
			name: "unknown local group member",
			change: func(config *API) {
				config.Groups[0].Members = append(config.Groups[0].Members, SubjectRef{Kind: SubjectKindGroup, Namespace: "local", ID: "missing"})
			},
			want: "unknown local group",
		},
		{
			name: "group cycle",
			change: func(config *API) {
				config.Groups[0].Members = append(config.Groups[0].Members, SubjectRef{Kind: SubjectKindGroup, Namespace: "local", ID: config.Groups[0].Name})
			},
			want: "cycle",
		},
		{
			name: "cycle across groups",
			change: func(config *API) {
				config.Groups = append(config.Groups, Group{
					Name:      "viewers",
					Namespace: "local",
					Members:   []SubjectRef{{Kind: SubjectKindGroup, Namespace: "local", ID: "operators"}},
				})
				config.Groups[0].Members = append(config.Groups[0].Members, SubjectRef{Kind: SubjectKindGroup, Namespace: "local", ID: "viewers"})
			},
			want: "cycle",
		},
		{
			name: "unknown role",
			change: func(config *API) {
				config.Grants[0].Role = "missing:read"
			},
			want: "unknown role",
		},
		{
			name: "unknown local grant group",
			change: func(config *API) {
				config.Grants[0].Subject.ID = "missing"
			},
			want: "unknown local group",
		},
		{
			name: "invalid nested role",
			change: func(config *API) {
				role := config.Resources[0].Roles["read"]
				role.Paths[0].Methods = nil
				config.Resources[0].Roles["read"] = role
			},
			want: "resources[0]",
		},
		{
			name: "invalid data source",
			change: func(config *API) {
				config.DataSources.PathSource.AnyOf[0] = RequestAttributeSource{}
			},
			want: "path_source",
		},
		{
			name: "unsupported request attribute",
			change: func(config *API) {
				config.DataSources.PathSource.AnyOf[0] = RequestAttributeSource{Attribute: "request.http.host"}
			},
			want: "unsupported request attribute",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := loadAPI(t, "testdata/api.yaml")
			test.change(&config)
			if err := config.Valid(); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("API.Valid() = %v, want an error containing %q", err, test.want)
			}
		})
	}
}

func loadAPI(t *testing.T, path string) API {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read API fixture: %v", err)
	}
	var config API
	if err := yaml.Unmarshal(data, &config); err != nil {
		t.Fatalf("decode API fixture: %v", err)
	}
	return config
}
