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

func TestValidReceivers(t *testing.T) {
	config := loadAPI(t, "testdata/api.yaml")
	mapping := config.RoleMappings[0]
	subjectMapping := mapping.Subjects[0]
	grant := config.Tenants[0].Grants[0]
	values := []struct {
		name  string
		value interface{ Valid() error }
	}{
		{name: "API", value: config},
		{name: "RoleMapping", value: mapping},
		{name: "SubjectMapping", value: subjectMapping},
		{name: "ClaimCondition", value: *subjectMapping.When},
		{name: "ClaimPath", value: subjectMapping.Claim},
		{name: "Group", value: config.Groups[0]},
		{name: "Tenant", value: config.Tenants[0]},
		{name: "Grant", value: grant},
		{name: "SubjectRef", value: grant.Subject},
		{name: "DataSources", value: config.DataSources},
		{name: "AttributesSource", value: config.DataSources.Attributes},
		{name: "DynamicMetadataSource", value: config.DataSources.JWT},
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
	if err := (Tenant{Name: "empty"}).Valid(); err != nil {
		t.Errorf("tenant without grants = %v", err)
	}
}

func TestValidReceiversRejectInvalidValues(t *testing.T) {
	config := loadAPI(t, "testdata/api.yaml")
	ref := config.Tenants[0].Grants[0].Subject
	grant := config.Tenants[0].Grants[0]
	claim := ClaimPath{"email"}
	tests := []struct {
		name  string
		value interface{ Valid() error }
		want  string
	}{
		{name: "mapping type", value: RoleMapping{Type: "opaque"}, want: "unsupported role mapping type"},
		{name: "mapping name", value: RoleMapping{Type: JWTSourceName, Issuer: "https://idp.test", Subjects: config.RoleMappings[0].Subjects}, want: "role mapping name"},
		{name: "mapping issuer", value: RoleMapping{Type: JWTSourceName, Name: "sso", Subjects: config.RoleMappings[0].Subjects}, want: "JWT issuer"},
		{name: "mapping subjects", value: RoleMapping{Type: JWTSourceName, Name: "sso", Issuer: "https://idp.test"}, want: "at least one subject"},
		{name: "subject mapping kind", value: SubjectMapping{Kind: "robot", Namespace: "email", Claim: &claim}, want: "subject kind"},
		{name: "subject mapping namespace", value: SubjectMapping{Kind: SubjectKindPrincipal, Claim: &claim}, want: "subject namespace"},
		{name: "local group mapping", value: SubjectMapping{Kind: SubjectKindGroup, Namespace: "local", Claim: &claim}, want: "must not use the local group namespace"},
		{name: "subject mapping claim", value: SubjectMapping{Kind: SubjectKindPrincipal, Namespace: "email"}, want: "claim path"},
		{name: "subject mapping condition", value: SubjectMapping{Kind: SubjectKindPrincipal, Namespace: "email", Claim: &claim, When: &ClaimCondition{}}, want: "when"},
		{name: "condition claim", value: ClaimCondition{}, want: "claim path"},
		{name: "nil claim path", value: (*ClaimPath)(nil), want: "claim path"},
		{name: "empty claim path", value: &ClaimPath{}, want: "claim path"},
		{name: "empty claim component", value: &ClaimPath{"realm_access", ""}, want: "element 1"},
		{name: "group namespace", value: Group{Name: "operators", Namespace: "external"}, want: "local namespace"},
		{name: "group member", value: Group{Name: "operators", Namespace: "local", Members: []SubjectRef{{Kind: "robot", Namespace: "email", ID: "a"}}}, want: "members[0]"},
		{name: "tenant name", value: Tenant{Grants: []Grant{grant}}, want: "tenant name"},
		{name: "tenant whitespace", value: Tenant{Name: " test"}, want: "tenant name must not have surrounding whitespace"},
		{name: "tenant control character", value: Tenant{Name: "test\nname"}, want: "tenant name must not contain control characters"},
		{name: "tenant grant", value: Tenant{Name: "test", Grants: []Grant{{Subject: ref}}}, want: "grants[0]: grant role"},
		{name: "grant subject", value: Grant{Role: grant.Role}, want: "subject kind"},
		{name: "grant role", value: Grant{Subject: ref}, want: "grant role"},
		{name: "subject kind", value: SubjectRef{Kind: "robot", Namespace: "email", ID: "a"}, want: "subject kind"},
		{name: "subject namespace", value: SubjectRef{Kind: SubjectKindPrincipal, ID: "a"}, want: "subject namespace"},
		{name: "subject ID", value: SubjectRef{Kind: SubjectKindPrincipal, Namespace: "email"}, want: "subject ID"},
		{name: "principal source", value: SubjectRef{Kind: SubjectKindPrincipal, Namespace: "email", ID: "a"}, want: "subject source must not be empty"},
		{name: "external group source", value: SubjectRef{Kind: SubjectKindGroup, Namespace: "role", ID: "reader"}, want: "subject source must not be empty"},
		{name: "source whitespace", value: SubjectRef{Source: " sso", Kind: SubjectKindPrincipal, Namespace: "email", ID: "a"}, want: "subject source must not have surrounding whitespace"},
		{name: "source control character", value: SubjectRef{Source: "sso\nother", Kind: SubjectKindPrincipal, Namespace: "email", ID: "a"}, want: "subject source must not contain control characters"},
		{name: "local group source", value: SubjectRef{Source: "sso", Kind: SubjectKindGroup, Namespace: "local", ID: "operators"}, want: "local group must not have a source"},
		{name: "missing JWT metadata namespace", value: DynamicMetadataSource{Key: "payload"}, want: "dynamic metadata namespace"},
		{name: "missing JWT metadata key", value: DynamicMetadataSource{Namespace: "jwt_authn"}, want: "dynamic metadata key"},
		{name: "missing attribute namespace", value: AttributesSource{Key: "attrs", Role: "role", Tenant: "tenant"}, want: "dynamic metadata namespace"},
		{name: "missing attribute key", value: AttributesSource{Namespace: "authz", Role: "role", Tenant: "tenant"}, want: "dynamic metadata key"},
		{name: "missing role mapping", value: AttributesSource{Namespace: "authz", Key: "attrs", Tenant: "tenant"}, want: "role attribute key"},
		{name: "missing tenant mapping", value: AttributesSource{Namespace: "authz", Key: "attrs", Role: "role"}, want: "tenant attribute key"},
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

func TestAPIValidRejectsInvalidReferences(t *testing.T) {
	tests := []struct {
		name   string
		change func(*API)
		want   string
	}{
		{
			name: "unknown grant source",
			change: func(config *API) {
				config.Tenants[0].Grants[0].Subject = SubjectRef{Source: "missing", Kind: SubjectKindPrincipal, Namespace: "email", ID: "a"}
			},
			want: "tenants[0].grants[0]: unknown subject source",
		},
		{
			name: "missing grant source",
			change: func(config *API) {
				config.Tenants[0].Grants[0].Subject = SubjectRef{Kind: SubjectKindGroup, Namespace: "role", ID: "reader"}
			},
			want: "tenants[0]: grants[0]: subject: subject source must not be empty",
		},
		{
			name: "unknown group member source",
			change: func(config *API) {
				config.Groups[0].Members[0].Source = "missing"
			},
			want: "groups[0].members[0]: unknown subject source",
		},
		{
			name: "missing group member source",
			change: func(config *API) {
				config.Groups[0].Members[0].Source = ""
			},
			want: "groups[0]: members[0]: subject source must not be empty",
		},
		{
			name: "duplicate tenant",
			change: func(config *API) {
				config.Tenants = append(config.Tenants, config.Tenants[0])
			},
			want: "tenants[1]: duplicate tenant name",
		},
		{
			name: "missing tenant name",
			change: func(config *API) {
				config.Tenants[0].Name = ""
			},
			want: "tenants[0]: tenant name",
		},
		{
			name: "invalid nested grant",
			change: func(config *API) {
				config.Tenants[0].Grants = append(config.Tenants[0].Grants, Grant{})
			},
			want: "tenants[0]: grants[1]: subject",
		},
		{
			name: "unknown local group grant",
			change: func(config *API) {
				config.Tenants[0].Grants[0].Subject.ID = "missing"
			},
			want: "tenants[0].grants[0]: unknown local group",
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
			name: "invalid JWT metadata source",
			change: func(config *API) {
				config.DataSources.JWT.Key = ""
			},
			want: "data_sources: jwt: dynamic metadata key",
		},
		{
			name: "invalid attributes mapping",
			change: func(config *API) {
				config.DataSources.Attributes.Role = " "
			},
			want: "data_sources: attributes: role attribute key",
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
