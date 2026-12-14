package casbin

import (
	"bytes"
	"flag"
	"os"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"rhobs-ext-authz/pkg/api"
)

var updateGolden = flag.Bool("update", false, "update Casbin golden files")

func TestCompileGolden(t *testing.T) {
	config := loadCasbinFixture(t)
	model, policy, err := Compile(config)
	if err != nil {
		t.Fatalf("convert API to Casbin: %v", err)
	}
	checkGolden(t, "testdata/model.conf.golden", model)
	checkGolden(t, "testdata/policy.csv.golden", policy)
}

func TestCompileRejectsInvalidReferences(t *testing.T) {
	tests := []struct {
		name   string
		change func(*api.API)
		want   string
	}{
		{
			name: "invalid role mapping",
			change: func(config *api.API) {
				config.RoleMappings[0].Issuer = ""
			},
			want: "JWT issuer",
		},
		{
			name: "invalid data source",
			change: func(config *api.API) {
				config.DataSources.JWT.Key = ""
			},
			want: "data_sources: jwt: dynamic metadata key",
		},
		{
			name: "missing tenant name",
			change: func(config *api.API) {
				config.Tenants[0].Name = ""
			},
			want: "tenants[0]: tenant name",
		},
		{
			name: "duplicate tenant",
			change: func(config *api.API) {
				config.Tenants = append(config.Tenants, config.Tenants[0])
			},
			want: "tenants[2]: duplicate tenant name",
		},
		{
			name: "invalid nested grant",
			change: func(config *api.API) {
				config.Tenants[0].Grants[0].Role = ""
			},
			want: "tenants[0]: grants[0]: grant role",
		},
		{
			name: "unknown local group",
			change: func(config *api.API) {
				config.Tenants[0].Grants[0].Subject.ID = "missing"
			},
			want: "unknown local group",
		},
		{
			name: "unknown group member",
			change: func(config *api.API) {
				config.Groups[0].Members = append(config.Groups[0].Members, api.SubjectRef{
					Kind: api.SubjectKindGroup, Namespace: "local", ID: "missing",
				})
			},
			want: "unknown local group",
		},
		{
			name: "group cycle",
			change: func(config *api.API) {
				config.Groups[0].Members = append(config.Groups[0].Members, api.SubjectRef{
					Kind: api.SubjectKindGroup, Namespace: "local", ID: "operators",
				})
			},
			want: "cycle",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := loadCasbinFixture(t)
			test.change(&config)
			if _, _, err := Compile(config); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("Compile() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestSubjectKeySeparatesComponents(t *testing.T) {
	refs := []api.SubjectRef{
		{Source: "sso", Kind: api.SubjectKindPrincipal, Namespace: "email", ID: "a/b"},
		{Source: "sso", Kind: api.SubjectKindPrincipal, Namespace: "email/a", ID: "b"},
		{Source: "sso", Kind: api.SubjectKindGroup, Namespace: "email", ID: "a/b"},
		{Source: "partner", Kind: api.SubjectKindPrincipal, Namespace: "email", ID: "a/b"},
		{Source: "sso/principal", Kind: api.SubjectKindPrincipal, Namespace: "email", ID: "a/b"},
		{Source: "sso", Kind: "principal/principal", Namespace: "email", ID: "a/b"},
		{Kind: api.SubjectKindGroup, Namespace: "local", ID: "readers"},
		{Source: "sso", Kind: api.SubjectKindGroup, Namespace: "local", ID: "readers"},
	}
	seen := make(map[string]api.SubjectRef, len(refs))
	for _, ref := range refs {
		key := SubjectKey(ref)
		if previous, exists := seen[key]; exists {
			t.Errorf("subject key collision for %v and %v: %q", previous, ref, key)
		}
		seen[key] = ref
	}
}

func TestCompiledPolicyEnforcesRoles(t *testing.T) {
	config := loadCasbinFixture(t)
	config.Tenants = append(config.Tenants, api.Tenant{Name: "empty"})
	model, policy, err := Compile(config)
	if err != nil {
		t.Fatalf("compile API: %v", err)
	}
	enforcer, err := NewEnforcer(model, policy, DefaultMaxHierarchyLevel)
	if err != nil {
		t.Fatalf("load compiled Casbin policy: %v", err)
	}
	tests := []struct {
		name    string
		subject api.SubjectRef
		tenant  string
		role    string
		want    bool
	}{
		{
			name: "nested group in prod", subject: api.SubjectRef{Source: "sso", Kind: "principal", Namespace: "email", ID: "reader@example.test"},
			tenant: "prod", role: "telemetry:read", want: true,
		},
		{
			name: "direct group member in prod", subject: api.SubjectRef{Source: "sso", Kind: "principal", Namespace: "user", ID: "u123"},
			tenant: "prod", role: "telemetry:read", want: true,
		},
		{
			name: "tenant isolation", subject: api.SubjectRef{Source: "sso", Kind: "principal", Namespace: "user", ID: "u123"},
			tenant: "sandbox", role: "telemetry:read",
		},
		{
			name: "tenant without grants", subject: api.SubjectRef{Source: "sso", Kind: "principal", Namespace: "user", ID: "u123"},
			tenant: "empty", role: "telemetry:read",
		},
		{
			name: "unknown tenant", subject: api.SubjectRef{Source: "sso", Kind: "principal", Namespace: "user", ID: "u123"},
			tenant: "missing", role: "telemetry:read",
		},
		{
			name: "external group grant", subject: api.SubjectRef{Source: "sso", Kind: "group", Namespace: "role", ID: "telemetry-reader"},
			tenant: "sandbox", role: "telemetry:read", want: true,
		},
		{
			name: "escaped organization ID", subject: api.SubjectRef{Source: "sso", Kind: "principal", Namespace: "organization", ID: "org/acme"},
			tenant: "prod", role: "reports:read", want: true,
		},
		{
			name: "principal tenant isolation", subject: api.SubjectRef{Source: "sso", Kind: "principal", Namespace: "organization", ID: "org/acme"},
			tenant: "sandbox", role: "reports:read",
		},
		{
			name: "write grant", subject: api.SubjectRef{Source: "sso", Kind: "principal", Namespace: "email", ID: "writer@example.test"},
			tenant: "sandbox", role: "telemetry:write", want: true,
		},
		{
			name: "role isolation", subject: api.SubjectRef{Source: "sso", Kind: "principal", Namespace: "user", ID: "u123"},
			tenant: "prod", role: "telemetry:write",
		},
		{
			name: "unknown role", subject: api.SubjectRef{Source: "sso", Kind: "principal", Namespace: "user", ID: "u123"},
			tenant: "prod", role: "missing:read",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := enforcer.Enforce(SubjectKey(test.subject), test.tenant, RoleKey(test.role))
			if err != nil {
				t.Fatalf("enforce %q: %v", test.role, err)
			}
			if got != test.want {
				t.Errorf("Enforce(%v, %q, %q) = %t, want %t", test.subject, test.tenant, test.role, got, test.want)
			}
		})
	}
}

func TestNewEnforcerRejectsInvalidCompiledInput(t *testing.T) {
	model, _, err := Compile(loadCasbinFixture(t))
	if err != nil {
		t.Fatalf("compile API: %v", err)
	}
	for _, test := range []struct {
		name   string
		model  []byte
		policy []byte
		want   string
	}{
		{name: "invalid model", model: []byte("not a Casbin model"), want: "parse Casbin model"},
		{name: "malformed CSV", model: model, policy: []byte("p,\"unterminated\n"), want: "parse policy row"},
		{name: "missing rule value", model: model, policy: []byte("p\n"), want: "rule type and value"},
		{name: "wrong rule size", model: model, policy: []byte("p,role/one,role/two\n"), want: "invalid policy rule size"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewEnforcer(test.model, test.policy, DefaultMaxHierarchyLevel); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("NewEnforcer() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestCompiledPolicyPreservesSpecialValues(t *testing.T) {
	for _, value := range []string{"a/b", "a%2Fb", "a,b", `a"b`, "a b", "#a", "a:b"} {
		t.Run(value, func(t *testing.T) {
			config := loadCasbinFixture(t)
			config.RoleMappings[0].Name = value
			subject := api.SubjectRef{Source: value, Kind: api.SubjectKindPrincipal, Namespace: value, ID: value}
			config.Groups = nil
			config.Tenants = []api.Tenant{{Name: value, Grants: []api.Grant{{Subject: subject, Role: value}}}}
			model, policy, err := Compile(config)
			if err != nil {
				t.Fatal(err)
			}
			enforcer, err := NewEnforcer(model, policy, DefaultMaxHierarchyLevel)
			if err != nil {
				t.Fatal(err)
			}
			for _, test := range []struct {
				subject api.SubjectRef
				tenant  string
				role    string
				want    bool
			}{
				{subject: subject, tenant: value, role: value, want: true},
				{subject: subject, tenant: value + "-other", role: value},
				{subject: subject, tenant: value, role: value + "-other"},
				{subject: api.SubjectRef{Source: value, Kind: subject.Kind, Namespace: value, ID: value + "-other"}, tenant: value, role: value},
			} {
				allowed, err := enforcer.Enforce(SubjectKey(test.subject), test.tenant, RoleKey(test.role))
				if err != nil || allowed != test.want {
					t.Errorf("Enforce(%v, %q, %q) = %t, %v; want %t", test.subject, test.tenant, test.role, allowed, err, test.want)
				}
			}
		})
	}
}

func TestNewEnforcerAllowsEmptyPolicy(t *testing.T) {
	model, _, err := Compile(loadCasbinFixture(t))
	if err != nil {
		t.Fatalf("compile API: %v", err)
	}
	enforcer, err := NewEnforcer(model, nil, DefaultMaxHierarchyLevel)
	if err != nil {
		t.Fatalf("load empty policy: %v", err)
	}
	allowed, err := enforcer.Enforce(SubjectKey(api.SubjectRef{Source: "sso", Kind: api.SubjectKindPrincipal, Namespace: "email", ID: "reader@example.test"}), "prod", RoleKey("telemetry:read"))
	if err != nil {
		t.Fatalf("enforce empty policy: %v", err)
	}
	if allowed {
		t.Error("empty policy allowed a request")
	}
}

func loadCasbinFixture(t *testing.T) api.API {
	t.Helper()
	content, err := os.ReadFile("testdata/casbin.api.yaml")
	if err != nil {
		t.Fatalf("read Casbin fixture: %v", err)
	}
	decoder := yaml.NewDecoder(bytes.NewReader(content))
	decoder.KnownFields(true)
	var config api.API
	if err := decoder.Decode(&config); err != nil {
		t.Fatalf("decode Casbin fixture: %v", err)
	}
	return config
}

func checkGolden(t *testing.T, path string, got []byte) {
	t.Helper()
	if *updateGolden {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatalf("update %s: %v", path, err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if !slices.Equal(got, want) {
		t.Errorf("%s differs; run make update-golden\nwant:\n%s\ngot:\n%s", path, want, got)
	}
}
