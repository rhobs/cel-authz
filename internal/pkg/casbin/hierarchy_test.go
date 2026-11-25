package casbin

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"rhobs-ext-authz/pkg/api"
)

func TestNewEnforcerHierarchyLimit(t *testing.T) {
	for _, test := range []struct {
		name    string
		groups  int
		limit   int
		wantErr string
	}{
		{name: "direct grant", limit: 1},
		{name: "custom boundary", groups: 1, limit: 2},
		{name: "custom limit exceeded", groups: 2, limit: 2, wantErr: "requires 3 links, exceeds max-hierarchy-level 2"},
		{name: "default boundary", groups: 9, limit: DefaultMaxHierarchyLevel},
		{name: "default limit exceeded", groups: 10, limit: DefaultMaxHierarchyLevel, wantErr: "requires 11 links, exceeds max-hierarchy-level 10"},
		{name: "increased limit", groups: 10, limit: 11},
		{name: "zero limit", limit: 0, wantErr: "max-hierarchy-level must be positive"},
		{name: "negative limit", limit: -1, wantErr: "max-hierarchy-level must be positive"},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := loadCasbinFixture(t)
			subject := api.SubjectRef{Source: "sso", Kind: api.SubjectKindPrincipal, Namespace: "user", ID: "reader"}
			previous := subject
			config.Groups = nil
			for i := range test.groups {
				name := fmt.Sprintf("group-%d", i)
				config.Groups = append(config.Groups, api.Group{Name: name, Namespace: "local", Members: []api.SubjectRef{previous}})
				previous = api.SubjectRef{Kind: api.SubjectKindGroup, Namespace: "local", ID: name}
			}
			config.Tenants = []api.Tenant{{Name: "prod", Grants: []api.Grant{{Subject: previous, Role: "read"}}}}
			model, policy, err := Compile(config)
			if err != nil {
				t.Fatal(err)
			}
			enforcer, err := NewEnforcer(model, policy, test.limit)
			if test.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantErr) {
					t.Fatalf("NewEnforcer() error = %v, want %q", err, test.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			allowed, err := enforcer.Enforce(SubjectKey(subject), "prod", RoleKey("read"))
			if err != nil || !allowed {
				t.Errorf("Enforce() = %t, %v; want allow at configured limit", allowed, err)
			}
		})
	}
}

func TestHierarchyDepthSeparatesTenants(t *testing.T) {
	model, _, err := Compile(loadCasbinFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	policy, err := os.ReadFile("testdata/hierarchy-tenants.policy.csv")
	if err != nil {
		t.Fatal(err)
	}
	enforcer, err := NewEnforcer(model, policy, 1)
	if err != nil {
		t.Fatalf("unrelated tenant links must not form a chain: %v", err)
	}
	allowed, err := enforcer.Enforce("subject/alice", "prod", "role/read")
	if err != nil || allowed {
		t.Errorf("Enforce() = %t, %v; want deny across tenants", allowed, err)
	}
}
