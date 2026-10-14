package casbin

import (
	"bytes"
	"flag"
	"os"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"rhobs-authz-new/pkg/api"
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
			name: "unknown role",
			change: func(config *api.API) {
				config.Grants[0].Role = "missing:read"
			},
			want: "unknown role",
		},
		{
			name: "relative route",
			change: func(config *api.API) {
				role := config.Resources[0].Roles["read"]
				role.Paths[0].Path = "api/v1/telemetry"
				config.Resources[0].Roles["read"] = role
			},
			want: "path must start with /",
		},
		{
			name: "unknown local group",
			change: func(config *api.API) {
				config.Grants[0].Subject.ID = "missing"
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
		{Kind: api.SubjectKindPrincipal, Namespace: "email", ID: "a/b"},
		{Kind: api.SubjectKindPrincipal, Namespace: "email/a", ID: "b"},
		{Kind: api.SubjectKindGroup, Namespace: "email", ID: "a/b"},
	}
	keys := make([]string, len(refs))
	for i, ref := range refs {
		keys[i] = SubjectKey(ref)
	}
	if keys[0] == keys[1] || keys[0] == keys[2] || keys[1] == keys[2] {
		t.Errorf("subject keys are not distinct: %v", keys)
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
