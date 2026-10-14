package api

import (
	"os"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestDecodeAPI(t *testing.T) {
	file, err := os.Open("testdata/api.yaml")
	if err != nil {
		t.Fatalf("open API fixture: %v", err)
	}
	defer func() { _ = file.Close() }()

	decoder := yaml.NewDecoder(file)
	decoder.KnownFields(true)
	var config API
	if err := decoder.Decode(&config); err != nil {
		t.Fatalf("decode API fixture: %v", err)
	}

	if len(config.Resources) != 1 {
		t.Fatalf("resources = %+v, want one resource", config.Resources)
	}
	readRole := config.Resources[0].Roles["read"]
	if readRole.Name != "telemetry:read" || len(readRole.Paths) != 1 || readRole.Paths[0].Path != "/api/v1/telemetry/{id}" || !slices.Equal(readRole.Paths[0].Methods, []string{"GET"}) {
		t.Errorf("read role = %+v, want the telemetry read route", readRole)
	}
	if len(config.RoleMappings) != 1 || len(config.RoleMappings[0].Subjects) != 2 {
		t.Fatalf("role mappings = %+v, want one mapping with two subjects", config.RoleMappings)
	}
	if got := config.RoleMappings[0]; got.Type != "jwt" || got.Name != "sso" || got.Issuer != "https://idp.example.test/" {
		t.Errorf("role mapping = %+v, want the sso issuer", got)
	}
	subjects := config.RoleMappings[0].Subjects
	if got := subjects[0].When; got == nil || got.Claim == nil || !slices.Equal(*got.Claim, ClaimPath{"email_verified"}) || !got.Equals {
		t.Errorf("email condition = %+v, want email_verified equals true", got)
	}
	if got := subjects[1].Claim; got == nil || !slices.Equal(*got, ClaimPath{"realm_access", "roles"}) || !subjects[1].Many {
		t.Errorf("role claim = %v, want a nested, many-valued claim", got)
	}
	if len(config.Groups) != 1 || config.Groups[0].Namespace != "local" || len(config.Groups[0].Members) != 1 {
		t.Errorf("groups = %+v, want a local group with one member", config.Groups)
	}
	if len(config.Grants) != 1 || config.Grants[0].Subject.Namespace != "local" || config.Grants[0].Role != "telemetry:read" {
		t.Errorf("grants = %+v, want a local group grant", config.Grants)
	}
	if got := config.DataSources.PathSource.AnyOf; len(got) != 2 || got[0].Attribute != "request.url_path" || got[1].Key != "path" {
		t.Errorf("path sources = %+v, want request.url_path before context extension", got)
	}
	if got := config.DataSources.JWTPayloadSource.AnyOf; len(got) != 2 || got[1].Type != "dynamic_metadata" || got[1].Namespace != "envoy.filters.http.jwt_authn" {
		t.Errorf("JWT sources = %+v, want a dynamic metadata fallback", got)
	}
}

func TestClaimPathRejectsInvalidValues(t *testing.T) {
	for _, input := range []string{
		"claim: 42\n",
		"claim: []\n",
		"claim: ' '\n",
		"claim: [realm_access, 42]\n",
		"claim: [realm_access, ' ']\n",
		"claim: {realm_access: roles}\n",
	} {
		var value struct {
			Claim *ClaimPath `yaml:"claim"`
		}
		if err := yaml.Unmarshal([]byte(input), &value); err == nil {
			t.Errorf("decoded invalid claim %q", input)
		}
	}
}

func TestClaimPathMarshalYAML(t *testing.T) {
	type claimDocument struct {
		Claim *ClaimPath `yaml:"claim"`
	}
	tests := []struct {
		name string
		path ClaimPath
		want string
	}{
		{name: "top-level", path: ClaimPath{"email"}, want: "claim: email\n"},
		{name: "nested", path: ClaimPath{"realm_access", "roles"}, want: "claim:\n    - realm_access\n    - roles\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			encoded, err := yaml.Marshal(claimDocument{Claim: &test.path})
			if err != nil {
				t.Fatalf("marshal claim path: %v", err)
			}
			if got := string(encoded); got != test.want {
				t.Errorf("marshaled claim = %q, want %q", got, test.want)
			}

			var decoded claimDocument
			if err := yaml.Unmarshal(encoded, &decoded); err != nil {
				t.Fatalf("decode marshaled claim path: %v", err)
			}
			if decoded.Claim == nil || !slices.Equal(*decoded.Claim, test.path) {
				t.Errorf("decoded claim path = %v, want %v", decoded.Claim, test.path)
			}
		})
	}
}

func TestSubjectMappingMarshalYAML(t *testing.T) {
	tests := []struct {
		name    string
		mapping SubjectMapping
		want    string
	}{
		{
			name: "claim with condition",
			mapping: SubjectMapping{
				Kind:      SubjectKindPrincipal,
				Namespace: "email",
				Claim:     &ClaimPath{"email"},
				When:      &ClaimCondition{Claim: &ClaimPath{"email_verified"}, Equals: true},
			},
			want: "kind: principal\nnamespace: email\nclaim: email\nwhen:\n    claim: email_verified\n    equals: true\n",
		},
		{
			name: "nested claim",
			mapping: SubjectMapping{
				Kind:      SubjectKindGroup,
				Namespace: "role",
				Claim:     &ClaimPath{"realm_access", "roles"},
				Many:      true,
			},
			want: "kind: group\nnamespace: role\nclaim:\n    - realm_access\n    - roles\nmany: true\n",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			encoded, err := yaml.Marshal(test.mapping)
			if err != nil {
				t.Fatalf("marshal subject mapping: %v", err)
			}
			if got := string(encoded); got != test.want {
				t.Errorf("marshaled subject mapping = %q, want %q", got, test.want)
			}
		})
	}
}

func TestClaimPathMarshalRejectsInvalidValues(t *testing.T) {
	for _, path := range []ClaimPath{nil, {""}, {"realm_access", ""}, {" "}} {
		if _, err := yaml.Marshal(&path); err == nil {
			t.Errorf("marshaled invalid claim path %v", path)
		}
	}
}
