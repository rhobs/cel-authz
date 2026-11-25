package api

import (
	"os"
	"reflect"
	"slices"
	"strings"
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
		t.Fatalf("groups = %+v, want a local group with one member", config.Groups)
	}
	if got := config.Groups[0].Members[0].Source; got != "sso" {
		t.Errorf("group member source = %q, want sso", got)
	}
	if len(config.Tenants) != 1 || config.Tenants[0].Name != "test" {
		t.Fatalf("tenants = %+v, want the test tenant", config.Tenants)
	}
	if grants := config.Tenants[0].Grants; len(grants) != 1 || grants[0].Subject.Namespace != "local" || grants[0].Subject.Source != "" || grants[0].Role != "telemetry:read" {
		t.Errorf("grants = %+v, want a local group grant", grants)
	}
	if got := config.DataSources.JWT; got != (DynamicMetadataSource{Namespace: "envoy.filters.http.jwt_authn", Key: "rhobs_authz"}) {
		t.Errorf("JWT source = %+v, want JWT filter metadata", got)
	}
	if got := config.DataSources.Attributes; got != (AttributesSource{
		Namespace: "authz.test", Key: "attributes", Role: "role", Tenant: "tenant_id",
	}) {
		t.Errorf("attributes source = %+v, want role and tenant field mappings", got)
	}
}

func TestAPIYAMLRoundTrip(t *testing.T) {
	want := loadAPI(t, "testdata/api.yaml")
	encoded, err := yaml.Marshal(want)
	if err != nil {
		t.Fatalf("marshal API: %v", err)
	}
	decoder := yaml.NewDecoder(strings.NewReader(string(encoded)))
	decoder.KnownFields(true)
	var got API
	if err := decoder.Decode(&got); err != nil {
		t.Fatalf("decode API: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("API after round trip = %+v, want %+v", got, want)
	}
}

func TestDataSourcesYAMLRoundTrip(t *testing.T) {
	want := DataSources{
		JWT: DynamicMetadataSource{Namespace: "envoy.filters.http.jwt_authn", Key: "rhobs_authz"},
		Attributes: AttributesSource{
			Namespace: "authz.test", Key: "attributes", Role: "role", Tenant: "tenant_id",
		},
	}
	encoded, err := yaml.Marshal(want)
	if err != nil {
		t.Fatalf("marshal data sources: %v", err)
	}
	decoder := yaml.NewDecoder(strings.NewReader(string(encoded)))
	decoder.KnownFields(true)
	var got DataSources
	if err := decoder.Decode(&got); err != nil {
		t.Fatalf("decode data sources: %v", err)
	}
	if got != want {
		t.Errorf("data sources after round trip = %+v, want %+v", got, want)
	}
}

func TestDataSourcesRejectUnknownFields(t *testing.T) {
	var sources DataSources
	decoder := yaml.NewDecoder(strings.NewReader("attributes:\n  namespace: authz.test\n  key: attrs\n  role: role\n  tenant: tenant\n  any_of: []\n"))
	decoder.KnownFields(true)
	if err := decoder.Decode(&sources); err == nil || !strings.Contains(err.Error(), "field any_of not found") {
		t.Errorf("decode data sources = %v, want any_of to be rejected", err)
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
