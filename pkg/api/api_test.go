package api

import (
	"bytes"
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
	if got := config.DataSources.ResourceSource; got == nil || len(got.AnyOf) != 1 || got.AnyOf[0] != (ContextExtensionSource{Key: "resource"}) {
		t.Errorf("resource sources = %+v, want the resource context extension", got)
	}
	if got := config.DataSources.ActionSource; got == nil || len(got.AnyOf) != 1 || got.AnyOf[0] != (ContextExtensionSource{Key: "action"}) {
		t.Errorf("action sources = %+v, want the action context extension", got)
	}
	if got := config.DataSources.MethodSource; got == nil || len(got.AnyOf) != 1 || got.AnyOf[0] != (RequestAttributeSource{Attribute: "request.http.method"}) {
		t.Errorf("method sources = %+v, want request.http.method", got)
	}
	if got := config.DataSources.PathSource; got == nil || len(got.AnyOf) != 2 || got.AnyOf[0] != (RequestAttributeSource{Attribute: "request.url_path"}) || got.AnyOf[1] != (ContextExtensionSource{Key: "path"}) {
		t.Errorf("path sources = %+v, want request.url_path before context extension", got)
	}
	if got := config.DataSources.JWTPayloadSource.AnyOf; len(got) != 2 || got[0] != (ContextExtensionSource{Key: "jwt_payload"}) || got[1] != (DynamicMetadataSource{Namespace: "envoy.filters.http.jwt_authn", Key: "rhobs_authz"}) {
		t.Errorf("JWT sources = %+v, want a dynamic metadata fallback", got)
	}
}

func TestDataSourceListYAMLRoundTrip(t *testing.T) {
	want := SourceList{AnyOf: []DataSource{
		ContextExtensionSource{Key: "tenant"},
		RequestAttributeSource{Attribute: "request.http.method"},
		DynamicMetadataSource{Namespace: "envoy.filters.http.jwt_authn", Key: "rhobs_authz"},
	}}
	encoded, err := yaml.Marshal(want)
	if err != nil {
		t.Fatalf("marshal source list: %v", err)
	}
	decoder := yaml.NewDecoder(bytes.NewReader(encoded))
	decoder.KnownFields(true)
	var got SourceList
	if err := decoder.Decode(&got); err != nil {
		t.Fatalf("decode source list: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("source list after round trip = %+v, want %+v", got, want)
	}
}

func TestDataSourceListRejectsInvalidYAML(t *testing.T) {
	tests := []struct {
		name  string
		entry string
		want  string
	}{
		{name: "unsupported source", entry: "- type: invalid\n", want: "unsupported data source type"},
		{name: "missing type", entry: "- key: tenant\n", want: "unsupported data source type"},
		{name: "context extension attribute", entry: "- type: context_extension\n  key: tenant\n  attribute: ''\n", want: "context_extension cannot set attribute"},
		{name: "request attribute key", entry: "- type: request_attribute\n  attribute: request.http.method\n  key: method\n", want: "request_attribute cannot set key"},
		{name: "dynamic metadata attribute", entry: "- type: dynamic_metadata\n  namespace: jwt_authn\n  key: payload\n  attribute: request.http.method\n", want: "dynamic_metadata cannot set attribute"},
		{name: "unknown field", entry: "- type: context_extension\n  key: tenant\n  typo: value\n", want: "context_extension cannot set typo"},
		{name: "not a mapping", entry: "- tenant\n", want: "data source must be a mapping"},
		{name: "duplicate field", entry: "- type: context_extension\n  key: tenant\n  key: other\n", want: "already defined"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := "any_of:\n  " + strings.ReplaceAll(test.entry, "\n", "\n  ")
			var list SourceList
			if err := yaml.Unmarshal([]byte(input), &list); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("decode source list = %v, want error containing %q", err, test.want)
			}
		})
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
