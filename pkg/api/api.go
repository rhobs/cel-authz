package api

import (
	"errors"
	"fmt"

	"gopkg.in/yaml.v3"
)

// API is the YAML authorization configuration. Resources define protected
// routes, role mappings define identity extraction, groups and grants define
// access, and data sources select request inputs.
type API struct {
	Resources    []Resource    `yaml:"resources"`
	RoleMappings []RoleMapping `yaml:"role_mappings"`
	Groups       []Group       `yaml:"groups"`
	Grants       []Grant       `yaml:"grants"`
	DataSources  DataSources   `yaml:"data_sources"`
}

// Resource groups roles for one API resource. Role keys are action names such
// as "read" and "write".
type Resource struct {
	Name  string          `yaml:"name"`
	Roles map[string]Role `yaml:"roles"`
}

// Role names a permission and lists the routes that require it.
type Role struct {
	Name  string     `yaml:"name"`
	Paths []PathRule `yaml:"paths"`
}

// PathRule pairs a URL path pattern with methods that require the role. A
// placeholder such as {id} matches one path segment.
type PathRule struct {
	Path    string   `yaml:"path"`
	Methods []string `yaml:"methods"`
}

// RoleMapping extracts subjects from a named identity source, such as a JWT
// issuer.
type RoleMapping struct {
	Type     string           `yaml:"type"`
	Name     string           `yaml:"name"`
	Issuer   string           `yaml:"issuer,omitempty"`
	Subjects []SubjectMapping `yaml:"subjects"`
}

// SubjectMapping turns a claim value into a principal or group ID. Many maps
// each list element separately; When can require another claim to match.
type SubjectMapping struct {
	Kind      string          `yaml:"kind"`
	Namespace string          `yaml:"namespace"`
	Claim     *ClaimPath      `yaml:"claim"`
	Many      bool            `yaml:"many,omitempty"`
	When      *ClaimCondition `yaml:"when,omitempty"`
}

// ClaimCondition requires a Boolean claim to equal Equals.
type ClaimCondition struct {
	Claim  *ClaimPath `yaml:"claim"`
	Equals bool       `yaml:"equals"`
}

// ClaimPath is a top-level claim name or a path through nested claims. YAML
// accepts a string for one key and a list of strings for nested keys.
type ClaimPath []string

// UnmarshalYAML accepts a non-empty claim name or path.
func (p *ClaimPath) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		if node.Tag != "!!str" || node.Value == "" {
			return errors.New("claim must be a non-empty string or list of strings")
		}
		*p = ClaimPath{node.Value}
	case yaml.SequenceNode:
		if len(node.Content) == 0 {
			return errors.New("claim path must not be empty")
		}
		path := make(ClaimPath, len(node.Content))
		for i, part := range node.Content {
			if part.Kind != yaml.ScalarNode || part.Tag != "!!str" || part.Value == "" {
				return fmt.Errorf("claim path element %d must be a non-empty string", i)
			}
			path[i] = part.Value
		}
		*p = path
	default:
		return errors.New("claim must be a string or list of strings")
	}
	return p.Valid()
}

// MarshalYAML writes one claim key as a string and nested keys as a list.
func (p *ClaimPath) MarshalYAML() (any, error) {
	if err := p.Valid(); err != nil {
		return nil, err
	}
	if len(*p) == 1 {
		return (*p)[0], nil
	}
	return []string(*p), nil
}

// Group collects principals and groups under a local name. Nested groups are
// transitive, and cycles between local groups are invalid.
type Group struct {
	Name      string       `yaml:"name"`
	Namespace string       `yaml:"namespace"`
	Members   []SubjectRef `yaml:"members"`
}

// Grant assigns a role to one principal or group within a tenant.
type Grant struct {
	Tenant  string     `yaml:"tenant"`
	Subject SubjectRef `yaml:"subject"`
	Role    string     `yaml:"role"`
}

// SubjectRef identifies a principal or group by kind, namespace, and ID.
type SubjectRef struct {
	Kind      string `yaml:"kind"`
	Namespace string `yaml:"namespace"`
	ID        string `yaml:"id"`
}

const (
	// SubjectKindPrincipal identifies a principal in a mapping or reference.
	SubjectKindPrincipal = "principal"
	// SubjectKindGroup identifies a group in a mapping or reference.
	SubjectKindGroup = "group"
)

// DataSources selects where request values and the JWT payload are read from.
type DataSources struct {
	TenantSource     SourceList `yaml:"tenant_source"`
	MethodSource     SourceList `yaml:"method_source"`
	PathSource       SourceList `yaml:"path_source"`
	JWTPayloadSource SourceList `yaml:"jwt_payload_source"`
}

// SourceList tries sources in order and uses the first non-empty value.
// Authorization fails if no source has a non-empty value.
type SourceList struct {
	AnyOf []DataSource `yaml:"any_of"`
}

// DataSource reads a context extension, request attribute, or dynamic metadata.
// Attribute applies to request_attribute; Key applies to the other types, and
// Namespace is also required for dynamic_metadata.
type DataSource struct {
	Type      string `yaml:"type"`
	Attribute string `yaml:"attribute,omitempty"`
	Namespace string `yaml:"namespace,omitempty"`
	Key       string `yaml:"key,omitempty"`
}
