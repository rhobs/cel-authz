package api

import (
	"errors"
	"fmt"

	"gopkg.in/yaml.v3"
)

// API is the YAML authorization configuration. Role mappings define identity
// extraction, groups and tenant grants define access, and data sources select
// inputs.
type API struct {
	RoleMappings []RoleMapping `yaml:"role_mappings"`
	Groups       []Group       `yaml:"groups"`
	Tenants      []Tenant      `yaml:"tenants"`
	DataSources  DataSources   `yaml:"data_sources"`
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

// Tenant contains the grants for one named tenant.
type Tenant struct {
	Name   string  `yaml:"name"`
	Grants []Grant `yaml:"grants"`
}

// Grant assigns a role to one principal or group in its enclosing tenant.
type Grant struct {
	Subject SubjectRef `yaml:"subject"`
	Role    string     `yaml:"role"`
}

// SubjectRef identifies a principal or group. Source names a role mapping;
// local groups omit it.
type SubjectRef struct {
	Source    string `yaml:"source,omitempty"`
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

// DataSources selects the JWT claims and authorization attributes from filter
// metadata.
type DataSources struct {
	JWT        DynamicMetadataSource `yaml:"jwt"`
	Attributes AttributesSource      `yaml:"attributes"`
}

const (
	// JWTSourceName is the JWT mapping type and data source key.
	JWTSourceName = "jwt"
	// AttributesSourceName is the YAML key for authorization filter metadata.
	AttributesSourceName = "attributes"
)

// DynamicMetadataSource reads a value from metadata_context.
type DynamicMetadataSource struct {
	Namespace string `yaml:"namespace"`
	Key       string `yaml:"key"`
}

// AttributesSource reads the authorization object and maps its tenant and role
// inputs to fields in that object.
type AttributesSource struct {
	Namespace string `yaml:"namespace"`
	Key       string `yaml:"key"`
	Role      string `yaml:"role"`
	Tenant    string `yaml:"tenant"`
}
