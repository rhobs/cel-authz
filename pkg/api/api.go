package api

import (
	"errors"
	"fmt"
	"slices"

	"gopkg.in/yaml.v3"
)

// API is the YAML authorization configuration. Resources define roles and
// optional routes, role mappings define identity extraction, groups and grants
// define access, and data sources select request inputs.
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

// Role names a permission and lists any routes that require it.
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
// TenantSource and JWTPayloadSource are required. MethodSource and PathSource
// form one optional pair; ResourceSource and ActionSource form another.
// At least one pair is required.
type DataSources struct {
	TenantSource     SourceList  `yaml:"tenant_source"`
	JWTPayloadSource SourceList  `yaml:"jwt_payload_source"`
	MethodSource     *SourceList `yaml:"method_source,omitempty"`
	PathSource       *SourceList `yaml:"path_source,omitempty"`
	ResourceSource   *SourceList `yaml:"resource_source,omitempty"`
	ActionSource     *SourceList `yaml:"action_source,omitempty"`
}

const (
	// TenantSourceName is the YAML key for the tenant source.
	TenantSourceName = "tenant_source"
	// ResourceSourceName is the YAML key for the resource source.
	ResourceSourceName = "resource_source"
	// ActionSourceName is the YAML key for the action source.
	ActionSourceName = "action_source"
	// MethodSourceName is the YAML key for the method source.
	MethodSourceName = "method_source"
	// PathSourceName is the YAML key for the path source.
	PathSourceName = "path_source"
	// JWTPayloadSourceName is the YAML key for the JWT payload source.
	JWTPayloadSourceName = "jwt_payload_source"
)

// SourceList tries sources in order and uses the first non-empty value.
// Request resolution fails if a required input has no non-empty value.
type SourceList struct {
	AnyOf DataSourceList `yaml:"any_of"`
}

// DataSource is one way to read a value from an authorization request.
// The supported types are ContextExtensionSource, RequestAttributeSource,
// and DynamicMetadataSource.
type DataSource interface {
	Valid() error
	isDataSource()
}

// DataSourceList holds the ordered alternatives in a source list.
type DataSourceList []DataSource

// ContextExtensionSource reads a value from context_extensions.
type ContextExtensionSource struct {
	Key string `yaml:"key"`
}

// RequestAttributeSource reads request.http.method, request.http.path, or
// the derived request.url_path value.
type RequestAttributeSource struct {
	Attribute string `yaml:"attribute"`
}

// DynamicMetadataSource reads a value from metadata_context.
type DynamicMetadataSource struct {
	Namespace string `yaml:"namespace"`
	Key       string `yaml:"key"`
}

const (
	contextExtensionType = "context_extension"
	requestAttributeType = "request_attribute"
	dynamicMetadataType  = "dynamic_metadata"
)

type dataSourceYAML struct {
	Type      string `yaml:"type"`
	Attribute string `yaml:"attribute,omitempty"`
	Namespace string `yaml:"namespace,omitempty"`
	Key       string `yaml:"key,omitempty"`
}

// UnmarshalYAML selects a concrete source type from each entry's type field.
func (s *DataSourceList) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.SequenceNode {
		return errors.New("any_of must be a list")
	}
	sources := make(DataSourceList, len(node.Content))
	for i, entry := range node.Content {
		source, err := decodeDataSource(entry)
		if err != nil {
			return fmt.Errorf("any_of[%d]: %w", i, err)
		}
		sources[i] = source
	}
	*s = sources
	return nil
}

func decodeDataSource(node *yaml.Node) (DataSource, error) {
	for node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	if node.Kind != yaml.MappingNode {
		return nil, errors.New("data source must be a mapping")
	}

	var raw dataSourceYAML
	if err := node.Decode(&raw); err != nil {
		return nil, err
	}

	switch raw.Type {
	case contextExtensionType:
		if err := validDataSourceFields(node, raw.Type, "key"); err != nil {
			return nil, err
		}
		return ContextExtensionSource{Key: raw.Key}, nil
	case requestAttributeType:
		if err := validDataSourceFields(node, raw.Type, "attribute"); err != nil {
			return nil, err
		}
		return RequestAttributeSource{Attribute: raw.Attribute}, nil
	case dynamicMetadataType:
		if err := validDataSourceFields(node, raw.Type, "namespace", "key"); err != nil {
			return nil, err
		}
		return DynamicMetadataSource{Namespace: raw.Namespace, Key: raw.Key}, nil
	default:
		return nil, fmt.Errorf("unsupported data source type %q", raw.Type)
	}
}

func validDataSourceFields(node *yaml.Node, sourceType string, allowed ...string) error {
	for i := 0; i < len(node.Content); i += 2 {
		field := node.Content[i].Value
		if field != "type" && !slices.Contains(allowed, field) {
			return fmt.Errorf("%s cannot set %s", sourceType, field)
		}
	}
	return nil
}

func (ContextExtensionSource) isDataSource() {}

func (RequestAttributeSource) isDataSource() {}

func (DynamicMetadataSource) isDataSource() {}

// MarshalYAML writes the context extension discriminator with its key.
func (s ContextExtensionSource) MarshalYAML() (any, error) {
	return dataSourceYAML{Type: contextExtensionType, Key: s.Key}, nil
}

// MarshalYAML writes the request attribute discriminator with its attribute.
func (s RequestAttributeSource) MarshalYAML() (any, error) {
	return dataSourceYAML{Type: requestAttributeType, Attribute: s.Attribute}, nil
}

// MarshalYAML writes the dynamic metadata discriminator with its fields.
func (s DynamicMetadataSource) MarshalYAML() (any, error) {
	return dataSourceYAML{Type: dynamicMetadataType, Namespace: s.Namespace, Key: s.Key}, nil
}
