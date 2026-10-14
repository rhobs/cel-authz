package api

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
)

// Valid checks the API configuration and references between its entries.
func (a API) Valid() error {
	resourceNames := make(map[string]struct{}, len(a.Resources))
	roleNames := make(map[string]struct{})
	for i, resource := range a.Resources {
		if err := resource.Valid(); err != nil {
			return fmt.Errorf("resources[%d]: %w", i, err)
		}
		if _, exists := resourceNames[resource.Name]; exists {
			return fmt.Errorf("resources[%d]: duplicate resource name %q", i, resource.Name)
		}
		resourceNames[resource.Name] = struct{}{}
		for _, role := range resource.Roles {
			roleNames[role.Name] = struct{}{}
		}
	}

	mappingNames := make(map[string]struct{}, len(a.RoleMappings))
	for i, mapping := range a.RoleMappings {
		if err := mapping.Valid(); err != nil {
			return fmt.Errorf("role_mappings[%d]: %w", i, err)
		}
		if _, exists := mappingNames[mapping.Name]; exists {
			return fmt.Errorf("role_mappings[%d]: duplicate role mapping name %q", i, mapping.Name)
		}
		mappingNames[mapping.Name] = struct{}{}
	}

	groups := make(map[string]Group, len(a.Groups))
	for i, group := range a.Groups {
		if err := group.Valid(); err != nil {
			return fmt.Errorf("groups[%d]: %w", i, err)
		}
		if _, exists := groups[group.Name]; exists {
			return fmt.Errorf("groups[%d]: duplicate group name %q", i, group.Name)
		}
		groups[group.Name] = group
	}
	if err := validGroupReferences(a.Groups, groups); err != nil {
		return err
	}

	for i, grant := range a.Grants {
		if err := grant.Valid(); err != nil {
			return fmt.Errorf("grants[%d]: %w", i, err)
		}
		if _, exists := roleNames[grant.Role]; !exists {
			return fmt.Errorf("grants[%d]: unknown role %q", i, grant.Role)
		}
		if isLocalGroup(grant.Subject) {
			if _, exists := groups[grant.Subject.ID]; !exists {
				return fmt.Errorf("grants[%d]: unknown local group %q", i, grant.Subject.ID)
			}
		}
	}

	if err := a.DataSources.Valid(); err != nil {
		return fmt.Errorf("data_sources: %w", err)
	}
	if a.DataSources.ResourceSource == nil {
		for i, resource := range a.Resources {
			for _, action := range slices.Sorted(maps.Keys(resource.Roles)) {
				if len(resource.Roles[action].Paths) == 0 {
					return fmt.Errorf("resources[%d]: role action %q: role must have at least one path", i, action)
				}
			}
		}
	}
	return nil
}

// Valid checks the resource name and its action roles.
func (r Resource) Valid() error {
	if err := required("resource name", r.Name); err != nil {
		return err
	}
	if len(r.Roles) == 0 {
		return errors.New("resource must have at least one role")
	}
	for _, action := range slices.Sorted(maps.Keys(r.Roles)) {
		if err := required("role action", action); err != nil {
			return err
		}
		if err := r.Roles[action].Valid(); err != nil {
			return fmt.Errorf("role action %q: %w", action, err)
		}
	}
	return nil
}

// Valid checks the role name and any route rules.
func (r Role) Valid() error {
	if err := required("role name", r.Name); err != nil {
		return err
	}
	for i, path := range r.Paths {
		if err := path.Valid(); err != nil {
			return fmt.Errorf("paths[%d]: %w", i, err)
		}
	}
	return nil
}

// Valid checks the path pattern and its HTTP methods.
func (p PathRule) Valid() error {
	if err := required("path", p.Path); err != nil {
		return err
	}
	if !strings.HasPrefix(p.Path, "/") {
		return errors.New("path must start with /")
	}
	if len(p.Methods) == 0 {
		return errors.New("path must have at least one method")
	}
	for i, method := range p.Methods {
		if err := required("method", method); err != nil {
			return fmt.Errorf("methods[%d]: %w", i, err)
		}
	}
	return nil
}

// Valid checks the identity source and its subject mappings.
func (m RoleMapping) Valid() error {
	if m.Type != "jwt" {
		return fmt.Errorf("unsupported role mapping type %q", m.Type)
	}
	if err := required("role mapping name", m.Name); err != nil {
		return err
	}
	if err := required("JWT issuer", m.Issuer); err != nil {
		return err
	}
	if len(m.Subjects) == 0 {
		return errors.New("role mapping must have at least one subject")
	}
	for i, subject := range m.Subjects {
		if err := subject.Valid(); err != nil {
			return fmt.Errorf("subjects[%d]: %w", i, err)
		}
	}
	return nil
}

// Valid checks the subject kind, namespace, claim, and optional condition.
func (m SubjectMapping) Valid() error {
	if err := validSubjectKind(m.Kind); err != nil {
		return err
	}
	if err := required("subject namespace", m.Namespace); err != nil {
		return err
	}
	if err := m.Claim.Valid(); err != nil {
		return fmt.Errorf("claim: %w", err)
	}
	if m.When != nil {
		if err := m.When.Valid(); err != nil {
			return fmt.Errorf("when: %w", err)
		}
	}
	return nil
}

// Valid checks the condition's claim path. Both Boolean values are valid.
func (c ClaimCondition) Valid() error {
	return c.Claim.Valid()
}

// Valid checks that each claim path component is non-empty.
func (p *ClaimPath) Valid() error {
	if p == nil || len(*p) == 0 {
		return errors.New("claim path must not be empty")
	}
	for i, part := range *p {
		if err := required(fmt.Sprintf("claim path element %d", i), part); err != nil {
			return err
		}
	}
	return nil
}

// Valid checks a configured local group and its member references.
func (g Group) Valid() error {
	if err := required("group name", g.Name); err != nil {
		return err
	}
	if g.Namespace != "local" {
		return fmt.Errorf("configured group %q must use the local namespace", g.Name)
	}
	for i, member := range g.Members {
		if err := member.Valid(); err != nil {
			return fmt.Errorf("members[%d]: %w", i, err)
		}
	}
	return nil
}

// Valid checks the tenant, subject, and role named by a grant.
func (g Grant) Valid() error {
	if err := required("grant tenant", g.Tenant); err != nil {
		return err
	}
	if err := g.Subject.Valid(); err != nil {
		return fmt.Errorf("subject: %w", err)
	}
	return required("grant role", g.Role)
}

// Valid checks the subject kind, namespace, and ID.
func (s SubjectRef) Valid() error {
	if err := validSubjectKind(s.Kind); err != nil {
		return err
	}
	if err := required("subject namespace", s.Namespace); err != nil {
		return err
	}
	return required("subject ID", s.ID)
}

// Valid checks required sources and both optional request source pairs.
func (d DataSources) Valid() error {
	if err := d.TenantSource.Valid(); err != nil {
		return fmt.Errorf("%s: %w", TenantSourceName, err)
	}
	if err := d.JWTPayloadSource.Valid(); err != nil {
		return fmt.Errorf("%s: %w", JWTPayloadSourceName, err)
	}
	if d.MethodSource == nil && d.PathSource != nil {
		return errors.New("method_source must be configured with path_source")
	}
	if d.PathSource == nil && d.MethodSource != nil {
		return errors.New("path_source must be configured with method_source")
	}
	if d.ResourceSource == nil && d.ActionSource != nil {
		return errors.New("resource_source must be configured with action_source")
	}
	if d.ActionSource == nil && d.ResourceSource != nil {
		return errors.New("action_source must be configured with resource_source")
	}
	if d.MethodSource == nil && d.ResourceSource == nil {
		return errors.New("at least one source pair is required: method_source/path_source or resource_source/action_source")
	}
	for _, source := range []struct {
		name string
		list *SourceList
	}{
		{name: MethodSourceName, list: d.MethodSource},
		{name: PathSourceName, list: d.PathSource},
		{name: ResourceSourceName, list: d.ResourceSource},
		{name: ActionSourceName, list: d.ActionSource},
	} {
		if source.list == nil {
			continue
		}
		if err := source.list.Valid(); err != nil {
			return fmt.Errorf("%s: %w", source.name, err)
		}
	}
	return nil
}

// Valid checks that a source list has usable entries.
func (s SourceList) Valid() error {
	if len(s.AnyOf) == 0 {
		return errors.New("any_of must have at least one source")
	}
	for i, source := range s.AnyOf {
		if source == nil {
			return fmt.Errorf("any_of[%d]: source must not be nil", i)
		}
		if err := source.Valid(); err != nil {
			return fmt.Errorf("any_of[%d]: %w", i, err)
		}
	}
	return nil
}

// Valid checks the context extension key.
func (s ContextExtensionSource) Valid() error {
	return required("context extension key", s.Key)
}

// Valid checks the request attribute name.
func (s RequestAttributeSource) Valid() error {
	if err := required("request attribute", s.Attribute); err != nil {
		return err
	}
	switch s.Attribute {
	case "request.http.method", "request.http.path", "request.url_path":
		return nil
	default:
		return fmt.Errorf("unsupported request attribute %q", s.Attribute)
	}
}

// Valid checks the dynamic metadata namespace and key.
func (s DynamicMetadataSource) Valid() error {
	if err := required("dynamic metadata namespace", s.Namespace); err != nil {
		return err
	}
	return required("dynamic metadata key", s.Key)
}

func required(field, value string) error {
	if value == "" {
		return fmt.Errorf("%s must not be empty", field)
	}
	if strings.TrimSpace(value) != value {
		return fmt.Errorf("%s must not have surrounding whitespace", field)
	}
	for _, char := range value {
		if unicode.IsControl(char) {
			return fmt.Errorf("%s must not contain control characters", field)
		}
	}
	return nil
}

func validSubjectKind(kind string) error {
	if kind != SubjectKindPrincipal && kind != SubjectKindGroup {
		return fmt.Errorf("subject kind %q must be principal or group", kind)
	}
	return nil
}

func isLocalGroup(ref SubjectRef) bool {
	return ref.Kind == SubjectKindGroup && ref.Namespace == "local"
}

func validGroupReferences(groupList []Group, groups map[string]Group) error {
	for i, group := range groupList {
		for j, member := range group.Members {
			if isLocalGroup(member) {
				if _, exists := groups[member.ID]; !exists {
					return fmt.Errorf("groups[%d].members[%d]: unknown local group %q", i, j, member.ID)
				}
			}
		}
	}

	state := make(map[string]uint8, len(groups))
	var visit func(string) error
	visit = func(name string) error {
		if state[name] == 1 {
			return fmt.Errorf("configured groups contain a cycle at %q", name)
		}
		if state[name] == 2 {
			return nil
		}
		state[name] = 1
		for _, member := range groups[name].Members {
			if isLocalGroup(member) {
				if err := visit(member.ID); err != nil {
					return err
				}
			}
		}
		state[name] = 2
		return nil
	}
	for _, group := range groupList {
		if err := visit(group.Name); err != nil {
			return err
		}
	}
	return nil
}
