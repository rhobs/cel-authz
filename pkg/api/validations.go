package api

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// Valid checks the API configuration and references between its entries.
func (a API) Valid() error {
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
	if err := validGroupReferences(a.Groups, groups, mappingNames); err != nil {
		return err
	}

	tenants := make(map[string]struct{}, len(a.Tenants))
	for i, tenant := range a.Tenants {
		if err := tenant.Valid(); err != nil {
			return fmt.Errorf("tenants[%d]: %w", i, err)
		}
		if _, exists := tenants[tenant.Name]; exists {
			return fmt.Errorf("tenants[%d]: duplicate tenant name %q", i, tenant.Name)
		}
		tenants[tenant.Name] = struct{}{}
		for j, grant := range tenant.Grants {
			if err := validSubjectReference(grant.Subject, groups, mappingNames); err != nil {
				return fmt.Errorf("tenants[%d].grants[%d]: %w", i, j, err)
			}
		}
	}

	if err := a.DataSources.Valid(); err != nil {
		return fmt.Errorf("data_sources: %w", err)
	}
	return nil
}

// Valid checks the identity source and its subject mappings.
func (m RoleMapping) Valid() error {
	if m.Type != JWTSourceName {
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
	if m.Kind == SubjectKindGroup && m.Namespace == "local" {
		return errors.New("subject mapping must not use the local group namespace")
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

// Valid checks the tenant name and its grants.
func (t Tenant) Valid() error {
	if err := required("tenant name", t.Name); err != nil {
		return err
	}
	for i, grant := range t.Grants {
		if err := grant.Valid(); err != nil {
			return fmt.Errorf("grants[%d]: %w", i, err)
		}
	}
	return nil
}

// Valid checks the subject and role named by a grant.
func (g Grant) Valid() error {
	if err := g.Subject.Valid(); err != nil {
		return fmt.Errorf("subject: %w", err)
	}
	return required("grant role", g.Role)
}

// Valid checks the subject identity and source requirements.
func (s SubjectRef) Valid() error {
	if err := validSubjectKind(s.Kind); err != nil {
		return err
	}
	if err := required("subject namespace", s.Namespace); err != nil {
		return err
	}
	if err := required("subject ID", s.ID); err != nil {
		return err
	}
	if isLocalGroup(s) {
		if s.Source != "" {
			return errors.New("local group must not have a source")
		}
		return nil
	}
	return required("subject source", s.Source)
}

// Valid checks the two required filter metadata inputs.
func (d DataSources) Valid() error {
	if err := d.JWT.Valid(); err != nil {
		return fmt.Errorf("%s: %w", JWTSourceName, err)
	}
	if err := d.Attributes.Valid(); err != nil {
		return fmt.Errorf("%s: %w", AttributesSourceName, err)
	}
	return nil
}

// Valid checks the filter metadata location and required attribute mappings.
func (s AttributesSource) Valid() error {
	if err := (DynamicMetadataSource{Namespace: s.Namespace, Key: s.Key}).Valid(); err != nil {
		return err
	}
	if err := required("role attribute key", s.Role); err != nil {
		return err
	}
	return required("tenant attribute key", s.Tenant)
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

func validSubjectReference(ref SubjectRef, groups map[string]Group, mappingNames map[string]struct{}) error {
	if isLocalGroup(ref) {
		if _, exists := groups[ref.ID]; !exists {
			return fmt.Errorf("unknown local group %q", ref.ID)
		}
		return nil
	}
	if _, exists := mappingNames[ref.Source]; !exists {
		return fmt.Errorf("unknown subject source %q", ref.Source)
	}
	return nil
}

func validGroupReferences(groupList []Group, groups map[string]Group, mappingNames map[string]struct{}) error {
	for i, group := range groupList {
		for j, member := range group.Members {
			if err := validSubjectReference(member, groups, mappingNames); err != nil {
				return fmt.Errorf("groups[%d].members[%d]: %w", i, j, err)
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
