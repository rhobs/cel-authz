package api

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

const (
	MaxPolicies = 256
)

func (a API) Valid() error {
	if len(a.Tenants) == 0 {
		return errors.New("tenants must not be empty")
	}
	tenants := make(map[string]bool, len(a.Tenants))
	for i, tenant := range a.Tenants {
		if err := ValidName(tenant.Name); err != nil {
			return fmt.Errorf("tenants[%d].name: %w", i, err)
		}
		if tenants[tenant.Name] {
			return fmt.Errorf("duplicate tenant name %q", tenant.Name)
		}
		tenants[tenant.Name] = true
		if len(tenant.Roles) == 0 {
			return fmt.Errorf("tenant %q requires roles", tenant.Name)
		}
		roles := make(map[string]bool, len(tenant.Roles))
		for j, role := range tenant.Roles {
			if err := ValidName(role.Name); err != nil {
				return fmt.Errorf("tenant %q roles[%d].name: %w", tenant.Name, j, err)
			}
			if roles[role.Name] {
				return fmt.Errorf("tenant %q has duplicate role %q", tenant.Name, role.Name)
			}
			roles[role.Name] = true
			if len(role.Policies) == 0 || len(role.Policies) > MaxPolicies {
				return fmt.Errorf("tenant %q role %q must contain between 1 and %d policies", tenant.Name, role.Name, MaxPolicies)
			}
			names := make(map[string]bool, len(role.Policies))
			for k, policy := range role.Policies {
				if err := ValidName(policy.Name); err != nil {
					return fmt.Errorf("tenant %q role %q policies[%d].name: %w", tenant.Name, role.Name, k, err)
				}
				if names[policy.Name] {
					return fmt.Errorf("tenant %q role %q has duplicate policy %q", tenant.Name, role.Name, policy.Name)
				}
				names[policy.Name] = true
				if strings.TrimSpace(policy.Match) == "" {
					return fmt.Errorf("tenant %q role %q policy %q requires a match expression", tenant.Name, role.Name, policy.Name)
				}
			}
		}
	}
	if source := a.DataSources.JWT; source != nil {
		if err := ValidName(source.Namespace); err != nil {
			return fmt.Errorf("data_sources.jwt.namespace: %w", err)
		}
	}
	source := a.DataSources.Attributes
	if source == nil {
		return errors.New("data_sources.attributes is required")
	}
	for _, field := range []struct{ name, value string }{
		{"namespace", source.Namespace}, {"key", source.Key}, {"tenant", source.Tenant}, {"role", source.Role},
	} {
		if err := ValidName(field.value); err != nil {
			return fmt.Errorf("data_sources.attributes.%s: %w", field.name, err)
		}
	}
	if source.Tenant == source.Role {
		return errors.New("tenant and role selectors must use different fields")
	}

	return nil
}

// ValidName validates configuration names and request selectors.
func ValidName(value string) error {
	if value == "" || strings.TrimSpace(value) != value || len(value) > 256 {
		return errors.New("must contain 1 to 256 characters without surrounding whitespace")
	}
	if strings.ContainsFunc(value, unicode.IsControl) {
		return errors.New("must not contain control characters")
	}
	return nil
}
