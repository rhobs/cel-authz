package authz

import (
	"fmt"

	"cel-authz/internal/pkg/expression"
	"cel-authz/pkg/api"
)

type rule struct {
	name    string
	program *expression.Program
}

// Policy is an immutable compiled configuration shared by all requests.
type Policy struct {
	sources     api.DataSources
	rules       map[string]map[string][]rule
	policyCount int
}

func Compile(config api.API) (*Policy, error) {
	if err := config.Valid(); err != nil {
		return nil, fmt.Errorf("validate API: %w", err)
	}
	compiler, err := expression.NewCompiler()
	if err != nil {
		return nil, err
	}
	policy := &Policy{rules: make(map[string]map[string][]rule, len(config.Tenants))}
	if source := config.DataSources.JWT; source != nil {
		value := *source
		policy.sources.JWT = &value
	}
	if source := config.DataSources.Attributes; source != nil {
		value := *source
		policy.sources.Attributes = &value
	}
	programs := make(map[string]*expression.Program)
	compile := func(source string) (*expression.Program, error) {
		if program, ok := programs[source]; ok {
			return program, nil
		}
		program, err := compiler.Compile(source)
		if err != nil {
			return nil, err
		}
		if program.Uses("jwt") && policy.sources.JWT == nil {
			return nil, fmt.Errorf("jwt requires data_sources.jwt")
		}
		programs[source] = program
		return program, nil
	}
	for _, tenant := range config.Tenants {
		roles := make(map[string][]rule, len(tenant.Roles))
		policy.rules[tenant.Name] = roles
		for _, role := range tenant.Roles {
			rules := make([]rule, 0, len(role.Policies))
			for _, item := range role.Policies {
				program, err := compile(item.Match)
				if err != nil {
					return nil, fmt.Errorf("tenant %q role %q policy %q: %w", tenant.Name, role.Name, item.Name, err)
				}
				rules = append(rules, rule{name: item.Name, program: program})
				policy.policyCount++
			}
			roles[role.Name] = rules
		}
	}

	return policy, nil
}

func (p *Policy) PolicyCount() int { return p.policyCount }

// selectRules keeps telemetry selectors within the configured value sets.
func (p *Policy) selectRules(inputs *ResolvedInputs) ([]rule, error) {
	roles, ok := p.rules[inputs.Tenant]
	if !ok {
		inputs.Tenant, inputs.Role = "", ""
		return nil, ErrUnknownTenant
	}
	rules, ok := roles[inputs.Role]
	if !ok {
		inputs.Role = ""
		return nil, ErrUnknownRole
	}
	return rules, nil
}
