package casbin

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"net/url"
	"slices"

	"rhobs-authz-new/pkg/api"
)

const casbinModel = `[request_definition]
r = sub, tenant, path, method

[policy_definition]
p = role, path, method

[role_definition]
g = _, _, _

[policy_effect]
e = some(where (p_eft == allow))

[matchers]
m = g(r.sub, p.role, r.tenant) && keyMatch3(r.path, p.path) && r.method == p.method
`

type casbinRule [4]string

// SubjectKey returns the subject key used as r.sub in the generated model.
// Escaping keeps kind, namespace, and ID distinct even when they contain '/'.
func SubjectKey(s api.SubjectRef) string {
	return "subject/" + url.PathEscape(s.Kind) + "/" + url.PathEscape(s.Namespace) + "/" + url.PathEscape(s.ID)
}

// Compile converts routes, groups, and grants into a model and CSV policy.
// Group membership is copied into each granted tenant. Role mappings and data
// sources remain for request processing; use SubjectKey for each extracted
// subject passed as r.sub.
func Compile(config api.API) (modelConf, policyCSV []byte, err error) {
	roles := make(map[string]struct{})
	policies := make(map[casbinRule]struct{})
	for _, resource := range config.Resources {
		if err := resource.Valid(); err != nil {
			return nil, nil, fmt.Errorf("resource %q: %w", resource.Name, err)
		}
		for _, role := range resource.Roles {
			roles[role.Name] = struct{}{}
			for _, path := range role.Paths {
				for _, method := range path.Methods {
					policies[casbinRule{"p", casbinRoleKey(role.Name), path.Path, method}] = struct{}{}
				}
			}
		}
	}

	groups, err := indexGroups(config.Groups)
	if err != nil {
		return nil, nil, err
	}

	links := make(map[casbinRule]struct{})
	tenants := make(map[string]struct{})
	for _, grant := range config.Grants {
		if err := grant.Valid(); err != nil {
			return nil, nil, fmt.Errorf("grant for tenant %q: %w", grant.Tenant, err)
		}
		if _, ok := roles[grant.Role]; !ok {
			return nil, nil, fmt.Errorf("grant references unknown role %q", grant.Role)
		}
		if isLocalGroup(grant.Subject) {
			if _, ok := groups[SubjectKey(grant.Subject)]; !ok {
				return nil, nil, fmt.Errorf("grant references unknown local group %q", grant.Subject.ID)
			}
		}
		links[casbinRule{"g", SubjectKey(grant.Subject), casbinRoleKey(grant.Role), grant.Tenant}] = struct{}{}
		tenants[grant.Tenant] = struct{}{}
	}
	for _, group := range config.Groups {
		groupKey := SubjectKey(api.SubjectRef{Kind: api.SubjectKindGroup, Namespace: group.Namespace, ID: group.Name})
		for _, member := range group.Members {
			for tenant := range tenants {
				links[casbinRule{"g", SubjectKey(member), groupKey, tenant}] = struct{}{}
			}
		}
	}

	var output bytes.Buffer
	writer := csv.NewWriter(&output)
	for _, rule := range append(sortedRules(policies), sortedRules(links)...) {
		if err := writer.Write(rule[:]); err != nil {
			return nil, nil, fmt.Errorf("write Casbin policy: %w", err)
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return nil, nil, fmt.Errorf("write Casbin policy: %w", err)
	}
	return []byte(casbinModel), output.Bytes(), nil
}

func casbinRoleKey(name string) string {
	return "role/" + url.PathEscape(name)
}

func sortedRules(set map[casbinRule]struct{}) []casbinRule {
	rules := make([]casbinRule, 0, len(set))
	for rule := range set {
		rules = append(rules, rule)
	}
	slices.SortFunc(rules, func(a, b casbinRule) int {
		return slices.Compare(a[:], b[:])
	})
	return rules
}

func isLocalGroup(ref api.SubjectRef) bool {
	return ref.Kind == api.SubjectKindGroup && ref.Namespace == "local"
}

func indexGroups(groups []api.Group) (map[string]api.Group, error) {
	byKey := make(map[string]api.Group, len(groups))
	for _, group := range groups {
		if err := group.Valid(); err != nil {
			return nil, fmt.Errorf("configured group %q: %w", group.Name, err)
		}
		key := SubjectKey(api.SubjectRef{Kind: api.SubjectKindGroup, Namespace: group.Namespace, ID: group.Name})
		if _, exists := byKey[key]; exists {
			return nil, fmt.Errorf("duplicate configured group %q", group.Name)
		}
		byKey[key] = group
	}
	for _, group := range groups {
		for _, member := range group.Members {
			if isLocalGroup(member) {
				if _, exists := byKey[SubjectKey(member)]; !exists {
					return nil, fmt.Errorf("group %q references unknown local group %q", group.Name, member.ID)
				}
			}
		}
	}

	state := make(map[string]uint8, len(groups))
	var visit func(string) error
	visit = func(key string) error {
		if state[key] == 1 {
			return fmt.Errorf("configured groups contain a cycle at %q", byKey[key].Name)
		}
		if state[key] == 2 {
			return nil
		}
		state[key] = 1
		for _, member := range byKey[key].Members {
			if isLocalGroup(member) {
				if err := visit(SubjectKey(member)); err != nil {
					return err
				}
			}
		}
		state[key] = 2
		return nil
	}
	for _, group := range groups {
		key := SubjectKey(api.SubjectRef{Kind: api.SubjectKindGroup, Namespace: group.Namespace, ID: group.Name})
		if err := visit(key); err != nil {
			return nil, err
		}
	}
	return byKey, nil
}
