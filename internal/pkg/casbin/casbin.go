package casbin

import (
	"bytes"
	_ "embed"
	"encoding/csv"
	"fmt"
	"maps"
	"net/url"
	"slices"

	"rhobs-ext-authz/pkg/api"
)

//go:embed model.conf
var casbinModel string

type casbinRule [4]string

// SubjectKey returns the subject key used as r.sub in the generated model.
// Escaping keeps source, kind, namespace, and ID distinct when they contain '/'.
func SubjectKey(s api.SubjectRef) string {
	return "subject/" + url.PathEscape(s.Source) + "/" + url.PathEscape(s.Kind) + "/" + url.PathEscape(s.Namespace) + "/" + url.PathEscape(s.ID)
}

// Compile returns the embedded model and CSV policy from groups and tenant
// grants after validating the API. Use SubjectKey for extracted subjects.
func Compile(config api.API) (modelConf, policyCSV []byte, err error) {
	if err := config.Valid(); err != nil {
		return nil, nil, fmt.Errorf("validate API: %w", err)
	}
	roles := make(map[string]struct{})

	links := make(map[casbinRule]struct{})
	tenants := make(map[string]struct{}, len(config.Tenants))
	for _, tenant := range config.Tenants {
		tenants[tenant.Name] = struct{}{}
		for _, grant := range tenant.Grants {
			roles[grant.Role] = struct{}{}
			links[casbinRule{"g", SubjectKey(grant.Subject), RoleKey(grant.Role), tenant.Name}] = struct{}{}
		}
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
	for _, name := range slices.Sorted(maps.Keys(roles)) {
		if err := writer.Write([]string{"p", RoleKey(name)}); err != nil {
			return nil, nil, fmt.Errorf("write Casbin policy: %w", err)
		}
	}
	for _, rule := range sortedRules(links) {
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

// RoleKey returns the role key used as r.role in the generated model.
func RoleKey(name string) string {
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
