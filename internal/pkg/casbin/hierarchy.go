package casbin

import (
	"fmt"

	"github.com/casbin/casbin/v2/model"
)

type hierarchyNode struct {
	subject string
	tenant  string
}

func validateHierarchyDepth(policy model.Model, limit int) error {
	grouping := policy["g"]["g"]
	if grouping == nil {
		return nil
	}
	links := make(map[hierarchyNode][]hierarchyNode)
	for _, rule := range grouping.Policy {
		if len(rule) != 3 {
			return fmt.Errorf("grouping policy must have a subject, parent, and tenant")
		}
		child := hierarchyNode{subject: rule[0], tenant: rule[2]}
		parent := hierarchyNode{subject: rule[1], tenant: rule[2]}
		links[child] = append(links[child], parent)
	}

	depths := make(map[hierarchyNode]int)
	visiting := make(map[hierarchyNode]bool)
	var depth func(hierarchyNode) (int, error)
	depth = func(node hierarchyNode) (int, error) {
		if known, ok := depths[node]; ok {
			return known, nil
		}
		if visiting[node] {
			return 0, fmt.Errorf("policy hierarchy in tenant %q contains a cycle", node.tenant)
		}
		visiting[node] = true
		longest := 0
		for _, parent := range links[node] {
			parentDepth, err := depth(parent)
			if err != nil {
				return 0, err
			}
			longest = max(longest, parentDepth+1)
		}
		if longest > limit {
			return 0, fmt.Errorf("policy hierarchy in tenant %q requires %d links, exceeds max-hierarchy-level %d", node.tenant, longest, limit)
		}
		visiting[node] = false
		depths[node] = longest
		return longest, nil
	}
	for node := range links {
		if _, err := depth(node); err != nil {
			return err
		}
	}
	return nil
}
