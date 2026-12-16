package api

import "testing"

func TestInvalidConfiguration(t *testing.T) {
	tests := map[string]func(*API){
		"no tenants":                func(c *API) { c.Tenants = nil },
		"duplicate tenants":         func(c *API) { c.Tenants = append(c.Tenants, c.Tenants[0]) },
		"invalid tenant":            func(c *API) { c.Tenants[0].Name = " bad" },
		"no roles":                  func(c *API) { c.Tenants[0].Roles = nil },
		"duplicate roles":           func(c *API) { c.Tenants[0].Roles = append(c.Tenants[0].Roles, c.Tenants[0].Roles[0]) },
		"invalid role":              func(c *API) { c.Tenants[0].Roles[0].Name = "" },
		"no policies":               func(c *API) { c.Tenants[0].Roles[0].Policies = nil },
		"duplicate policies":        func(c *API) { role := &c.Tenants[0].Roles[0]; role.Policies = append(role.Policies, role.Policies[0]) },
		"empty match":               func(c *API) { c.Tenants[0].Roles[0].Policies[0].Match = " " },
		"empty policy name":         func(c *API) { c.Tenants[0].Roles[0].Policies[0].Name = "" },
		"control policy name":       func(c *API) { c.Tenants[0].Roles[0].Policies[0].Name = "bad\nname" },
		"invalid JWT source":        func(c *API) { c.DataSources.JWT.Namespace = "" },
		"missing attributes source": func(c *API) { c.DataSources.Attributes = nil },
		"invalid attribute source":  func(c *API) { c.DataSources.Attributes.Key = "" },
		"missing tenant mapping":    func(c *API) { c.DataSources.Attributes.Tenant = "" },
		"missing role mapping":      func(c *API) { c.DataSources.Attributes.Role = "" },
		"same selector field":       func(c *API) { c.DataSources.Attributes.Role = c.DataSources.Attributes.Tenant },
		"too many policies":         func(c *API) { c.Tenants[0].Roles[0].Policies = make([]Policy, MaxPolicies+1) },
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			config := loadAPI(t)
			change(&config)
			if config.Valid() == nil {
				t.Fatal("accepted invalid configuration")
			}
		})
	}
}
func TestNamesAreScoped(t *testing.T) {
	config := loadAPI(t)
	role := config.Tenants[0].Roles[0]
	config.Tenants[0].Roles = append(config.Tenants[0].Roles, Role{Name: "metrics:write", Policies: role.Policies})
	config.Tenants = append(config.Tenants, Tenant{Name: "other", Roles: []Role{role}})
	config.DataSources.JWT = nil
	if err := config.Valid(); err != nil {
		t.Fatalf("names can repeat in different scopes and JWT is optional: %v", err)
	}
}
