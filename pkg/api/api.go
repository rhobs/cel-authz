// Package api defines scoped CEL authorization configuration.
package api

type API struct {
	DataSources DataSources `yaml:"data_sources"`
	Tenants     []Tenant    `yaml:"tenants"`
}

type DataSources struct {
	JWT        *JWTSource        `yaml:"jwt,omitempty"`
	Attributes *AttributesSource `yaml:"attributes,omitempty"`
}

// JWTSource selects a namespace containing one verified provider payload.
type JWTSource struct {
	Namespace string `yaml:"namespace"`
}

// AttributesSource selects trusted inputs and the required selector fields.
type AttributesSource struct {
	Namespace string `yaml:"namespace"`
	Key       string `yaml:"key"`
	Tenant    string `yaml:"tenant"`
	Role      string `yaml:"role"`
}

type Tenant struct {
	Name  string `yaml:"name"`
	Roles []Role `yaml:"roles"`
}

type Role struct {
	Name     string   `yaml:"name"`
	Policies []Policy `yaml:"policies"`
}

type Policy struct {
	Name  string `yaml:"name"`
	Match string `yaml:"match"`
}
