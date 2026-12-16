package authz

import (
	"context"
	"fmt"
	"testing"
)

func BenchmarkCheck(b *testing.B) {
	for _, count := range []int{1, 10, 100} {
		for _, allowed := range []bool{true, false} {
			b.Run(fmt.Sprintf("policies=%d/allow=%t", count, allowed), func(b *testing.B) {
				config := loadConfig(b)
				rule := config.Tenants[0].Roles[0].Policies[0]
				config.Tenants[0].Roles[0].Policies = nil
				for i := range count {
					copy := rule
					copy.Name = fmt.Sprintf("policy-%d", i)
					config.Tenants[0].Roles[0].Policies = append(config.Tenants[0].Roles[0].Policies, copy)
				}
				s := newService(b, config, nil)
				r := newRequest(b)
				if !allowed {
					delete(r.Attributes.MetadataContext.FilterMetadata, "envoy.filters.http.jwt_authn")
				}
				b.ReportAllocs()
				for b.Loop() {
					if _, err := s.Check(context.Background(), r); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
