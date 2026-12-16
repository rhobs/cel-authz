package observability

import (
	"fmt"
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics records policy internals; Envoy owns request and transport metrics.
type Metrics struct {
	registry *prometheus.Registry
	policies *prometheus.CounterVec
	inputs   *prometheus.CounterVec
}

func NewMetrics() (*Metrics, error) {
	m := &Metrics{registry: prometheus.NewRegistry()}
	m.policies = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "cel_authz_policy_evaluations_total", Help: "CEL policy evaluations by configured policy and outcome.",
	}, []string{"policy", "outcome", "tenant", "role"})
	m.inputs = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "cel_authz_input_errors_total", Help: "Authorization input adaptation failures by reason.",
	}, []string{"reason", "tenant", "role"})

	for _, collector := range []prometheus.Collector{m.policies, m.inputs, collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{})} {
		if err := m.registry.Register(collector); err != nil {
			return nil, fmt.Errorf("register authorization metrics: %w", err)
		}
	}
	return m, nil
}

func (m *Metrics) ObservePolicy(policy, outcome, tenant, role string) {
	m.policies.WithLabelValues(policy, outcome, tenant, role).Inc()
}
func (m *Metrics) ObserveInputError(reason, tenant, role string) {
	m.inputs.WithLabelValues(reason, tenant, role).Inc()
}
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}
