package observability

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics owns the registry used by the authz server and its HTTP handler.
type Metrics struct {
	registry *prometheus.Registry
	checks   *prometheus.CounterVec
	errors   *prometheus.CounterVec
}

func NewMetrics() *Metrics {
	registry := prometheus.NewRegistry()
	checks := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "jwt_ext_authz_total",
		Help: "Authorization checks by tenant and decision, including errors.",
	}, []string{"decision", "tenant"})
	errors := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "jwt_ext_authz_errors_total",
		Help: "Authorization input and policy evaluation errors by tenant and reason.",
	}, []string{"reason", "tenant"})
	registry.MustRegister(
		checks,
		errors,
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	return &Metrics{
		registry: registry,
		checks:   checks,
		errors:   errors,
	}
}

func (m *Metrics) ObserveCheck(decision, tenant string) {
	m.checks.WithLabelValues(decision, tenant).Inc()
}

func (m *Metrics) ObserveError(reason, tenant string) {
	m.errors.WithLabelValues(reason, tenant).Inc()
}

func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}
