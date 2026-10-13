package observability

import (
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics owns the registry used by the authz server and its HTTP handler.
type Metrics struct {
	registry      *prometheus.Registry
	checks        *prometheus.CounterVec
	checkDuration prometheus.Histogram
}

func NewMetrics() *Metrics {
	registry := prometheus.NewRegistry()
	checks := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ext_authz_checks_total",
		Help: "Total number of Envoy authorization checks by decision.",
	}, []string{"decision"})
	checkDuration := prometheus.NewHistogram(prometheus.HistogramOpts{
		Name: "ext_authz_check_duration_seconds",
		Help: "Time spent processing an Envoy authorization check.",
	})
	registry.MustRegister(
		checks,
		checkDuration,
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	return &Metrics{
		registry:      registry,
		checks:        checks,
		checkDuration: checkDuration,
	}
}

func (m *Metrics) ObserveCheck(decision string, duration time.Duration) {
	m.checks.WithLabelValues(decision).Inc()
	m.checkDuration.Observe(duration.Seconds())
}

func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}
