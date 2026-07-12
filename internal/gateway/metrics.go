package gateway

import (
	"github.com/prometheus/client_golang/prometheus"
)

type metrics struct {
	requests *prometheus.CounterVec
	duration *prometheus.HistogramVec
}

func newMetrics(registerer prometheus.Registerer) *metrics {
	m := &metrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "lgtm_scope_gateway_requests_total",
			Help: "Number of requests handled by backend and outcome.",
		}, []string{"backend", "outcome"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "lgtm_scope_gateway_request_duration_seconds",
			Help:    "Request duration by backend.",
			Buckets: prometheus.DefBuckets,
		}, []string{"backend"}),
	}
	registerer.MustRegister(m.requests, m.duration)
	for _, backend := range []string{"loki", "mimir"} {
		m.duration.WithLabelValues(backend)
		for _, outcome := range []string{"success", "denied", "rejected", "rate_limited", "upstream_error"} {
			m.requests.WithLabelValues(backend, outcome).Add(0)
		}
	}
	return m
}
