package mediadialer

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const (
	resultOK            = "ok"
	resultError         = "error"
	resultCachedFailure = "cached_failure"
)

// Metrics holds the dialer's Prometheus collectors. A nil *Metrics is valid
// and does nothing.
type Metrics struct {
	reg      *prometheus.Registry
	conns    prometheus.Gauge
	sessions *prometheus.CounterVec
}

// NewMetrics creates the collectors and registers them in reg; nil uses a new
// registry.
func NewMetrics(reg *prometheus.Registry) *Metrics {
	if reg == nil {
		reg = prometheus.NewRegistry()
	}
	m := &Metrics{
		reg: reg,
		conns: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "wg_media_dialer_conns", Help: "Accepted media connections not yet finished (waiting for the hub session or spliced).",
		}),
		sessions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "wg_media_dialer_sessions_total", Help: "Hub session creations by result (ok, error, cached_failure: refused from the failure cache without calling the hub).",
		}, []string{"result"}),
	}
	reg.MustRegister(m.conns, m.sessions)
	for _, r := range []string{resultOK, resultError, resultCachedFailure} {
		m.sessions.WithLabelValues(r)
	}
	return m
}

// Handler serves the metrics for /metrics.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{})
}

func (m *Metrics) connInc() {
	if m != nil {
		m.conns.Inc()
	}
}

func (m *Metrics) connDec() {
	if m != nil {
		m.conns.Dec()
	}
}

func (m *Metrics) sessionResult(result string) {
	if m != nil {
		m.sessions.WithLabelValues(result).Inc()
	}
}
