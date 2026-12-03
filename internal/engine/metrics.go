package engine

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/bebbanburg/bebbanburg/internal/store"
)

// serveMetrics writes the Prometheus text format, so a scraper needs no
// client library here.
func (e *Engine) serveMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	counts := e.Counts()
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	fmt.Fprintln(w, "# HELP bebbanburg_outcomes_total Decisions and challenge outcomes since start.")
	fmt.Fprintln(w, "# TYPE bebbanburg_outcomes_total counter")
	for _, k := range keys {
		fmt.Fprintf(w, "bebbanburg_outcomes_total{outcome=\"%s\"} %d\n", labelEscape(k), counts[k])
	}
	gauge := func(name, help string, v int) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n%s %d\n", name, help, name, name, v)
	}
	gauge("bebbanburg_penalty_box", "Clients banned in memory.", e.PenaltyCount())
	gauge("bebbanburg_allowlist_entries", "Known browser fingerprints.", len(e.Allow.Entries()))
	observe := 0
	if rules := e.Store.Rules(); rules != nil && rules.Settings.Observe {
		observe = 1
	}
	gauge("bebbanburg_observe_mode", "1 when requests are only logged, never blocked.", observe)
	fmt.Fprintf(w, "# HELP bebbanburg_dropped_events_total Events not logged because the writer was behind.\n# TYPE bebbanburg_dropped_events_total counter\nbebbanburg_dropped_events_total %d\n", store.DroppedEvents())
}

func labelEscape(s string) string {
	return strings.NewReplacer(`\`, `\`, `"`, `\"`, "\n", `\n`).Replace(s)
}
