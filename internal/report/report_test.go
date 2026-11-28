package report

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/canomo-code/EdgeProbe/internal/probe"
)

func TestRankingAndShareOutput(t *testing.T) {
	w, err := Open(t.TempDir(), probe.Edge)
	if err != nil {
		t.Fatal(err)
	}
	add := func(label string, outcome string, ms float64) {
		t.Helper()
		s := probe.Sample{Protocol: probe.H3, Family: "ipv4", Label: label, Outcome: outcome, Candidate: "192.0.2.10:443",
			Target: "probe.example", Colo: "ABC", Network: "private-label", RequestID: "private-id",
			Timings: probe.Timings{TotalTTFBMS: &ms}}
		if err := w.Add(s); err != nil {
			t.Fatal(err)
		}
	}
	add("dns", probe.OK, 40)
	add("candidate-002", probe.OK, 1)
	add("candidate-002", probe.Failed, 0)
	for i := range 30 {
		add("candidate-001", probe.OK, float64(i+1))
	}
	add("candidate-001", probe.Canceled, 0)
	if err := w.Finish("latency", true); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(w.Dir, "share.csv"))
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"192.0.2.10", "probe.example", "ABC", "private-label", "private-id"} {
		if strings.Contains(string(raw), private) {
			t.Fatalf("share export included %q", private)
		}
	}
	rows, err := csv.NewReader(strings.NewReader(string(raw))).ReadAll()
	if err != nil || len(rows) != 4 {
		t.Fatalf("expected three rows plus header, got %v %v", rows, err)
	}
	columns := make(map[string]int)
	for i, name := range rows[0] {
		columns[name] = i
	}
	first := rows[1]
	for name, value := range map[string]string{
		"rank": "1", "candidate": "candidate-001", "availability": "1.000",
		"latency_p50_ms": "15.500", "latency_p95_ms": "29.000", "delta_dns_latency_ms": "-24.500",
	} {
		if first[columns[name]] != value {
			t.Errorf("%s = %s, want %s", name, first[columns[name]], value)
		}
	}
}
