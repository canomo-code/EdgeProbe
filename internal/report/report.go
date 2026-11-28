package report

import (
	"cmp"
	"encoding/csv"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/canomo-code/EdgeProbe/internal/probe"
)

type Writer struct {
	Dir    string
	file   *os.File
	json   *json.Encoder
	groups map[groupKey]*group
}

func NewDirectory(base, prefix string) (string, error) {
	if err := os.MkdirAll(base, 0700); err != nil {
		return "", err
	}
	return os.MkdirTemp(base, prefix+"-"+time.Now().UTC().Format("20060102T150405Z")+"-")
}

func Open(base, scenario string) (*Writer, error) {
	dir, err := NewDirectory(base, scenario)
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(filepath.Join(dir, "samples.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	return &Writer{Dir: dir, file: file, json: json.NewEncoder(file), groups: make(map[groupKey]*group)}, nil
}

type groupKey struct {
	protocol probe.Protocol
	family   string
	reused   bool
	label    string
}

type group struct {
	key                  groupKey
	address              string
	colos                map[string]bool
	ok, failed, canceled int
	latency, throughput  []float64
}

func (w *Writer) Add(s probe.Sample) error {
	if err := w.json.Encode(s); err != nil {
		return err
	}
	key := groupKey{protocol: s.Protocol, family: s.Family, reused: s.Reused, label: s.Label}
	g := w.groups[key]
	if g == nil {
		g = &group{key: key, address: s.Candidate, colos: make(map[string]bool)}
		w.groups[key] = g
	}
	if s.Colo != "" {
		g.colos[s.Colo] = true
	}
	switch s.Outcome {
	case probe.OK:
		g.ok++
		if value := latency(s); value != nil {
			g.latency = append(g.latency, *value)
		}
		if s.Mbps != nil {
			g.throughput = append(g.throughput, *s.Mbps)
		}
	case probe.Canceled:
		g.canceled++
	default:
		g.failed++
	}
	return nil
}

// AddDownload records the follow-up sample while keeping the availability
// and latency statistics based on the original entry probes.
func (w *Writer) AddDownload(s probe.Sample) error {
	if err := w.json.Encode(s); err != nil {
		return err
	}
	if s.Outcome == probe.OK && s.Mbps != nil {
		key := groupKey{protocol: s.Protocol, family: s.Family, reused: s.Reused, label: s.Label}
		if group := w.groups[key]; group != nil {
			group.throughput = append(group.throughput, *s.Mbps)
		}
	}
	return nil
}

func latency(s probe.Sample) *float64 {
	switch s.Protocol {
	case probe.TCP:
		return s.Timings.ConnectMS
	case probe.WSS:
		return s.Timings.MessageMS
	default:
		return s.Timings.TotalTTFBMS
	}
}

func (g *group) availability() float64 {
	if g.ok+g.failed == 0 {
		return -1
	}
	return float64(g.ok) / float64(g.ok+g.failed)
}

func (w *Writer) Counts() (ok, failed, canceled int) {
	for _, g := range w.groups {
		ok += g.ok
		failed += g.failed
		canceled += g.canceled
	}
	return
}

func (w *Writer) Finish(rank string, share bool) error {
	if err := w.file.Close(); err != nil {
		return err
	}
	sorted := make([]*group, 0, len(w.groups))
	for _, group := range w.groups {
		slices.Sort(group.latency)
		slices.Sort(group.throughput)
		sorted = append(sorted, group)
	}
	slices.SortFunc(sorted, func(a, b *group) int {
		if same, order := groupOrder(a.key, b.key); !same {
			return order
		}
		if a.key.label != b.key.label {
			if a.key.label == "dns" {
				return 1
			}
			if b.key.label == "dns" {
				return -1
			}
		}
		if byAvailability := cmp.Compare(b.availability(), a.availability()); byAvailability != 0 {
			return byAvailability
		}
		order := compareNumber(median(a.latency), median(b.latency), false)
		if rank == "throughput" {
			order = compareNumber(median(a.throughput), median(b.throughput), true)
		}
		if order == 0 {
			return cmp.Compare(a.key.label, b.key.label)
		}
		return order
	})

	if err := w.writeCSV("summary.csv", sorted, false); err != nil {
		return err
	}
	if share {
		return w.writeCSV("share.csv", sorted, true)
	}
	return nil
}

func groupOrder(a, b groupKey) (same bool, order int) {
	if order := cmp.Compare(a.protocol, b.protocol); order != 0 {
		return false, order
	}
	if order := cmp.Compare(a.family, b.family); order != 0 {
		return false, order
	}
	if a.reused == b.reused {
		return true, 0
	}
	if a.reused {
		return false, 1
	}
	return false, -1
}

func compareNumber(a, b *float64, largerFirst bool) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return 1
	case b == nil:
		return -1
	case largerFirst:
		return cmp.Compare(*b, *a)
	default:
		return cmp.Compare(*a, *b)
	}
}

func median(values []float64) *float64 {
	if len(values) == 0 {
		return nil
	}
	result := (values[(len(values)-1)/2] + values[len(values)/2]) / 2
	return &result
}

func tail(values []float64) *float64 {
	if len(values) < 30 {
		return nil
	}
	return &values[int(math.Ceil(0.95*float64(len(values))))-1]
}

func number(value *float64) string {
	if value == nil {
		return ""
	}
	return strconv.FormatFloat(*value, 'f', 3, 64)
}

func delta(a, b *float64) string {
	if a == nil || b == nil {
		return ""
	}
	d := *a - *b
	return number(&d)
}

func (w *Writer) writeCSV(filename string, groups []*group, share bool) error {
	file, err := os.OpenFile(filepath.Join(w.Dir, filename), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	c := csv.NewWriter(file)
	columns := []string{
		"protocol", "family", "connection", "rank", "candidate", "ok", "failed", "canceled",
		"availability", "latency_samples", "latency_p50_ms", "latency_p95_ms", "mbps_p50",
		"delta_dns_latency_ms", "delta_dns_mbps",
	}
	if !share {
		columns = append(columns, "address", "colo")
	}
	rows := [][]string{columns}

	last := groupKey{}
	rank := 0
	for _, g := range groups {
		if same, _ := groupOrder(g.key, last); !same {
			rank = 0
		}
		last = g.key
		position := ""
		if g.key.label != "dns" && g.ok > 0 {
			rank++
			position = strconv.Itoa(rank)
		}

		availability := ""
		if a := g.availability(); a >= 0 {
			availability = number(&a)
		}
		connection := "cold"
		if g.key.reused {
			connection = "reused"
		}
		p50, throughput := median(g.latency), median(g.throughput)
		controlKey := g.key
		controlKey.label = "dns"
		deltaLatency, deltaThroughput := "", ""
		if control := w.groups[controlKey]; control != nil && g.key.label != "dns" {
			deltaLatency = delta(p50, median(control.latency))
			deltaThroughput = delta(throughput, median(control.throughput))
		}
		row := []string{
			string(g.key.protocol), g.key.family, connection, position, g.key.label, strconv.Itoa(g.ok),
			strconv.Itoa(g.failed), strconv.Itoa(g.canceled), availability, strconv.Itoa(len(g.latency)),
			number(p50), number(tail(g.latency)), number(throughput), deltaLatency, deltaThroughput,
		}
		if !share {
			var colocations []string
			for colo := range g.colos {
				colocations = append(colocations, colo)
			}
			slices.Sort(colocations)
			row = append(row, g.address, strings.Join(colocations, ","))
		}
		rows = append(rows, row)
	}
	return errors.Join(c.WriteAll(rows), file.Close())
}
