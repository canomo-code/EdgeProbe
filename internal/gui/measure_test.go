package gui

import (
	"context"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/canomo-code/EdgeProbe/internal/cloudflare"
)

func TestRegionAndOptionalDownloadPreserveEntryCounts(t *testing.T) {
	const payload = "fixed payload"
	var downloads atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("CF-Ray", "test-ABC")
		switch r.URL.Path {
		case "/cdn-cgi/trace":
			_, _ = io.WriteString(w, "colo=ABC\n")
		case "/__down":
			if r.URL.Query().Get("bytes") != strconv.Itoa(len(payload)) {
				http.Error(w, "wrong number of bytes", http.StatusBadRequest)
				return
			}
			w.Header().Set("CF-Cache-Status", "HIT")
			downloads.Add(1)
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			_, _ = io.WriteString(w, payload[:5])
			w.(http.Flusher).Flush()
			time.Sleep(5 * time.Millisecond)
			_, _ = io.WriteString(w, payload[5:])
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	req := request{
		Mode: "edge", Target: srv.URL, Protocols: []string{"h1"}, Family: "ipv4", Regions: "abc",
		IPLimit: 2, Rounds: 2, Parallel: 2, Download: true, Bytes: int64(len(payload)),
	}
	plan, err := req.config()
	if err != nil {
		t.Fatal(err)
	}
	fixture, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	plan.probe.Target.Host, plan.download.Target.Host = fixture.Host, fixture.Host
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	plan.probe.Roots, plan.download.Roots = pool, pool
	m := &manager{
		output: t.TempDir(), current: state{ID: 1, Phase: fetching},
		fetch: func(context.Context) (cloudflare.Prefixes, error) {
			return cloudflare.Prefixes{IPv4: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/30")}}, nil
		},
	}
	m.measure(t.Context(), req, plan)
	state := m.snapshot()
	if state.Phase != done || state.Candidates != 2 || state.TestingIPs != 1 ||
		state.Total != 10 || state.Finished != 10 || state.OK != 8 || downloads.Load() != 4 {
		t.Fatalf("unexpected measured tasks: %+v, download requests: %d", state, downloads.Load())
	}
	if len(state.Rows) != 3 {
		t.Fatalf("expected one candidate and DNS control: %v", state.Rows)
	}
	header := state.Rows[0]
	for _, row := range state.Rows[1:] {
		if row[slices.Index(header, "ok")] != "2" || row[slices.Index(header, "mbps_p50")] == "" {
			t.Fatalf("expected two entry successes and a measured throughput: %v", row)
		}
	}
	samples, err := os.ReadFile(filepath.Join(state.OutputDir, "samples.jsonl"))
	if err != nil || strings.Count(string(samples), "\"scenario\":\"app\"") != 4 {
		t.Fatalf("download outcomes were not retained: %v", err)
	}
}

func TestInvalidDownloadAndRegionsFailAtConfiguration(t *testing.T) {
	base := request{
		Mode: "edge", Target: "https://probe.example.com", Protocols: []string{"h2"},
		Family: "all", IPLimit: 2, Rounds: 1, Parallel: 4,
	}
	tests := []struct {
		update func(*request)
		want   string
	}{
		{func(r *request) { r.Regions = "香港" }, "三个字母"},
		{func(r *request) { r.Download, r.Bytes = true, 0 }, "下载测试参数无效"},
		{func(r *request) {
			r.Protocols, r.Download, r.Bytes = []string{"tcp"}, true, 10
		}, "至少选择一种 HTTP"},
		{func(r *request) { r.Parallel = 0 }, "并发"},
	}
	for _, test := range tests {
		req := base
		test.update(&req)
		if _, err := req.config(); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("wanted error containing %q, got %v", test.want, err)
		}
	}
}

func TestEdgeDefaultsToCloudflareAndUsesBuiltInDownload(t *testing.T) {
	base := request{
		Mode: "edge", Protocols: []string{"tcp", "h2", "h3"}, Family: "all",
		IPLimit: 2, Rounds: 1, Parallel: 4, Bytes: 1048576,
	}
	latency, err := base.config()
	if err != nil {
		t.Fatal(err)
	}
	if latency.probe.Target.String() != "https://h3.speed.cloudflare.com/cdn-cgi/trace" || latency.download != nil {
		t.Fatalf("unexpected default edge test: %+v", latency)
	}
	base.Target = "https://probe.example.com"
	custom, err := base.config()
	if err != nil || custom.probe.Target.Hostname() != "probe.example.com" {
		t.Fatalf("unexpected custom trace: %+v, %v", custom, err)
	}
	base.Download = true
	edge, err := base.config()
	if err != nil {
		t.Fatal(err)
	}
	if edge.probe.Target.String() != "https://h3.speed.cloudflare.com/cdn-cgi/trace" ||
		edge.download.Target.String() != "https://h3.speed.cloudflare.com/__down?bytes=1048576" ||
		len(edge.download.Protocols) != 2 || edge.download.Protocols[0] != "h2" || edge.download.Protocols[1] != "h3" ||
		!edge.download.AllowCachedDownload {
		t.Fatalf("unexpected Cloudflare download plan: %+v", edge)
	}
}
