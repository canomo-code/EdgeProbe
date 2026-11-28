package gui

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/canomo-code/EdgeProbe/internal/cloudflare"
)

const hostForTest = "127.0.0.1:8012"
const tokenForTest = "test-session"
const localURL = "http://" + hostForTest

func doRequest(handler http.Handler, method, path, key, origin string, body io.Reader) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, localURL+path, body)
	req.Header.Set("X-EdgeProbe-Token", key)
	req.Header.Set("Origin", origin)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestLocalSessionAndAutomaticRun(t *testing.T) {
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cdn-cgi/trace" {
			t.Errorf("wrong test path %s", r.URL.Path)
		}
		_, _ = io.WriteString(w, "colo=ABC\n")
	}))
	defer service.Close()

	var fetches atomic.Int32
	prefix := netip.MustParsePrefix("127.0.0.1/32")
	m := &manager{ctx: t.Context(), output: t.TempDir(), current: state{Phase: idle}, fetch: func(context.Context) (cloudflare.Prefixes, error) {
		fetches.Add(1)
		return cloudflare.Prefixes{IPv4: []netip.Prefix{prefix}, IPv6: []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}}, nil
	}}
	handler := newHandler(hostForTest, tokenForTest, m, func() {})
	if rec := doRequest(handler, "GET", "/", "", "", nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), tokenForTest) {
		t.Fatal("local page failed to load its session")
	}
	if rec := doRequest(handler, "GET", "/api/state", "", "", nil); rec.Code != 403 {
		t.Fatal("state accessible without the local token")
	}
	if rec := doRequest(handler, "GET", "/api/state", tokenForTest, "http://other.example", nil); rec.Code != 403 {
		t.Fatal("state accessible from an unrelated origin")
	}
	foreign := httptest.NewRequest("GET", "http://other.example/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, foreign)
	if rec.Code != 403 {
		t.Fatal("served the interface for an unexpected Host")
	}

	_, port, err := net.SplitHostPort(strings.TrimPrefix(service.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	plan := request{Mode: "edge", Target: "http://localhost:" + port, Protocols: []string{"tcp", "h1"}, Family: "ipv4", IPLimit: 2, Rounds: 1, Parallel: 2}
	payload, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	for id := 1; id <= 2; id++ {
		rec := doRequest(handler, "POST", "/api/test", tokenForTest, localURL, bytes.NewReader(payload))
		if rec.Code != 202 {
			t.Fatalf("test did not start: %d %s", rec.Code, rec.Body)
		}
		m.work.Wait()
		result := m.snapshot()
		if result.ID != id || result.Phase != done || result.IPv4 != 1 || result.IPv6 != 1 || result.Candidates != 1 || result.TestingIPs != 1 || result.Addresses != "79228162514264337593543950337" ||
			result.Total != 4 || result.Finished != 4 || result.OK != 4 || !result.Download {
			t.Fatalf("unexpected run state: %+v", result)
		}
		if rec := doRequest(handler, "GET", "/api/download?file=share.csv", tokenForTest, "", nil); rec.Code != 200 ||
			strings.Contains(rec.Body.String(), "127.0.0.1") || !strings.Contains(rec.Body.String(), "candidate-001") {
			t.Fatalf("unexpected share export: %d %s", rec.Code, rec.Body)
		}
		for _, file := range []string{"samples.jsonl", "summary.csv", "share.csv"} {
			if _, err := os.Stat(filepath.Join(result.OutputDir, file)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if fetches.Load() != 2 {
		t.Fatalf("expected a fresh Cloudflare fetch for every run, got %d", fetches.Load())
	}
}

func TestStopCancelsPrefixFetch(t *testing.T) {
	started := make(chan struct{})
	m := &manager{ctx: t.Context(), output: t.TempDir(), current: state{Phase: idle}, fetch: func(ctx context.Context) (cloudflare.Prefixes, error) {
		close(started)
		<-ctx.Done()
		return cloudflare.Prefixes{}, ctx.Err()
	}}
	plan := request{Mode: "edge", Target: "https://probe.example.com", Protocols: []string{"h3"}, Family: "all", IPLimit: 2, Rounds: 1, Parallel: 2}
	if err := m.start(plan); err != nil {
		t.Fatal(err)
	}
	<-started
	if err := m.start(plan); err != errBusy {
		t.Fatalf("expected busy, got %v", err)
	}
	m.stop()
	m.work.Wait()
	if state := m.snapshot(); state.Phase != stopped || state.OutputDir != "" {
		t.Fatalf("unexpected state after cancellation: %+v", state)
	}
}

func TestExportFiltersFailedCandidatesButKeepsDNS(t *testing.T) {
	records := [][]string{
		{"protocol", "candidate", "ok"},
		{"h1", "candidate-001", "0"},
		{"h3", "candidate-001", "2"},
		{"h1", "dns", "0"},
	}
	got := filterFailed(records)
	if len(got) != 3 || got[1][0] != "h3" || got[2][1] != "dns" || len(records) != 4 {
		t.Fatalf("unexpected filtered records: %v", got)
	}
}
