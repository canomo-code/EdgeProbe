package cloudflare

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
)

func TestCompleteListsAndBoundedSamples(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"success":true,"result":{"ipv4_cidrs":["192.0.2.0/24","198.51.100.7/32"],"ipv6_cidrs":["2001:db8:1::/48","2001:db8:2::/48"]}}`))
	}))
	defer server.Close()

	ranges, err := fetch(t.Context(), server.Client(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if len(ranges.IPv4) != 2 || len(ranges.IPv6) != 2 {
		t.Fatalf("incomplete list: %+v", ranges)
	}
	dns := []netip.Addr{netip.MustParseAddr("2001:db8:1::40"), netip.MustParseAddr("203.0.113.13")}
	sample := ranges.Candidates("all", 8, 443, dns)
	if len(sample) != 8 || sample[0].Addr() != dns[0] || !slices.Equal(sample, ranges.Candidates("all", 8, 443, dns)) {
		t.Fatalf("unexpected or non-repeatable candidates: %v", sample)
	}
	seen := make(map[netip.Addr]bool)
	for _, a := range sample {
		if a.Port() != 443 || seen[a.Addr()] || a.Addr() == dns[1] || a.Addr() == netip.MustParseAddr("192.0.2.0") ||
			a.Addr() == netip.MustParseAddr("192.0.2.255") {
			t.Fatalf("unexpected candidate %s", a)
		}
		seen[a.Addr()] = true
	}
	for _, a := range ranges.Candidates("ipv6", 1, 8443, dns) {
		if !a.Addr().Is6() || a.Port() != 8443 {
			t.Fatalf("unexpected IPv6 candidate: %s", a)
		}
	}
}

func TestIncompleteOrMismatchedOfficialList(t *testing.T) {
	for _, result := range []string{
		`{"ipv4_cidrs":["192.0.2.0/24"],"ipv6_cidrs":[]}`,
		`{"ipv4_cidrs":["192.0.2.0/24"],"ipv6_cidrs":["198.51.100.0/24"]}`,
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"success":true,"result":` + result + "}"))
		}))
		_, err := fetch(t.Context(), server.Client(), server.URL)
		server.Close()
		if err == nil {
			t.Fatalf("accepted incomplete/invalid list: %s", result)
		}
	}
}

func TestExactAddressTotalsAndSmallCandidateLimit(t *testing.T) {
	ranges := Prefixes{
		IPv4: []netip.Prefix{netip.MustParsePrefix("192.0.2.128/25"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.7/32")},
		IPv6: []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/48"), netip.MustParsePrefix("2001:db8::/32")},
	}
	counts := ranges.AddressTotals()
	if counts.IPv4 != "257" || counts.IPv6 != "79228162514264337593543950336" || counts.Total != "79228162514264337593543950593" {
		t.Fatalf("unexpected address totals: %+v", counts)
	}
	sample := ranges.Candidates("all", 2, 443, nil)
	if len(sample) != 2 || !sample[0].Addr().Is4() || !sample[1].Addr().Is6() {
		t.Fatalf("two-family sampling did not honor the request: %v", sample)
	}
	if got := ranges.Candidates("ipv4", 200, 443, nil); len(got) != 200 {
		t.Fatalf("candidate limit not filled: got %d, want 200", len(got))
	}
}
