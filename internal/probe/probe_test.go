package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/quic-go/quic-go/http3"
)

const fixture = "edgeprobe fixture"

func testCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		DNSNames: []string{"probe.example", "localhost"}, BasicConstraintsValid: true, IsCA: true,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}, roots
}

func testTLS(t *testing.T, cert tls.Certificate, handler http.Handler) netip.AddrPort {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return netip.MustParseAddrPort(srv.Listener.Addr().String())
}

func testQUIC(t *testing.T, cert tls.Certificate, handler http.Handler) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http3.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}, Handler: handler}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(pc)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = pc.Close()
		<-done
	})
	return netip.MustParseAddrPort(pc.LocalAddr().String())
}

func testConfig(t *testing.T, scenario, rawURL string, roots *x509.CertPool, protocols []Protocol, endpoints ...netip.AddrPort) Config {
	t.Helper()
	target, err := ParseTarget(rawURL, scenario)
	if err != nil {
		t.Fatal(err)
	}
	return Config{Scenario: scenario, Target: target, Protocols: protocols, Candidates: endpoints, Roots: roots,
		Rounds: 1, Parallel: 8, Timeout: 1200 * time.Millisecond, Budget: 64 * 1024 * 1024}
}

func collect(t *testing.T, config Config) []Sample {
	t.Helper()
	var samples []Sample
	err := Run(t.Context(), config, func(s Sample) error {
		samples = append(samples, s)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return samples
}

func TestIndependentProtocolsAndReuse(t *testing.T) {
	cert, roots := testCertificate(t)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "probe.example" || r.TLS.ServerName != "probe.example" {
			http.Error(w, "wrong host", http.StatusMisdirectedRequest)
			return
		}
		w.Header().Set("CF-Ray", "fixture-ABC")
		_, _ = io.WriteString(w, "colo=DEF\n")
	})
	tcp := testTLS(t, cert, handler)
	udp := testQUIC(t, cert, handler)
	if tcp.Port() == udp.Port() {
		udp = testQUIC(t, cert, handler)
	}
	c := testConfig(t, Edge, "https://probe.example", roots, []Protocol{TCP, H1, H2, H3}, tcp, udp)
	c.Rounds = 2
	c.Reuse = true

	samples := collect(t, c)
	if len(samples) != 16 {
		t.Fatalf("got %d attempts, want 16", len(samples))
	}
	for _, s := range samples {
		want := (s.Candidate == tcp.String() && s.Protocol != H3) || (s.Candidate == udp.String() && s.Protocol == H3)
		if (s.Outcome == OK) != want {
			t.Errorf("%s on %s attempt %d: got %s (%s/%s), want success=%t", s.Protocol, s.Candidate, s.Round, s.Outcome, s.FailureStage, s.FailureReason, want)
			continue
		}
		if !want {
			continue
		}
		if s.Peer != s.Candidate || s.Family != "ipv4" {
			t.Errorf("unexpected peer evidence: %s (%s)", s.Peer, s.Family)
		}
		if s.Protocol == TCP {
			if s.Timings.ConnectMS == nil {
				t.Error("missing TCP connection time")
			}
			continue
		}
		if s.Reused != (s.Round == 2) {
			t.Errorf("%s round %d reuse=%t", s.Protocol, s.Round, s.Reused)
		}
		if s.Colo != "DEF" || s.Timings.TotalTTFBMS == nil || (s.Timings.HandshakeMS != nil) == s.Reused {
			t.Errorf("%s round %d unexpected trace, first byte, or handshake evidence", s.Protocol, s.Round)
		}
	}
}

func TestCertificateAndRedirectValidation(t *testing.T) {
	cert, roots := testCertificate(t)
	addr := testTLS(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	redirect := testConfig(t, Edge, "https://probe.example/redirect", roots, []Protocol{H1}, addr)
	s := collect(t, redirect)[0]
	if s.Outcome != Failed || s.FailureReason != "redirect" || s.Status != 302 {
		t.Fatalf("redirect was not retained: %+v", s)
	}
	wrongName := testConfig(t, Edge, "https://other.example", roots, []Protocol{H2}, addr)
	s = collect(t, wrongName)[0]
	if s.Outcome != Failed || s.FailureStage != "handshake" || s.FailureReason != "certificate" {
		t.Fatalf("hostname validation did not fail: %+v", s)
	}
}

func TestApplicationDownloadAndEcho(t *testing.T) {
	cert, roots := testCertificate(t)
	addr := testTLS(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-EdgeProbe-Request-ID") == "" {
			http.Error(w, "missing request ID", http.StatusBadRequest)
			return
		}
		if r.URL.Path != "/echo" {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Length", strconv.Itoa(len(fixture)))
			_, _ = io.WriteString(w, fixture[:8])
			w.(http.Flusher).Flush()
			time.Sleep(5 * time.Millisecond)
			_, _ = io.WriteString(w, fixture[8:])
			return
		}
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		for range 3 {
			kind, body, err := conn.Read(ctx)
			if err != nil || conn.Write(ctx, kind, body) != nil {
				return
			}
		}
	}))

	download := testConfig(t, App, "https://probe.example/file", roots, []Protocol{H2}, addr)
	download.BodyBytes = int64(len(fixture))
	digest := sha256.Sum256([]byte(fixture))
	download.BodySHA256 = hex.EncodeToString(digest[:])
	d := collect(t, download)[0]
	if d.Outcome != OK || d.Mbps == nil || d.Received != download.BodyBytes || d.RequestID == "" {
		t.Fatalf("bad download: %+v", d)
	}
	download.BodySHA256 = strings.Repeat("0", 64)
	if failed := collect(t, download)[0]; failed.FailureReason != "digest_mismatch" {
		t.Fatalf("body digest validation failed: %+v", failed)
	}

	echo := testConfig(t, App, "wss://probe.example/echo", roots, []Protocol{WSS}, addr)
	echo.Messages, echo.MessageSize = 3, 48
	w := collect(t, echo)[0]
	if w.Outcome != OK || w.Status != 101 || w.Received != 144 || w.Sent != 144 || w.Timings.MessageMS == nil {
		t.Fatalf("bad WebSocket echo: %+v", w)
	}
}

func TestIPv6CandidateAndDNSControl(t *testing.T) {
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("IPv6 loopback is not available")
	}
	defer listener.Close()
	endpoint := netip.MustParseAddrPort(listener.Addr().String())
	target := "http://" + net.JoinHostPort("localhost", strconv.Itoa(int(endpoint.Port())))
	config := testConfig(t, Edge, target, nil, []Protocol{TCP}, endpoint)
	config.DNSControl = true
	samples := collect(t, config)
	for _, sample := range samples {
		if sample.Outcome != OK || sample.Peer != endpoint.String() || sample.Family != "ipv6" {
			t.Fatalf("bad IPv6/DNS sample: %+v", sample)
		}
		if sample.Label == "dns" && len(sample.DNSAnswers) == 0 {
			t.Fatal("missing DNS addresses on the control")
		}
	}
}

func TestCandidateParsingAndBudget(t *testing.T) {
	input := "\ufeff192.0.2.10 # address\n[::ffff:192.0.2.10]:443\n2001:db8::21\n[2001:db8::21]:8443\n"
	endpoints, err := ReadCandidates(strings.NewReader(input), 443)
	if err != nil || len(endpoints) != 3 || endpoints[2].Port() != 8443 {
		t.Fatalf("bad parsed candidates: %v %v", endpoints, err)
	}
	if _, err := ReadCandidates(strings.NewReader("192.0.2.0/24\n"), 443); err == nil {
		t.Fatal("CIDR was accepted as a candidate")
	}
	config := testConfig(t, Edge, "https://probe.example/", nil, []Protocol{H3}, endpoints...)
	config.Budget = 1
	if err := config.Validate(); err == nil {
		t.Fatal("allowed the run to exceed its byte budget")
	}
}
