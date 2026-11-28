package probe

import (
	"context"
	"crypto/tls"
	"net"
	"net/http/httptrace"
	"net/netip"
	"sync"
	"time"
)

type wireTraceKey struct{}

type wireTrace struct {
	mu      sync.Mutex
	request context.Context
	started time.Time

	dnsFrom, dnsUntil             time.Time
	dnsAnswers                    []string
	dnsFailed                     bool
	dials                         map[string]time.Time
	connected                     map[string]*float64
	handshakeFrom, handshakeUntil time.Time
	ready, firstByte              time.Time
	peer, alpn                    string
	reused                        bool
}

func (t *wireTrace) context(ctx context.Context) context.Context {
	ctx = context.WithValue(ctx, wireTraceKey{}, t)
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) { t.dnsStart() },
		DNSDone: func(info httptrace.DNSDoneInfo) {
			var addresses []string
			for _, ip := range info.Addrs {
				addresses = append(addresses, ip.String())
			}
			t.dnsDone(addresses, info.Err)
		},
		ConnectStart: func(network, addr string) {
			t.mu.Lock()
			defer t.mu.Unlock()
			if t.dials == nil {
				t.dials = make(map[string]time.Time)
			}
			t.dials[network+" "+addr] = time.Now()
		},
		ConnectDone: func(network, addr string, err error) {
			if err != nil {
				return
			}
			t.mu.Lock()
			defer t.mu.Unlock()
			if t.connected == nil {
				t.connected = make(map[string]*float64)
			}
			t.connected[addr] = span(t.dials[network+" "+addr], time.Now())
		},
		TLSHandshakeStart: t.handshakeStart,
		TLSHandshakeDone:  t.handshakeDone,
		GotConn: func(info httptrace.GotConnInfo) {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.ready = time.Now()
			t.firstByte = time.Time{}
			t.reused = info.Reused
			if info.Conn != nil && info.Conn.RemoteAddr() != nil {
				t.peer = info.Conn.RemoteAddr().String()
			}
		},
		GotFirstResponseByte: func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			if t.firstByte.IsZero() {
				t.firstByte = time.Now()
			}
		},
	})
}

func (t *wireTrace) dnsStart() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.dnsFrom = time.Now()
}

func (t *wireTrace) dnsDone(addresses []string, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.dnsUntil = time.Now()
	t.dnsAnswers = addresses
	t.dnsFailed = err != nil
}

func (t *wireTrace) handshakeStart() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.handshakeFrom = time.Now()
	t.handshakeUntil = time.Time{}
}

func (t *wireTrace) handshakeDone(state tls.ConnectionState, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err == nil {
		t.handshakeUntil = time.Now()
		t.alpn = state.NegotiatedProtocol
	}
}

func (t *wireTrace) setPeer(addr net.Addr) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.peer = addr.String()
}

func (t *wireTrace) responseStart(fallback time.Time) time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.firstByte.IsZero() {
		return fallback
	}
	return t.firstByte
}

func (t *wireTrace) failedStage() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case t.dnsFailed:
		return "dns"
	case !t.handshakeFrom.IsZero() && t.handshakeUntil.IsZero():
		return "handshake"
	case !t.ready.IsZero() || !t.handshakeUntil.IsZero():
		return "request"
	default:
		return "connect"
	}
}

func (t *wireTrace) fill(s *Sample, at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if s.ALPN == "" {
		s.ALPN = t.alpn
	}
	s.Peer = t.peer
	if s.Outcome == OK && s.Peer == "" {
		s.reject("connect", "missing_peer")
	}
	if s.Outcome == OK && s.Candidate != "" && s.Peer != "" {
		// Preserve the observed address even when the caller expected another one.
		expected, _ := netip.ParseAddrPort(s.Candidate)
		actual, _ := netip.ParseAddrPort(s.Peer)
		if !actual.IsValid() || netip.AddrPortFrom(actual.Addr().Unmap(), actual.Port()) != expected {
			s.reject("connect", "unexpected_peer")
		}
	}
	s.DNSAnswers = t.dnsAnswers
	s.Reused = t.reused
	address := s.Peer
	if address == "" {
		address = s.Candidate
	}
	if peer, err := netip.ParseAddrPort(address); err == nil {
		s.Family = "ipv6"
		if peer.Addr().Unmap().Is4() {
			s.Family = "ipv4"
		}
	}
	if !s.Reused {
		s.Timings.ConnectMS = t.connected[t.peer]
		s.Timings.HandshakeMS = span(t.handshakeFrom, t.handshakeUntil)
	}
	s.Timings.DNSMS = span(t.dnsFrom, t.dnsUntil)
	s.Timings.TTFBMS = span(t.ready, t.firstByte)
	s.Timings.TotalTTFBMS = span(at, t.firstByte)
}
