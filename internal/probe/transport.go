package probe

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type client struct {
	http  *http.Client
	close func()
}

func (s *session) newClient() *client {
	tlsConfig := &tls.Config{
		ServerName: s.config.Target.Hostname(),
		RootCAs:    s.config.Roots,
		MinVersion: tls.VersionTLS12,
	}
	options := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	if s.protocol == H3 {
		h3 := &http3.Transport{
			TLSClientConfig:    tlsConfig,
			DisableCompression: true,
			QUICConfig:         &quic.Config{HandshakeIdleTimeout: s.config.Timeout, MaxIdleTimeout: 30 * time.Second},
			Dial:               s.dialQUIC,
		}
		options.Transport = h3
		return &client{http: options, close: func() { _ = h3.Close() }}
	}

	protocols := &http.Protocols{}
	protocols.SetHTTP1(s.protocol != H2)
	protocols.SetHTTP2(s.protocol == H2)
	transport := &http.Transport{
		TLSClientConfig: tlsConfig,
		Protocols:       protocols,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			stats, _ := ctx.Value(wireTraceKey{}).(*wireTrace)
			ctx, done := boundedDial(ctx, stats, s.config.Timeout)
			defer done()
			return (&net.Dialer{}).DialContext(ctx, network, s.address(addr))
		},
		TLSHandshakeTimeout: s.config.Timeout,
		DisableCompression:  true,
		MaxIdleConnsPerHost: 1,
		IdleConnTimeout:     30 * time.Second,
	}
	options.Transport = transport
	return &client{http: options, close: transport.CloseIdleConnections}
}

func boundedDial(ctx context.Context, stats *wireTrace, timeout time.Duration) (context.Context, func()) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	if stats == nil {
		return ctx, cancel
	}
	stop := context.AfterFunc(stats.request, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

func (s *session) dialQUIC(ctx context.Context, addr string, tlsConfig *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
	stats, _ := ctx.Value(wireTraceKey{}).(*wireTrace)
	ctx, done := boundedDial(ctx, stats, s.config.Timeout)
	defer done()

	addresses, err := quicAddresses(ctx, s.address(addr), stats)
	if err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	for i, address := range addresses {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		// Each resolver answer gets a share of the same attempt deadline.
		budget := time.Until(deadline) / time.Duration(len(addresses)-i)
		attempt, stop := context.WithTimeout(ctx, budget)
		if stats != nil {
			stats.handshakeStart()
		}
		conn, dialErr := quic.DialAddr(attempt, address, tlsConfig, cfg)
		stop()
		if dialErr == nil {
			if stats != nil {
				stats.handshakeDone(conn.ConnectionState().TLS, nil)
				stats.setPeer(conn.RemoteAddr())
			}
			return conn, nil
		}
		err = dialErr
	}
	return nil, err
}

func quicAddresses(ctx context.Context, addr string, stats *wireTrace) ([]string, error) {
	if _, err := netip.ParseAddrPort(addr); err == nil {
		return []string{addr}, nil
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if stats != nil {
		stats.dnsStart()
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err == nil && len(addresses) == 0 {
		err = &net.DNSError{Err: "empty response", Name: host, IsNotFound: true}
	}
	if stats != nil {
		names := make([]string, 0, len(addresses))
		for _, address := range addresses {
			names = append(names, address.String())
		}
		stats.dnsDone(names, err)
	}
	if err != nil {
		return nil, err
	}
	destinations := make([]string, 0, len(addresses))
	for _, address := range addresses {
		destinations = append(destinations, net.JoinHostPort(address.Unmap().String(), port))
	}
	return destinations, nil
}

func (s *session) tcp(ctx context.Context, stats *wireTrace, sample *Sample) {
	addr := net.JoinHostPort(s.config.Target.Hostname(), strconv.Itoa(int(TargetPort(s.config.Target))))
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", s.address(addr))
	if err != nil {
		sample.fail(ctx, stats.failedStage(), err)
		return
	}
	defer conn.Close()
	stats.setPeer(conn.RemoteAddr())
	sample.Actual = string(TCP)
	sample.Outcome = OK
}
