package probe

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"time"
)

type Timings struct {
	DNSMS       *float64 `json:"dns_ms"`
	ConnectMS   *float64 `json:"connect_ms"`
	HandshakeMS *float64 `json:"handshake_ms"`
	TTFBMS      *float64 `json:"ttfb_ms"`
	TotalTTFBMS *float64 `json:"total_ttfb_ms"`
	HeadersMS   *float64 `json:"headers_ms"`
	BodyMS      *float64 `json:"body_ms"`
	UpgradeMS   *float64 `json:"upgrade_ms"`
	MessageMS   *float64 `json:"message_rtt_p50_ms"`
}

const (
	OK       = "ok"
	Failed   = "failed"
	Canceled = "canceled"
)

type Sample struct {
	Version       int       `json:"version"`
	At            time.Time `json:"at"`
	Scenario      string    `json:"scenario"`
	Target        string    `json:"target"`
	Network       string    `json:"network,omitempty"`
	Label         string    `json:"label"`
	Candidate     string    `json:"candidate,omitempty"`
	Peer          string    `json:"peer,omitempty"`
	Family        string    `json:"family,omitempty"`
	DNSAnswers    []string  `json:"dns_answers,omitempty"`
	Round         int       `json:"round"`
	Protocol      Protocol  `json:"protocol"`
	Actual        string    `json:"actual_protocol,omitempty"`
	ALPN          string    `json:"alpn,omitempty"`
	Reused        bool      `json:"connection_reused"`
	Outcome       string    `json:"outcome"`
	FailureStage  string    `json:"failure_stage,omitempty"`
	FailureReason string    `json:"failure_reason,omitempty"`
	Status        int       `json:"http_status,omitempty"`
	CloseCode     int       `json:"ws_close_code,omitempty"`
	Colo          string    `json:"colo,omitempty"`
	Cache         string    `json:"cache_status,omitempty"`
	RequestID     string    `json:"request_id,omitempty"`
	Received      int64     `json:"received_bytes"`
	Sent          int64     `json:"sent_bytes"`
	Mbps          *float64  `json:"mbps"`
	Timings       Timings   `json:"timings"`
}

func milliseconds(d time.Duration) *float64 {
	v := float64(d) / float64(time.Millisecond)
	return &v
}

func span(start, end time.Time) *float64 {
	if start.IsZero() || end.IsZero() || end.Before(start) {
		return nil
	}
	return milliseconds(end.Sub(start))
}

func rate(bytes int64, d time.Duration) *float64 {
	if d <= 0 {
		return nil
	}
	v := float64(bytes) * 8 / d.Seconds() / 1e6
	return &v
}

func (s *Sample) reject(stage, reason string) {
	s.Outcome = Failed
	s.FailureStage = stage
	s.FailureReason = reason
}

func (s *Sample) fail(ctx context.Context, stage string, err error) {
	if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
		s.Outcome = Canceled
		s.FailureStage = stage
		s.FailureReason = "canceled"
		return
	}
	var netErr net.Error
	var certErr x509.CertificateInvalidError
	var unknownCA x509.UnknownAuthorityError
	var wrongName x509.HostnameError
	switch {
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) ||
		(errors.As(err, &netErr) && netErr.Timeout()):
		s.reject(stage, "timeout")
	case errors.As(err, &certErr) || errors.As(err, &unknownCA) || errors.As(err, &wrongName):
		s.reject(stage, "certificate")
	default:
		s.reject(stage, "network_error")
	}
}
