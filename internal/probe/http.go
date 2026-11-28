package probe

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"time"
)

func (s *session) http(ctx context.Context, stats *wireTrace, sample *Sample) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.config.Target.String(), nil)
	if err != nil {
		sample.reject("request", "invalid_request")
		return
	}
	req.Header.Set("User-Agent", "EdgeProbe")
	if s.config.Scenario == App {
		sample.RequestID = requestID()
		req.Header.Set("X-EdgeProbe-Request-ID", sample.RequestID)
		req.Header.Set("Cache-Control", "no-cache")
	}

	current := s.cached
	if current == nil {
		current = s.newClient()
		if s.config.Reuse {
			s.cached = current
		} else {
			defer current.close()
		}
	}
	resp, err := current.http.Do(req)
	if err != nil {
		sample.fail(ctx, stats.failedStage(), err)
		return
	}
	defer resp.Body.Close()
	readStart := time.Now()
	sample.Timings.HeadersMS = milliseconds(readStart.Sub(stats.started))
	recordHeaders(sample, resp)
	sample.Actual = strings.ToLower(resp.Proto)

	if !matchesProtocol(s.protocol, resp) {
		sample.reject("protocol", "unexpected_protocol")
		return
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		reason := "unexpected_status"
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			reason = "redirect"
		}
		sample.reject("status", reason)
		return
	}

	if s.config.Scenario == App {
		s.download(ctx, sample, resp, stats.responseStart(readStart))
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, traceLimit+1))
	sample.Received = int64(len(body))
	sample.Timings.BodyMS = milliseconds(time.Since(readStart))
	if err != nil {
		sample.fail(ctx, "read", err)
		return
	}
	if len(body) > traceLimit {
		sample.reject("content", "body_limit")
		return
	}
	if s.config.Target.Path == "/cdn-cgi/trace" {
		for line := range strings.SplitSeq(string(body), "\n") {
			key, value, _ := strings.Cut(line, "=")
			if key == "colo" && isColo(strings.TrimSpace(value)) {
				sample.Colo = strings.TrimSpace(value)
				break
			}
		}
	}
	sample.Outcome = OK
}

func (s *session) download(ctx context.Context, sample *Sample, resp *http.Response, start time.Time) {
	switch sample.Cache {
	case "HIT", "STALE", "UPDATING", "REVALIDATED":
		if !s.config.AllowCachedDownload {
			sample.reject("content", "cached_response")
			return
		}
	}
	if resp.ContentLength >= 0 && resp.ContentLength != s.config.BodyBytes {
		sample.reject("content", "unexpected_size")
		return
	}
	writer := io.Discard
	digest := sha256.New()
	if s.config.BodySHA256 != "" {
		writer = digest
	}
	n, err := io.Copy(writer, io.LimitReader(resp.Body, s.config.BodyBytes+1))
	elapsed := time.Since(start)
	sample.Timings.BodyMS = milliseconds(elapsed)
	sample.Received = n
	if err != nil {
		sample.fail(ctx, "read", err)
		return
	}
	if n != s.config.BodyBytes {
		sample.reject("content", "unexpected_size")
		return
	}
	if s.config.BodySHA256 != "" && !strings.EqualFold(s.config.BodySHA256, hex.EncodeToString(digest.Sum(nil))) {
		sample.reject("content", "digest_mismatch")
		return
	}
	sample.Mbps = rate(n, elapsed)
	sample.Outcome = OK
}

func matchesProtocol(protocol Protocol, r *http.Response) bool {
	switch protocol {
	case H1:
		return r.ProtoMajor == 1 && r.ProtoMinor == 1
	case H2:
		return r.ProtoMajor == 2 && r.TLS != nil && r.TLS.NegotiatedProtocol == "h2"
	case H3:
		return r.ProtoMajor == 3 && r.TLS != nil && r.TLS.NegotiatedProtocol == "h3"
	default:
		return false
	}
}

func requestID() string {
	var nonce [16]byte
	rand.Read(nonce[:])
	return hex.EncodeToString(nonce[:])
}

func recordHeaders(sample *Sample, r *http.Response) {
	sample.Status = r.StatusCode
	if r.TLS != nil {
		sample.ALPN = r.TLS.NegotiatedProtocol
	}
	ray := r.Header.Get("CF-Ray")
	if i := strings.LastIndexByte(ray, '-'); i >= 0 && isColo(ray[i+1:]) {
		sample.Colo = ray[i+1:]
	}
	switch v := r.Header.Get("CF-Cache-Status"); v {
	case "HIT", "MISS", "NONE", "EXPIRED", "STALE", "BYPASS", "REVALIDATED", "UPDATING", "DYNAMIC":
		sample.Cache = v
	}
}

func isColo(s string) bool {
	if len(s) != 3 {
		return false
	}
	for _, c := range s {
		if c < 'A' || c > 'Z' {
			return false
		}
	}
	return true
}
