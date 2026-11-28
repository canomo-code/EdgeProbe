package probe

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"net/http"
	"slices"
	"time"

	"github.com/coder/websocket"
)

func (s *session) websocket(ctx context.Context, stats *wireTrace, sample *Sample) {
	c := s.newClient()
	defer c.close()
	sample.RequestID = requestID()
	headers := http.Header{}
	headers.Set("User-Agent", "EdgeProbe")
	headers.Set("X-EdgeProbe-Request-ID", sample.RequestID)

	conn, resp, err := websocket.Dial(ctx, s.config.Target.String(), &websocket.DialOptions{
		HTTPClient: c.http, HTTPHeader: headers,
	})
	if resp != nil {
		recordHeaders(sample, resp)
	}
	if err != nil {
		if resp != nil && resp.StatusCode != http.StatusSwitchingProtocols {
			sample.reject("upgrade", "unexpected_status")
		} else {
			sample.fail(ctx, stats.failedStage(), err)
		}
		return
	}
	defer conn.CloseNow()
	sample.Actual = "wss"
	sample.Timings.UpgradeMS = milliseconds(time.Since(stats.started))
	conn.SetReadLimit(int64(s.config.MessageSize))

	payload := make([]byte, s.config.MessageSize)
	rand.Read(payload)
	latencies := make([]time.Duration, 0, s.config.Messages)
	start := time.Now()
	for i := range s.config.Messages {
		binary.BigEndian.PutUint64(payload[len(payload)-8:], uint64(i))
		sentAt := time.Now()
		if err := conn.Write(ctx, websocket.MessageBinary, payload); err != nil {
			sample.fail(ctx, "message", err)
			return
		}
		sample.Sent += int64(len(payload))
		kind, message, err := conn.Read(ctx)
		if err != nil {
			if code := websocket.CloseStatus(err); code != -1 {
				sample.CloseCode = int(code)
				sample.reject("message", "closed")
			} else {
				sample.fail(ctx, "message", err)
			}
			return
		}
		sample.Received += int64(len(message))
		if kind != websocket.MessageBinary || !bytes.Equal(message, payload) {
			sample.reject("content", "unexpected_echo")
			return
		}
		latencies = append(latencies, time.Since(sentAt))
	}
	elapsed := time.Since(start)
	slices.Sort(latencies)
	sample.Timings.MessageMS = milliseconds((latencies[(len(latencies)-1)/2] + latencies[len(latencies)/2]) / 2)
	sample.Mbps = rate(sample.Received, elapsed)
	sample.Outcome = OK
}
