package probe

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"
)

type endpoint struct {
	label string
	addr  netip.AddrPort
}

type session struct {
	config   Config
	endpoint endpoint
	protocol Protocol
	cached   *client
}

func Run(ctx context.Context, config Config, emit func(Sample) error) error {
	if err := config.Validate(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var targets []endpoint
	if config.DNSControl {
		targets = append(targets, endpoint{label: "dns"})
	}
	for i, addr := range config.Candidates {
		targets = append(targets, endpoint{label: fmt.Sprintf("candidate-%03d", i+1), addr: addr})
	}

	var sessions []*session
	for i, target := range targets {
		protocols := config.protocolsFor(target.addr)
		for p := range protocols {
			s := &session{config: config, endpoint: target, protocol: protocols[(p+i)%len(protocols)]}
			sessions = append(sessions, s)
		}
	}
	defer func() {
		for _, s := range sessions {
			if s.cached != nil {
				s.cached.close()
			}
		}
	}()

	for round := 1; round <= config.Rounds; round++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		results := runRound(ctx, sessions, config.Parallel, round)
		var outputErr error
		for sample := range results {
			if outputErr == nil {
				outputErr = emit(sample)
				if outputErr != nil {
					cancel()
				}
			}
		}
		if outputErr != nil {
			return outputErr
		}
	}
	return ctx.Err()
}

func runRound(ctx context.Context, sessions []*session, parallel, round int) <-chan Sample {
	jobs := make(chan *session)
	results := make(chan Sample, parallel)
	go func() {
		defer close(jobs)
		for offset := range sessions {
			s := sessions[(offset+round-1)%len(sessions)]
			select {
			case <-ctx.Done():
				return
			case jobs <- s:
			}
		}
	}()

	var workers sync.WaitGroup
	for range min(parallel, len(sessions)) {
		workers.Go(func() {
			for s := range jobs {
				if ctx.Err() != nil {
					return
				}
				results <- s.sample(ctx, round)
			}
		})
	}
	go func() {
		workers.Wait()
		close(results)
	}()
	return results
}

func (s *session) sample(parent context.Context, round int) Sample {
	at := time.Now()
	ctx, cancel := context.WithTimeout(parent, s.config.Timeout)
	defer cancel()
	stats := &wireTrace{request: ctx, started: at}
	sample := Sample{
		Version: 1, At: at.UTC(), Scenario: s.config.Scenario, Target: s.config.Target.Host,
		Network: s.config.Network, Label: s.endpoint.label, Round: round, Protocol: s.protocol,
	}
	if s.endpoint.addr.IsValid() {
		sample.Candidate = s.endpoint.addr.String()
	}
	ctx = stats.context(ctx)
	switch s.protocol {
	case TCP:
		s.tcp(ctx, stats, &sample)
	case WSS:
		s.websocket(ctx, stats, &sample)
	default:
		s.http(ctx, stats, &sample)
	}
	stats.fill(&sample, at)
	return sample
}

func (s *session) address(original string) string {
	if s.endpoint.addr.IsValid() {
		return s.endpoint.addr.String()
	}
	return original
}
