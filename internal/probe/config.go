package probe

import (
	"bufio"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Protocol string

const (
	TCP Protocol = "tcp"
	H1  Protocol = "h1"
	H2  Protocol = "h2"
	H3  Protocol = "h3"
	WSS Protocol = "wss"

	Edge = "edge"
	App  = "app"

	traceLimit    = 64 * 1024
	MaxCandidates = 256
	MaxBodyBytes  = 64 * 1024 * 1024
)

type Config struct {
	Scenario   string
	Target     *url.URL
	Protocols  []Protocol
	Candidates []netip.AddrPort
	// CandidateProtocols limits which protocols are scheduled per candidate when set.
	// The DNS control always runs the protocols for the whole test.
	CandidateProtocols  map[netip.AddrPort][]Protocol
	DNSControl          bool
	Rounds              int
	Parallel            int
	Timeout             time.Duration
	Reuse               bool
	Network             string
	Roots               *x509.CertPool
	BodyBytes           int64
	AllowCachedDownload bool
	BodySHA256          string
	Messages            int
	MessageSize         int
	Budget              int64
}

func ParseTarget(value, scenario string) (*url.URL, error) {
	target, err := url.Parse(value)
	if err != nil || target.Hostname() == "" || target.User != nil || target.Fragment != "" || target.Opaque != "" {
		return nil, errors.New("provide an absolute URL without credentials or fragments")
	}
	switch target.Scheme {
	case "https":
	case "http":
		if scenario != Edge {
			return nil, errors.New("application requests require HTTPS or WSS")
		}
	case "wss":
		if scenario != App {
			return nil, errors.New("use the app command for WSS targets")
		}
	default:
		return nil, errors.New("expected an http, https or wss URL")
	}
	if port := target.Port(); port != "" {
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil || p == 0 {
			return nil, errors.New("invalid target port")
		}
	}
	if scenario == Edge && target.Path == "" {
		target.Path = "/cdn-cgi/trace"
	}
	return target, nil
}

func TargetPort(target *url.URL) uint16 {
	if port := target.Port(); port != "" {
		p, _ := strconv.ParseUint(port, 10, 16)
		return uint16(p)
	}
	if target.Scheme == "http" {
		return 80
	}
	return 443
}

func ParseProtocols(value string) ([]Protocol, error) {
	var protocols []Protocol
	for _, token := range strings.Split(value, ",") {
		p := Protocol(strings.ToLower(strings.TrimSpace(token)))
		switch p {
		case TCP, H1, H2, H3, WSS:
		default:
			return nil, errors.New("protocols must be chosen from tcp,h1,h2,h3,wss")
		}
		if !slices.Contains(protocols, p) {
			protocols = append(protocols, p)
		}
	}
	return protocols, nil
}

func ReadCandidates(input io.Reader, port uint16) ([]netip.AddrPort, error) {
	set := make(map[netip.AddrPort]bool)
	var candidates []netip.AddrPort
	scanner := bufio.NewScanner(input)
	for line := 1; scanner.Scan(); line++ {
		value, _, _ := strings.Cut(strings.TrimPrefix(scanner.Text(), "\ufeff"), "#")
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		endpoint, err := netip.ParseAddrPort(value)
		if err != nil {
			addr, err := netip.ParseAddr(value)
			if err != nil {
				return nil, fmt.Errorf("candidate line %d: expected an IP address or IP:port", line)
			}
			endpoint = netip.AddrPortFrom(addr, port)
		}
		addr := endpoint.Addr().Unmap()
		if endpoint.Port() == 0 || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() {
			return nil, fmt.Errorf("candidate line %d: expected an unscoped unicast address and nonzero port", line)
		}
		endpoint = netip.AddrPortFrom(addr, endpoint.Port())
		if set[endpoint] {
			continue
		}
		if len(candidates) >= MaxCandidates {
			return nil, fmt.Errorf("candidate list exceeds %d addresses", MaxCandidates)
		}
		set[endpoint] = true
		candidates = append(candidates, endpoint)
	}
	if err := scanner.Err(); err != nil {
		return nil, errors.New("could not read the candidate list")
	}
	return candidates, nil
}

func (c Config) protocolsFor(candidate netip.AddrPort) []Protocol {
	if !candidate.IsValid() || c.CandidateProtocols == nil {
		return c.Protocols
	}
	return c.CandidateProtocols[candidate]
}

func (c Config) Attempts() int {
	attempts := 0
	if c.DNSControl {
		attempts = len(c.Protocols)
	}
	for _, candidate := range c.Candidates {
		attempts += len(c.protocolsFor(candidate))
	}
	return attempts * c.Rounds
}

func (c Config) Validate() error {
	if c.Target == nil || (c.Scenario != Edge && c.Scenario != App) || len(c.Protocols) == 0 {
		return errors.New("a valid target, command and protocol list are required")
	}
	if len(c.Candidates) > MaxCandidates || (len(c.Candidates) == 0 && !c.DNSControl) {
		return errors.New("provide candidates or enable the DNS control")
	}
	if c.Rounds < 1 || c.Rounds > 100 || c.Parallel < 1 || c.Parallel > 32 || c.Timeout <= 0 || c.Budget <= 0 {
		return errors.New("require 1–100 rounds, 1–32 workers and positive timeout and byte budget")
	}
	costs := make(map[Protocol]int64, len(c.Protocols))
	var perTarget int64
	for _, protocol := range c.Protocols {
		switch protocol {
		case TCP, H1, H2, H3, WSS:
		default:
			return errors.New("unsupported protocol")
		}
		if c.Target.Scheme == "http" && protocol != TCP && protocol != H1 {
			return errors.New("plain HTTP supports only tcp and h1 here")
		}
		if (protocol == WSS) != (c.Target.Scheme == "wss") || (protocol == TCP && c.Scenario != Edge) {
			return errors.New("protocol does not match the target and command")
		}
		switch {
		case protocol == TCP:
			costs[protocol] = 0
		case protocol == WSS:
			if c.Messages < 1 || c.Messages > 100 || c.MessageSize < 16 || c.MessageSize > 65536 {
				return errors.New("require 1–100 messages and 16–65536 bytes per message")
			}
			costs[protocol] = int64(c.Messages) * int64(c.MessageSize) * 2
		case c.Scenario == App:
			if c.BodyBytes < 1 || c.BodyBytes > MaxBodyBytes {
				return fmt.Errorf("application download size must be between 1 and %d bytes", MaxBodyBytes)
			}
			costs[protocol] = c.BodyBytes + 1
		default:
			costs[protocol] = traceLimit + 1
		}
		perTarget += costs[protocol]
	}
	var planned int64
	if c.DNSControl {
		planned = perTarget
	}
	for _, candidate := range c.Candidates {
		for _, protocol := range c.protocolsFor(candidate) {
			cost, ok := costs[protocol]
			if !ok {
				return errors.New("candidate protocol is not selected")
			}
			planned += cost
		}
	}
	if c.Attempts() == 0 {
		return errors.New("no candidate is eligible for the selected protocols")
	}
	if wanted := planned * int64(c.Rounds); wanted > c.Budget {
		return fmt.Errorf("planned payload %d bytes exceeds the %d byte budget", wanted, c.Budget)
	}
	return nil
}
