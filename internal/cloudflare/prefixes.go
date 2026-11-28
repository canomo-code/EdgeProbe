package cloudflare

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"time"
)

const endpoint = "https://api.cloudflare.com/client/v4/ips"

type Prefixes struct {
	IPv4, IPv6 []netip.Prefix
}

func Fetch(ctx context.Context) (Prefixes, error) {
	client := &http.Client{
		Timeout:       12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return fetch(ctx, client, endpoint)
}

func fetch(ctx context.Context, client *http.Client, source string) (Prefixes, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return Prefixes{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "EdgeProbe")
	resp, err := client.Do(req)
	if err != nil {
		return Prefixes{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Prefixes{}, fmt.Errorf("Cloudflare IP API: HTTP %d", resp.StatusCode)
	}

	const limit = 256 * 1024
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return Prefixes{}, err
	}
	if len(data) > limit {
		return Prefixes{}, errors.New("Cloudflare IP API response exceeds the size limit")
	}
	var envelope struct {
		Success bool `json:"success"`
		Result  struct {
			IPv4 []string `json:"ipv4_cidrs"`
			IPv6 []string `json:"ipv6_cidrs"`
		} `json:"result"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil || !envelope.Success {
		return Prefixes{}, errors.New("unexpected Cloudflare IP API response")
	}
	v4, err := parsePrefixes(envelope.Result.IPv4, true)
	if err != nil {
		return Prefixes{}, err
	}
	v6, err := parsePrefixes(envelope.Result.IPv6, false)
	if err != nil {
		return Prefixes{}, err
	}
	return Prefixes{IPv4: v4, IPv6: v6}, nil
}

func parsePrefixes(values []string, wantV4 bool) ([]netip.Prefix, error) {
	if len(values) == 0 {
		return nil, errors.New("Cloudflare IP API returned an incomplete list")
	}
	var prefixes []netip.Prefix
	seen := make(map[netip.Prefix]bool, len(values))
	for _, value := range values {
		p, err := netip.ParsePrefix(value)
		if err != nil || p.Addr().Is4() != wantV4 || p.Addr().Is4In6() ||
			!p.Addr().IsGlobalUnicast() || p.Addr().IsPrivate() {
			return nil, errors.New("Cloudflare IP API returned an invalid prefix")
		}
		p = p.Masked()
		if !seen[p] {
			seen[p] = true
			prefixes = append(prefixes, p)
		}
	}
	return prefixes, nil
}

// Candidates selects a bounded, repeatable sample and retains eligible DNS answers.
func (p Prefixes) Candidates(family string, perPrefix int, port uint16, dns []netip.Addr) []netip.AddrPort {
	var result []netip.AddrPort
	seen := make(map[netip.Addr]bool)
	add := func(a netip.Addr) {
		if !seen[a] {
			seen[a] = true
			result = append(result, netip.AddrPortFrom(a, port))
		}
	}
	var selected []netip.Prefix
	if family != "ipv6" {
		selected = append(selected, p.IPv4...)
	}
	if family != "ipv4" {
		selected = append(selected, p.IPv6...)
	}
	for _, a := range dns {
		a = a.Unmap()
		for _, prefix := range selected {
			if prefix.Contains(a) {
				add(a)
				break
			}
		}
	}
	for _, prefix := range selected {
		if prefix.Addr().Is4() {
			sampleV4(prefix, perPrefix, add)
			continue
		}
		a := prefix.Addr()
		if prefix.Bits() < 128 {
			// Avoid the all-zero host value. DNS answers cover assigned hostnames.
			a = a.Next()
		}
		for i := 0; i < perPrefix && prefix.Contains(a); i++ {
			add(a)
			a = a.Next()
		}
	}
	return result
}

func sampleV4(prefix netip.Prefix, count int, add func(netip.Addr)) {
	if count < 1 {
		return
	}
	usable := uint64(1) << (32 - prefix.Bits())
	var first uint64
	if usable > 2 {
		first = 1
		usable -= 2
	}
	slots := min(usable, uint64(count))
	base := prefix.Addr().As4()
	start := uint64(binary.BigEndian.Uint32(base[:]))
	for i := range slots {
		// Midpoints of equal-sized intervals cover the prefix without enumerating it.
		offset := first + ((2*i+1)*usable)/(2*slots)
		var a [4]byte
		binary.BigEndian.PutUint32(a[:], uint32(start+offset))
		add(netip.AddrFrom4(a))
	}
}
