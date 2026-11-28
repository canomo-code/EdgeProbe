package cloudflare

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/netip"
	"slices"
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

type AddressTotals struct {
	IPv4, IPv6, Total string
}

func (p Prefixes) AddressTotals() AddressTotals {
	v4, v6 := addressCount(p.IPv4), addressCount(p.IPv6)
	return AddressTotals{IPv4: v4.String(), IPv6: v6.String(), Total: new(big.Int).Add(v4, v6).String()}
}

func addressCount(prefixes []netip.Prefix) *big.Int {
	total := new(big.Int)
	for _, prefix := range disjoint(prefixes) {
		span := new(big.Int).Lsh(big.NewInt(1), uint(prefix.Addr().BitLen()-prefix.Bits()))
		total.Add(total, span)
	}
	return total
}

// CIDR blocks are disjoint or nested. Sort the containing block first to count it once.
func disjoint(prefixes []netip.Prefix) []netip.Prefix {
	ordered := make([]netip.Prefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		if prefix.IsValid() {
			ordered = append(ordered, prefix.Masked())
		}
	}
	slices.SortFunc(ordered, func(a, b netip.Prefix) int {
		if order := a.Addr().Compare(b.Addr()); order != 0 {
			return order
		}
		return a.Bits() - b.Bits()
	})
	result := ordered[:0]
	for _, prefix := range ordered {
		if len(result) == 0 || !result[len(result)-1].Contains(prefix.Addr()) {
			result = append(result, prefix)
		}
	}
	return result
}

// Candidates keeps eligible DNS answers and samples the remaining addresses
// across prefixes in round-robin order, up to the total requested limit.
func (p Prefixes) Candidates(family string, limit int, port uint16, dns []netip.Addr) []netip.AddrPort {
	if limit < 1 {
		return nil
	}
	var v4, v6 []netip.Prefix
	if family != "ipv6" {
		v4 = disjoint(p.IPv4)
	}
	if family != "ipv4" {
		v6 = disjoint(p.IPv6)
	}
	selected := make([]netip.Prefix, 0, len(v4)+len(v6))
	for i := 0; i < max(len(v4), len(v6)); i++ {
		if i < len(v4) {
			selected = append(selected, v4[i])
		}
		if i < len(v6) {
			selected = append(selected, v6[i])
		}
	}
	if len(selected) == 0 {
		return nil
	}

	result := make([]netip.AddrPort, 0, limit)
	seen := make(map[netip.Addr]bool, limit)
	add := func(a netip.Addr) {
		if len(result) < limit && !seen[a] {
			seen[a] = true
			result = append(result, netip.AddrPortFrom(a, port))
		}
	}
	for _, a := range dns {
		a = a.Unmap()
		for _, prefix := range selected {
			if prefix.Contains(a) {
				add(a)
				break
			}
		}
		if len(result) == limit {
			return result
		}
	}

	perPrefix := (limit - len(result) + len(selected) - 1) / len(selected)
	for len(result) < limit {
		rows := make([][]netip.Addr, len(selected))
		for i, prefix := range selected {
			push := func(a netip.Addr) { rows[i] = append(rows[i], a) }
			if prefix.Addr().Is4() {
				sampleV4(prefix, perPrefix, push)
				continue
			}
			a := prefix.Addr()
			if prefix.Bits() < 127 {
				a = a.Next()
			}
			for j := 0; j < perPrefix && prefix.Contains(a); j++ {
				push(a)
				a = a.Next()
			}
		}
		for slot := 0; slot < perPrefix && len(result) < limit; slot++ {
			for _, row := range rows {
				if slot < len(row) {
					add(row[slot])
				}
			}
		}
		if perPrefix == limit {
			break
		}
		perPrefix = min(perPrefix*2, limit)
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
