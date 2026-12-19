package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"fmt"
	"math/big"
	"net"
	"os"
	"strconv"
	"strings"
)

const warpHost = "engage.cloudflareclient.com"

var defaultIPv4CIDRs = []string{
	"162.159.192.0/24",
	"162.159.193.0/24",
	"162.159.195.0/24",
	"162.159.197.0/24",
	"188.114.96.0/22",
}

var defaultIPv6CIDRs = []string{
	"2606:4700:d0::/48",
	"2606:4700:d1::/48",
}

var defaultPorts = []int{8854, 4500, 500, 1701, 2371, 4233, 2408, 53, 443}

func resolveWarpHostIPs(host string, enableIPv6 bool) []string {
	var out []string
	seen := make(map[string]bool)
	add := func(ip net.IP) {
		if ip == nil {
			return
		}
		if v4 := ip.To4(); v4 != nil {
			s := v4.String()
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		} else if enableIPv6 {
			s := ip.String()
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}

	if ips, err := net.DefaultResolver.LookupIP(context.Background(), "ip4", host); err == nil {
		for _, ip := range ips {
			add(ip)
		}
	}
	if enableIPv6 {
		if ips, err := net.DefaultResolver.LookupIP(context.Background(), "ip6", host); err == nil {
			for _, ip := range ips {
				add(ip)
			}
		}
	}
	return out
}

func loadIPsFromFile(path string, enableIPv6 bool) ([]string, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []string
	seen := make(map[string]bool)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if idx := strings.IndexAny(line, "#;"); idx != -1 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		if strings.Contains(line, "/") {
			_, ipNet, err := net.ParseCIDR(line)
			if err != nil {
				continue
			}
			for _, s := range expandCIDR(ipNet, enableIPv6, 4096) {
				if !seen[s] {
					seen[s] = true
					out = append(out, s)
				}
			}
		} else if ip := net.ParseIP(line); ip != nil {
			if ip.To4() != nil || enableIPv6 {
				s := ip.String()
				if !seen[s] {
					seen[s] = true
					out = append(out, s)
				}
			}
		}
	}
	return out, scanner.Err()
}

func expandCIDR(ipNet *net.IPNet, enableIPv6 bool, maxHosts int) []string {
	start := make(net.IP, len(ipNet.IP))
	copy(start, ipNet.IP.Mask(ipNet.Mask))
	if start.To4() == nil && !enableIPv6 {
		return nil
	}

	var hosts []string
	cur := make(net.IP, len(start))
	copy(cur, start)
	for ipNet.Contains(cur) {
		s := cur.String()
		if cur.To4() != nil {
			if !strings.HasSuffix(s, ".0") && !strings.HasSuffix(s, ".255") {
				hosts = append(hosts, s)
			}
		} else if enableIPv6 {
			hosts = append(hosts, s)
		}
		if len(hosts) >= maxHosts {
			break
		}
		incIP(cur)
	}
	return hosts
}

func sampleIPs(cidrs []string, fileIPs []string, count int, pinned []string, enableIPv6 bool) []string {
	pinnedSet := make(map[string]bool)
	var result []string
	for _, p := range pinned {
		if p != "" && !pinnedSet[p] {
			pinnedSet[p] = true
			result = append(result, p)
		}
	}

	var pool []string
	seenPool := make(map[string]bool)
	addCandidate := func(s string) {
		if s != "" && !pinnedSet[s] && !seenPool[s] {
			seenPool[s] = true
			pool = append(pool, s)
		}
	}

	for _, ipStr := range fileIPs {
		addCandidate(ipStr)
	}

	for _, cidr := range cidrs {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		for _, s := range expandCIDR(ipNet, enableIPv6, 4096) {
			addCandidate(s)
		}
	}

	for i := len(pool) - 1; i > 0; i-- {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		j := int(n.Int64())
		pool[i], pool[j] = pool[j], pool[i]
	}

	for _, s := range pool {
		if len(result) >= count {
			break
		}
		result = append(result, s)
	}
	return result
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

func parsePorts(rawPorts, portRange string) ([]int, error) {
	var ports []int
	seen := make(map[int]bool)
	for _, part := range strings.Split(rawPorts, ",") {
		tok := strings.TrimSpace(part)
		if tok == "" {
			continue
		}
		p, err := strconv.Atoi(tok)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port %q", tok)
		}
		if !seen[p] {
			seen[p] = true
			ports = append(ports, p)
		}
	}

	if strings.TrimSpace(portRange) != "" {
		bounds := strings.Split(strings.TrimSpace(portRange), "-")
		if len(bounds) != 2 {
			return nil, fmt.Errorf("invalid --port-range %q (expected START-END)", portRange)
		}
		startP, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
		endP, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
		if err1 != nil || err2 != nil || startP < 1 || endP > 65535 || startP > endP {
			return nil, fmt.Errorf("invalid --port-range bounds %q", portRange)
		}
		for p := startP; p <= endP; p++ {
			if !seen[p] {
				seen[p] = true
				ports = append(ports, p)
			}
		}
	}
	return ports, nil
}

func buildPortDiscoveryCandidates(rawEndpoints string, ports []int, pinned, cidrs, fileIPs []string, ipCount int, enableIPv6 bool) []ProbeResult {
	var targetIPs []string
	var explicitPairs []ProbeResult

	if strings.TrimSpace(rawEndpoints) != "" {
		for _, item := range strings.Split(rawEndpoints, ",") {
			tok := strings.TrimSpace(item)
			if tok == "" {
				continue
			}
			if host, portStr, err := net.SplitHostPort(tok); err == nil {
				if port, pErr := strconv.Atoi(portStr); pErr == nil && port >= 1 && port <= 65535 {
					explicitPairs = append(explicitPairs, ProbeResult{IP: host, Port: port})
				}
			} else {
				targetIPs = append(targetIPs, tok)
			}
		}
	} else {
		targetIPs = sampleIPs(cidrs, fileIPs, ipCount, pinned, enableIPv6)
	}

	var out []ProbeResult
	seen := make(map[string]bool)
	for _, ip := range targetIPs {
		for _, p := range ports {
			ep := net.JoinHostPort(ip, strconv.Itoa(p))
			if !seen[ep] {
				seen[ep] = true
				out = append(out, ProbeResult{IP: ip, Port: p})
			}
		}
	}
	for _, pair := range explicitPairs {
		if !seen[pair.Endpoint()] {
			seen[pair.Endpoint()] = true
			out = append(out, pair)
		}
	}
	return out
}
