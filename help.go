package main

import (
	"fmt"
	"strings"
)

func printHelp(topic string) {
	switch strings.ToLower(strings.TrimSpace(topic)) {
	case "config", "targets":
		fmt.Println(`WARP-TUNER — CONFIG, TARGETS & IPV6 FLAGS

  -c string
        Path to wgcf or WireGuard .conf (default "/home/sybau/Wireguard/wgcf-profile.conf")
  -ip-file string
        Optional file containing IPs or CIDRs (one per line)
  -ipv6 string
        Include IPv6 WARP addresses/CIDRs: auto, true, or false (default "auto")
  -n int
        Number of WARP anycast IPs to sample (default 150)
  -p string
        Comma-separated UDP ports (default "8854,4500,500,1701,2371,4233,2408,53,443")
  -port-range string
        Optional START-END UDP port range (e.g. 8850-8860)
  -endpoints string
        Comma-separated IP or IP:PORT list
  -discover-ports
        Discover working ports via Stage 2 wg-quick tunnels`)

	case "stage1":
		fmt.Println(`WARP-TUNER — STAGE 1 HANDSHAKE PROBING & FILTERS

  -concurrency int
        Concurrent UDP probes in Stage 1 (default 150)
  -attempts int
        Handshake probes per IP:PORT in Stage 1 (default 5)
  -probe-timeout-ms int
        Stage 1 handshake reply timeout in ms (default 1200)
  -probe-interval-ms int
        Base delay in ms between Stage 1 probes to the same target (default 30)
  -probe-jitter-pct int
        Randomize probe pacing by +/- percentage 0-90 (default 30)
  -max-loss float
        Max Stage 1 handshake loss %% (default 20)
  -min-rtt-ms float
        Min Stage 1 handshake RTT in ms (default 0)
  -max-rtt-ms float
        Max Stage 1 handshake RTT in ms (default 1000)
  -max-jitter-ms float
        Max Stage 1 handshake jitter in ms; 0 = unlimited (default 0)
  -top int
        Top Stage 1 candidates to pass to Stage 2 (default 5)
  -max-ports-per-ip int
        Max ports per distinct IP selected before extra ports on same IP; 0 = unlimited (default 2)`)

	case "stage2":
		fmt.Println(`WARP-TUNER — STAGE 2 TUNNEL BENCHMARKING, MTU & GEO FILTERS

  -max-tunnel-tests int
        Max candidate IP:PORT pairs tested in Stage 2 (default 12)
  -tunnel-retries int
        Retries for failed Stage 2 tunnel/curl checks (default 2)
  -allow-active-wg
        Allow Stage 2 benchmarking even when another WireGuard interface is active
  -no-speed
        Skip speed test in Stage 2
  -dl-mb int
        Download test size in MB (1 MB = 1,000,000 bytes) (default 25)
  -dl-timeout int
        Download timeout in seconds (default 12)
  -sort-by string
        Rank Stage 2 results by 'speed' or 'latency' (default "speed")
  -mtus string
        Optional comma-separated MTUs (e.g. 1280,1420)
  -mtu-probe
        Probe path MTU before Stage 2 tunnel tests
  -allow-colo string
        Comma-separated allowed colo codes
  -deny-colo string
        Comma-separated denied colo codes
  -geo-filter string
        Comma-separated allowed country/loc or colo codes (e.g. PK)`)

	case "apply", "output":
		fmt.Println(`WARP-TUNER — OUTPUT, HISTORY & APPLY FLAGS

  -csv string
        Output CSV path (default "/home/sybau/Wireguard/warp_results.csv")
  -history-json string
        Persistent JSON history path across runs (default "/home/sybau/Wireguard/warp_history.json")
  -apply
        Apply winner to config and reload NetworkManager profile
  -nm-name string
        NetworkManager connection name (default "Warp")`)

	case "all", "flags":
		fmt.Println(`WARP-TUNER — ALL FLAGS

Config, Targets & IPv6:
  -c string
        Path to wgcf .conf (default "/home/sybau/Wireguard/wgcf-profile.conf")
  -ip-file string
        Optional file containing IPs or CIDRs (one per line)
  -ipv6 string
        Include IPv6 WARP addresses/CIDRs: auto, true, or false (default "auto")
  -n int
        Number of WARP anycast IPs to sample (default 150)
  -p string
        Comma-separated UDP ports (default "8854,4500,500,1701,2371,4233,2408,53,443")
  -port-range string
        Optional START-END UDP port range (e.g. 8850-8860)
  -endpoints string
        Comma-separated IP or IP:PORT list
  -discover-ports
        Discover working ports via Stage 2 wg-quick tunnels

Stage 1 Probing & Filters:
  -concurrency int
        Concurrent UDP probes in Stage 1 (default 150)
  -attempts int
        Handshake probes per IP:PORT in Stage 1 (default 5)
  -probe-timeout-ms int
        Stage 1 handshake reply timeout in ms (default 1200)
  -probe-interval-ms int
        Base delay in ms between Stage 1 probes to the same target (default 30)
  -probe-jitter-pct int
        Randomize probe pacing by +/- percentage 0-90 (default 30)
  -max-loss float
        Max Stage 1 handshake loss %% (default 20)
  -min-rtt-ms float
        Min Stage 1 handshake RTT in ms (default 0)
  -max-rtt-ms float
        Max Stage 1 handshake RTT in ms (default 1000)
  -max-jitter-ms float
        Max Stage 1 handshake jitter in ms; 0 = unlimited (default 0)
  -top int
        Top Stage 1 candidates to pass to Stage 2 (default 5)
  -max-ports-per-ip int
        Max ports per distinct IP selected before extra ports on same IP; 0 = unlimited (default 2)

Stage 2 Tunnel, MTU & Geo:
  -max-tunnel-tests int
        Max candidate IP:PORT pairs tested in Stage 2 (default 12)
  -tunnel-retries int
        Retries for failed Stage 2 tunnel/curl checks (default 2)
  -allow-active-wg
        Allow Stage 2 benchmarking even when another WireGuard interface is active
  -no-speed
        Skip speed test in Stage 2
  -dl-mb int
        Download test size in MB (1 MB = 1,000,000 bytes) (default 25)
  -dl-timeout int
        Download timeout in seconds (default 12)
  -sort-by string
        Rank Stage 2 results by 'speed' or 'latency' (default "speed")
  -mtus string
        Optional comma-separated MTUs (e.g. 1280,1420)
  -mtu-probe
        Probe path MTU before Stage 2 tunnel tests
  -allow-colo string
        Comma-separated allowed colo codes
  -deny-colo string
        Comma-separated denied colo codes
  -geo-filter string
        Comma-separated allowed country/loc or colo codes (e.g. PK)

Output, History & Apply:
  -csv string
        Output CSV path (default "/home/sybau/Wireguard/warp_results.csv")
  -history-json string
        Persistent JSON history path across runs (default "/home/sybau/Wireguard/warp_history.json")
  -apply
        Apply winner to config and reload NetworkManager profile
  -nm-name string
        NetworkManager connection name (default "Warp")`)

	default:
		fmt.Println(`WARP-TUNER — CLOUDFLARE WARP ENDPOINT SCANNER & TUNNEL TUNER

Usage:
  ./warp-tuner [flags]
  ./warp-tuner help [all|config|stage1|stage2|apply]

Topics:
  all      List all 32 flags grouped by category
  config   -c, -ip-file, -ipv6, -n, -p, -port-range, -endpoints, -discover-ports
  stage1   -concurrency, -attempts, -probe-timeout-ms, -probe-interval-ms,
           -probe-jitter-pct, -max-loss, -min-rtt-ms, -max-rtt-ms, -max-jitter-ms,
           -top, -max-ports-per-ip
  stage2   -max-tunnel-tests, -tunnel-retries, -allow-active-wg, -no-speed,
           -dl-mb, -dl-timeout, -sort-by, -mtus, -mtu-probe, -allow-colo,
           -deny-colo, -geo-filter
  apply    -csv, -history-json, -apply, -nm-name`)
	}
}
