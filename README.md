# wtune

Warp Tuner is a Go CLI that scans, benchmarks, and applies optimal Cloudflare WARP WireGuard `IP:PORT` endpoints for your connection.

Default WARP endpoints are often congested, rate-limited, or outright broken behind restrictive ISPs. `wtune` tests potential endpoints directly, filters out packet loss and jitter, and caches Stage 1 results locally. It then runs tunnel and throughput checks in Stage 2, and only touches your WireGuard setup when you tell it to.

---

## Features

- **Two-Stage Probing:** Scans `IP:PORT` pairs in parallel first, then tests top picks for tunnel, MTU, colo/geo, and speed.
- **Loss, RTT & Jitter Ranking:** Ranks endpoints by packet loss, latency, and jitter instead of ping alone.
- **Stage 1 Cache:** Caches scan results for 15 minutes (`~/.cache/warp-tuner/stage1.json`) for inspection and to skip re-scanning for stage 2.
- **Safe by Default:** Leaves WireGuard configs alone unless you run with `--apply` and `sudo`.
- **Granular Flags:** Control concurrency, timing, limits, MTU/colo/geo filters, and `-csv` or `-history-json` logs.
Flag groups:

- **Help:** `./wtune help all` (or `config`, `stage1`, `stage2`, `apply`)
- **Endpoints & port selection (`config`):** `-c`, `-ip-file`, `-ipv6`, `-n`, `-p`, `-port-range`, `-endpoints`, `-discover-ports`
- **Stage 1 probing & cache (`stage1`):** `-concurrency`, `-attempts`, `-probe-timeout-ms`, `-probe-interval-ms`, `-probe-jitter-pct`, `-max-loss`, `-min-rtt-ms`, `-max-rtt-ms`, `-max-jitter-ms`, `-top`, `-max-ports-per-ip`
- **Stage 2 tunnel & checks (`stage2`):** `-max-tunnel-tests`, `-tunnel-retries`, `-allow-active-wg`, `-no-speed`, `-dl-mb`, `-dl-timeout`, `-sort-by`, `-mtus`, `-mtu-probe`, `-allow-colo`, `-deny-colo`, `-geo-filter`
- **Export & apply (`apply`):** `-csv`, `-history-json`, `-apply`, `-nm-name`

---

## Who This Is For

- **People on restrictive or heavily shaped ISPs** trying to find working endpoints, ports, or colos when default WARP routing drops packets or stalls.
- **Linux users and self-hosters** dialing in lower latency, cleaner routing, or better throughput on WARP / WireGuard.
- **Tinkerers** who want scriptable CLI control over probing, tunnel tests, MTU/geo filtering, and NetworkManager (`-nm-name`) or config updates (`-apply`).

---

## Where It Works

- **OS:** Built in Go for **Linux**, where WireGuard interfaces, tunnel checks, and optional NetworkManager profiles (`-nm-name`) are managed directly.
- **Networks:** Works on standard connections as well as restrictive or filtered networks, with support for IPv6 (`-ipv6`) and custom targets/filters when default endpoints are blocked or slow.

---

## Prerequisites & Recommended Usage

Make sure you already have a WireGuard WARP config ready (for example, generated via [WGCF](https://github.com/ViRb3/wgcf)) before running `wtune`. Start with the defaults, then adjust flags as needed:

Start with the defaults, then adjust flags as needed:

```bash
./wtune
```
> **Disclaimer**: This tool is not affiliated with or endorsed by Cloudflare. Please use it responsibly and comply with their terms of service.

# Browse flags

```./wtune help all
./wtune help stage1
./wtune help stage2
./wtune help apply 
```

---

### Build from Source

Requires Go 1.21+.

```bash
git clone [https://github.com/](https://github.com/)<your-username>/warp-tuner-go.git
cd warp-tuner-go
go build -o wtune
```

> **Disclaimer**: This tool is not affiliated with or endorsed by Cloudflare. Please use it responsibly and within their terms of service.
