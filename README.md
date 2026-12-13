# wtune

**wtune** (`warp-tuner`) is a Go CLI that scans, benchmarks, and applies optimal Cloudflare WARP WireGuard `IP:PORT` endpoints for your connection.

Default WARP endpoints are often congested, rate-limited, or outright broken behind restrictive ISPs. `wtune` tests candidate endpoints directly, filters out packet loss and jitter, caches Stage 1 results locally, runs tunnel and throughput checks in Stage 2, and only touches your WireGuard setup when you tell it to.

---

## Features

- **Two-Stage Probing:** Scans candidate `IP:PORT` pairs concurrently in Stage 1, then narrows down to top endpoints for tunnel, MTU, colo/geo, and speed checks in Stage 2.
- **Loss, RTT & Jitter Ranking:** Scores endpoints on packet loss, latency, and jitter rather than single-packet ping alone.
- **Stage 1 Cache:** Saves Stage 1 scan results locally (`~/.cache/warp-tuner/stage1.json`, 15-minute TTL) so you can inspect results and apply without re-scanning.
- **Safe by Default:** Won't modify your WireGuard configuration unless you pass `--apply` with sudo.
- **Granular Flags:** Tune concurrency, probe pacing, thresholds, MTU/colo/geo filters, and output formats (`-csv`, `-history-json`) to fit your network.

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
- **Networks:** Works on normal connections as well as networks with aggressive ISP filtering, throttling, or port blocks—with support for custom IP lists (`-ip-file`), port ranges/discovery (`-p`, `-port-range`, `-discover-ports`), IPv6 (`-ipv6`), colo/geo allow- and deny-lists (`-allow-colo`, `-deny-colo`, `-geo-filter`), and CSV/JSON logs (`-csv`, `-history-json`).

---

## Recommended Usage

Start with the defaults, then adjust flags as needed:

```bash
./wtune
```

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
go build -o wtune ```
