# wtune

Warp Tuner is a Go CLI that scans, benchmarks, and applies optimal Cloudflare WARP WireGuard `IP:PORT` endpoints for your connection.

Default WARP endpoints are often congested, rate-limited, or outright broken behind restrictive ISPs. `wtune` tests potential endpoints directly, filters out packet loss and jitter, and caches Stage 1 results locally. It then runs tunnel and throughput checks in Stage 2, and only touches your WireGuard setup when you tell it to.

---

## Features

- **Two-Stage Probing:** Scans `IP:PORT` pairs in parallel first, then tests top picks for tunnel, MTU, colo/geo, and speed.
- **Loss, RTT & Jitter Ranking:** Ranks endpoints by packet loss, latency, and jitter instead of ping alone.
- **Stage 1 Cache:** Caches scan results for 15 minutes (`~/.cache/warp-tuner/stage1.json`) for inspection and to skip re-scanning for Stage 2.
- **Safe by Default:** Leaves WireGuard configs alone unless you run with `--apply` and `sudo`.
- **Configurable CLI Flags:** Tune probing, filtering, MTU/colo selection, output logs, and applying changes. See [FLAGS.md](FLAGS.md) for all flags, defaults, and examples, or run `./wtune help all` in the CLI.

---

## Who This Is For

- **People on restrictive or heavily shaped ISPs** trying to find working endpoints, ports, or colos when default WARP routing drops packets or stalls.
- **Linux users and self-hosters** dialing in lower latency, cleaner routing, or better throughput on WARP / WireGuard.
- **Tinkerers** who want scriptable CLI control over probing, tunnel tests, MTU/geo filtering, and applying updates.

---

## Where It Works

- **OS:** Built in Go for **Linux**, where WireGuard interfaces, tunnel checks, and optional NetworkManager profiles are managed directly.
- **Networks:** Works on standard connections as well as restrictive or filtered networks, with support for IPv6 and custom endpoint or location filters when default routes are blocked or slow.

---

## Prerequisites & Recommended Usage

> [!Important]
> Make sure you already have a WireGuard WARP config ready (for example, generated via [WGCF](https://github.com/ViRb3/wgcf)) before running `wtune`. 

 Start with the defaults, then adjust flags as needed:
Make sure you have a WireGuard WARP config ready before running wtune (for example, generated with WGCF), along with the required runtime tools installed:
  ~~~
    WireGuard tools (wg-quick)
    iproute2 (ip)
    curl
    ping
    nmcli
  ~~~
Start with the defaults, then adjust flags as needed:

```bash
./wtune
```
# Browse flags
See [FLAGS.md](FLAGS.md) for all flags, defaults, and examples, or run:
```
./wtune help all
./wtune help stage1
./wtune help stage2
./wtune help apply 
```

---

### Build from Source

Requires Go 1.21+.

```bash

mkdir -p /home/user/Wireguard && cd /home/user/Wireguard
git clone https://github.com/LuminousCrystal/Warp-Tuner.git
cd Warp-Tuner
go build -o wtune
```
> **Disclaimer**: This tool is not affiliated with or endorsed by Cloudflare. Please use it responsibly and within their terms of service.
