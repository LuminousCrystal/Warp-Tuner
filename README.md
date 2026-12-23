# wtune
> **Disclaimer**: This tool is not affiliated with or endorsed by Cloudflare. Please use it responsibly and within their terms of service.

Warp Tuner is a Go CLI that scans, benchmarks, and applies optimal Cloudflare WARP `IP:PORT` endpoints for your WireGuard connection.

Default WARP endpoints are often slow, congested, or outright blocked behind restrictive ISPs. `wtune` tests candidate endpoints directly, filters out packet loss, latency (RTT), and jitter.  It won't modify your WireGuard setup unless you run it with sudo and `--apply`.

---

## Features/How it works

1. **Stage 1 (Endpoint Scan):** Scans `IP:PORT` pairs in parallel and ranks them by packet loss, latency, and jitter. Results are cached for 15 minutes at `~/.cache/warp-tuner/stage1.json` so you can inspect them or run Stage 2 without scanning again.
2. **Stage 2 (Tunnel Check):** Tests the top candidates through an actual tunnel to verify connectivity, MTU, Cloudflare colo/location, and throughput.
3. **Stage 3 (Apply):** Updates your WireGuard configuration with `sudo` and `--apply`.

---

## Prerequisites

> [!Important]
> Make sure you already have a WireGuard WARP config ready (for example, generated via [WGCF](https://github.com/ViRb3/wgcf)) before running `wtune`.

Native generating WARP config files are in the works 👀

Make sure you have the required runtime tools installed:
  ~~~
    WireGuard tools (wg-quick)
    iproute2 (ip)
    curl
    ping
    nmcli
  ~~~
  🐧Currently only on Linux.

# Browse flags & Recommended Usage
Start with the defaults, then adjust flags as needed:
```
./wtune
```
See [FLAGS.md](FLAGS.md) for all flags, defaults, and examples, or simply run:
```
./wtune help all
./wtune help stage1
./wtune help stage2
./wtune help apply 
```

---

### Build from Source

Requires Go 1.26+.

```bash

mkdir -p ~/Wireguard && cd ~/Wireguard
git clone https://github.com/LuminousCrystal/Warp-Tuner.git
cd Warp-Tuner
go build -o wtune
```

Optional: Install wtune globally to be able to run from any directory, and clean up the source folder:
```
sudo install -m 0755 ~/Wireguard/Warp-Tuner/wtune /usr/local/bin/wtune
rm -rf ~/Wireguard/Warp-Tuner
```
