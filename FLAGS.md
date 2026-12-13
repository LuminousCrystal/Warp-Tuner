# wtune Flag Reference

`wtune` splits its CLI options into four categories that match its pipeline: **config, targets & IPv6**, **Stage 1 probing & filters**, **Stage 2 tunnel, MTU & geo**, and **output, history & apply**.

You can view exact compiled defaults and descriptions directly in your terminal:

```
./wtune help all
./wtune help config
./wtune help stage1
./wtune help stage2
./wtune help apply

```

> **Note:** Default values below match the compiled `wtune` CLI defaults. Notice that `-c`, `-csv`, and `-history-json` expand to your current user's home directory at runtime (e.g., `/home/<user>/Wireguard/...`). Flags marked **On (`true`)** or showing a default value are active on a standard run; boolean flags marked **Off (`false`)** stay off until passed.

## 1. Config, Targets & IPv6 (`config`)

Controls where `wtune` reads your baseline WireGuard WARP configuration and how it builds the candidate `IP:PORT` list.

| Flag              | Default                                                            | Description                                                    | When to Use                                                                                         |     |
| ----------------- | ------------------------------------------------------------------ | -------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- | --- |
| `-c`              | `~/Wireguard/wgcf-profile.conf` *(active by default)*              | Path to your existing `wgcf` WireGuard `.conf` file.           | Use when your config isn't in the default path or when testing multiple profiles.                   |     |
| `-ip-file`        | Empty (**Off**)                                                    | Optional file containing IPs or CIDRs (one per line).          | Useful when default Cloudflare ranges are blocked or when you maintain a curated list of clean IPs. |     |
| `-ipv6`           | `"auto"` *(active by default)*                                     | Include IPv6 WARP addresses/CIDRs: `auto`, `true`, or `false`. | Set to `true` to force IPv6 candidates or `false` to stick strictly to IPv4.                        |     |
| `-n`              | `150` *(active by default)*                                        | Number of WARP anycast IPs to sample.                          | Increase on heavily filtered ISPs to cast a wider net; decrease for faster quick checks.            |     |
| `-p`              | `"8854,4500,500,1701,2371,4233,2408,53,443"` *(active by default)* | Comma-separated UDP ports to test.                             | Override when your ISP only leaves specific UDP ports open or when testing a custom port set.       |     |
| `-port-range`     | Empty (**Off**)                                                    | Optional `START-END` UDP port range (e.g., `8850-8860`).       | Helpful when standard WARP ports are blocked and you need to probe alternative port blocks.         |     |
| `-endpoints`      | Empty (**Off**)                                                    | Comma-separated `IP` or `IP:PORT` list.                        | Best for re-testing known good endpoints directly without sampling.                                 |     |
| `-discover-ports` | **Off** (`false`)                                                  | Discover working ports via Stage 2 `wg-quick` tunnels.         | Use when standard port `2408` or default ports fail or stall behind your ISP.                       |     |

## 2. Stage 1 Probing & Filters (`stage1`)

Controls fast, concurrent UDP handshake probing and filtering before bringing up real WireGuard tunnels. **Stage 1 handshake probing and local caching (`~/.cache/warp-tuner/stage1.json`, 15-minute TTL) are on by default.**

| Flag | Default | Description | When to Use | 
| ----- | ----- | ----- | ----- | 
| `-concurrency` | `150` *(active by default)* | Concurrent UDP probes in Stage 1. | Lower this on strict home routers/NAT tables that drop packets under heavy UDP bursts. | 
| `-attempts` | `5` *(active by default)* | Handshake probes per `IP:PORT` in Stage 1. | Increase (e.g., `8`–`15`) on lossy networks to catch intermittent packet drops. | 
| `-probe-timeout-ms` | `1200` ms *(active by default)* | Stage 1 handshake reply timeout in milliseconds. | Increase on high-latency links so valid but distant colos aren't falsely marked as lost. | 
| `-probe-interval-ms` | `30` ms *(active by default)* | Base delay in milliseconds between Stage 1 probes to the same target. | Increase if aggressive ISP rate-limiters drop back-to-back UDP packets. | 
| `-probe-jitter-pct` | `30`% *(active by default)* | Randomize probe pacing by `+/-` percentage (`0`–`90`). | Helpful against DPI/rate-limiters that flag uniform packet intervals. | 
| `-max-loss` | `20`% *(active filter)* | Max Stage 1 handshake loss percentage. | Tighten (e.g., `0` or `5`) for real-time traffic; relax slightly on unstable links. | 
| `-min-rtt-ms` | `0` ms *(unlimited min)* | Min Stage 1 handshake RTT in milliseconds. | Useful for filtering out spoofed/local transparent proxy responses that reply impossibly fast. | 
| `-max-rtt-ms` | `1000` ms *(active filter)* | Max Stage 1 handshake RTT in milliseconds. | Lower (e.g., `250`) to cut off high-latency routes before Stage 2 tunnel tests. | 
| `-max-jitter-ms` | `0` ms *(unlimited)* | Max Stage 1 handshake jitter in milliseconds (`0` = unlimited). | Set a cap (e.g., `30`–`50`) to prevent stutter even when average ping looks low. | 
| `-top` | `5` *(active by default)* | Top Stage 1 candidates to pass to Stage 2. | Increase if several Stage 1 winners fail Stage 2 tunnel or colo checks. | 
| `-max-ports-per-ip` | `2` *(active by default)* | Max ports per distinct IP selected before extra ports on same IP (`0` = unlimited). | Ensures endpoint diversity so one IP doesn't monopolize all Stage 2 slots. | 

## 3. Stage 2 Tunnel, MTU & Geo (`stage2`)

Brings up `wg-quick` tunnel benchmarks against Stage 1 candidates to verify handshakes, Cloudflare edge colos, path MTU, and download throughput. **Stage 2 tunnel benchmarking and download speed tests are on by default** unless skipped with `-no-speed`.

| Flag                | Default                                    | Description                                                                 | When to Use                                                                                                     |     |
| ------------------- | ------------------------------------------ | --------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- | --- |
| `-max-tunnel-tests` | `12` *(active by default)*                 | Max candidate `IP:PORT` pairs tested in Stage 2.                            | Lower (`3`–`5`) for faster runs; keep higher when hunting for rare unthrottled routes.                          |     |
| `-tunnel-retries`   | `2` *(active by default)*                  | Retries for failed Stage 2 tunnel/curl checks.                              | Helpful on flaky connections where initial UDP handshakes occasionally drop.                                    |     |
| `-allow-active-wg`  | **Off** (`false`)                          | Allow Stage 2 benchmarking even when another WireGuard interface is active. | Use carefully if you already have a live WireGuard interface up and understand routing interactions.            |     |
| `-no-speed`         | **Off** (`false`) *(speed test is **On**)* | Skip speed test in Stage 2.                                                 | Great for quick runs, metered connections, or cron checks where bandwidth shouldn't be burned.                  |     |
| `-dl-mb`            | `25` MB *(active when speed test is on)*   | Download test size in MB (`1 MB = 1,000,000 bytes`).                        | Increase on fast lines for steadier speed readings; decrease on slow/metered connections.                       |     |
| `-dl-timeout`       | `12` s *(active when speed test is on)*    | Download timeout in seconds.                                                | Prevents stalled or heavily throttled endpoints from hanging the run.                                           |     |
| `-sort-by`          | `"speed"` *(active by default)*            | Rank Stage 2 results by `'speed'` or `'latency'`.                           | Switch to `latency` when responsiveness matters more than peak download throughput.                             |     |
| `-mtus`             | Empty (**Off**)                            | Optional comma-separated MTUs (e.g., `1280,1420`).                          | Use when large packets stall or TLS handshakes hang due to path MTU blackholes.                                 |     |
| `-mtu-probe`        | **Off** (`false`)                          | Probe path MTU before Stage 2 tunnel tests.                                 | Automatically discovers a working path MTU without manual trial and error.                                      |     |
| `-allow-colo`       | Empty (**Off** — all colos allowed)        | Comma-separated allowed colo codes.                                         | Lock traffic to specific edge locations with clean peering to your ISP.                                         |     |
| `-deny-colo`        | Empty (**Off** — no colos blocked)         | Comma-separated denied colo codes.                                          | Exclude overloaded or poorly routed colos that pass ping checks but crawl under load.                           |     |
| `-geo-filter`       | Empty (**Off**)                            | Comma-separated allowed country/loc or colo codes (e.g., `PK`).             | Keep routing within preferred countries/regions when anycast sends traffic elsewhere. This may not always work. |     |

## 4. Output, History & Apply (`apply`)

Controls CSV/JSON output paths and whether `wtune` writes the winning endpoint to your config and reloads NetworkManager. **CSV and JSON paths have defaults configured**, while `-apply` is **Off** (`false`) by default so your config and NetworkManager profile aren't modified unless explicitly requested.

| Flag            | Default                                               | Description                                               | When to Use                                                                       |
| --------------- | ----------------------------------------------------- | --------------------------------------------------------- | --------------------------------------------------------------------------------- |
| `-csv`          | `~/Wireguard/warp_results.csv` *(active by default)*  | Output CSV path.                                          | Point to a custom path or inspect results for spreadsheets and quick CLI parsing. |
| `-history-json` | `~/Wireguard/warp_history.json` *(active by default)* | Persistent JSON history path across runs.                 | Useful for tracking endpoint performance and stability across multiple runs.      |
| `-apply`        | **Off** (`false`)                                     | Apply winner to config and reload NetworkManager profile. | Run with `sudo` once you're ready to update your config and reload the profile.   |
| `-nm-name`      | `"Warp"` *(used when `-apply` runs)*                  | NetworkManager connection name.                           | Change if your NetworkManager WireGuard profile uses a name other than `Warp`.    |

## Common Recipes

### Restrictive / Throttled ISP (Port Discovery + MTU Probe + Geo Filter)

```
sudo ./wtune \
  -discover-ports \
  -concurrency 75 \
  -probe-interval-ms 40 \
  -probe-jitter-pct 40 \
  -mtu-probe \
  -apply

```

### Fast Check Without Burning Bandwidth

```
./wtune -no-speed -max-tunnel-tests 3 -sort-by latency

```

### Update a Specific Config and NetworkManager Profile

```
sudo ./wtune -c ~/Wireguard/wgcf-profile.conf -nm-name Warp -apply

```
