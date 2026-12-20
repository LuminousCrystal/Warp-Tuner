# Warp Tuner Flag Reference

`wtune` splits its CLI options into four categories that match its pipeline: **config, targets & IPv6**, **Stage 1 probing & filters**, **Stage 2 tunnel, MTU, soak, pins & geo**, and **output, history & apply**.

You can view exact compiled defaults and descriptions directly in your terminal:

```
./wtune help all
./wtune help config
./wtune help stage1
./wtune help stage2
./wtune help apply
```

> **Note:** Default values below match the compiled `wtune` CLI defaults. Runtime paths (`-c`, `-csv`, `-history-json`, `-history-file`, and pins) resolve via XDG/home rules (`paths.go`), honoring `XDG_CACHE_HOME`, `XDG_STATE_HOME`, `XDG_CONFIG_HOME`, `WGCF_PROFILE`, and `SUDO_USER` fallbacks when invoked under `sudo`. Flags marked **On (`true`)** or showing a default value are active on a standard run; boolean flags marked **Off (`false`)** stay off until passed.

## Output & Stream Contract

- **stdout:** Final result tables (`-format table`), machine-readable JSON (`-format json`), CSV (`-format csv`), and `doctor -format json`.
    
- **stderr:** Progress bars, logs, warnings, status lines, and human-readable `doctor` diagnostics.
    
- **Backward compatibility:** Existing flags, `help` topics, 15-minute Stage 1 cache TTL, and `--apply` / `-apply` semantics are preserved.
    

## Subcommands

| Subcommand | Flags                                                                                | Exit Code / Behavior                     |
| ---------- | ------------------------------------------------------------------------------------ | ---------------------------------------- |
| `doctor`   | `-c <path>`, `-ipv6 <auto\|true\|false>`, `-nm-name <name>`, `-format <table\|json>` | Prerequisites checklist.                 |
| `help`     | `[all\|config\|stage1\|stage2\|apply]`                                               | Topic-scoped CLI help printed to stdout. |

## 1. Config, Targets & IPv6 (`config`)

Controls where `wtune` reads your baseline WireGuard WARP configuration and how it builds the candidate `IP:PORT` list.

| Flag              | Default                                                            | Description                                                                          | When to Use                                                                                         |
| ----------------- | ------------------------------------------------------------------ | ------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------- |
| `-c`              | Auto-detected via `paths.go` _(active by default)_                 | Path to your existing `wgcf` or WireGuard `.conf` file (also honors `WGCF_PROFILE`). | Use when your config isn't in the default path or when testing multiple profiles.                   |
| `-ip-file`        | Empty (**Off**)                                                    | Optional file containing IPs or CIDRs (one per line).                                | Useful when default Cloudflare ranges are blocked or when you maintain a curated list of clean IPs. |
| `-ipv6`           | `"auto"` _(active by default)_                                     | Include IPv6 WARP addresses/CIDRs: `auto`, `true`, or `false`.                       | Set to `true` to force IPv6 candidates or `false` to stick strictly to IPv4.                        |
| `-n`              | `150` _(active by default)_                                        | Number of WARP anycast IPs to sample.                                                | Increase on heavily filtered ISPs to cast a wider net; decrease for faster quick checks.            |
| `-p`              | `"8854,4500,500,1701,2371,4233,2408,53,443"` _(active by default)_ | Comma-separated UDP ports to test.                                                   | Override when your ISP only leaves specific UDP ports open or when testing a custom port set.       |
| `-port-range`     | Empty (**Off**)                                                    | Optional inclusive `START-END` UDP port range (e.g., `8850-8860`).                   | Helpful when standard WARP ports are blocked and you need to probe alternative port blocks.         |
| `-endpoints`      | Empty (**Off**)                                                    | Comma-separated `IP` or `IP:PORT` list.                                              | Best for re-testing known good endpoints directly without sampling.                                 |
| `-discover-ports` | **Off** (`false`)                                                  | Queue candidates directly for Stage 2 `wg-quick` tunnels to discover working ports.  | Use when standard port `2408` or default ports fail or stall behind your ISP.                       |

## 2. Stage 1 Probing & Filters (`stage1`)

Controls fast, concurrent UDP handshake probing and filtering before bringing up real WireGuard tunnels. **Stage 1 handshake probing and local caching (`<cache_dir>/warp-tuner/stage1.json`, 15-minute TTL) are on by default.**

|Flag|Default|Description|When to Use|
|---|---|---|---|
|`-rescan`|**Off** (`false`)|Bypass the 15-minute Stage 1 cache (cache key incorporates IPv6, ports, loss/RTT/jitter filters, and `-ip-file` signature).|Use when network conditions changed or you want fresh handshake probes immediately.|
|`-concurrency`|`150` _(active by default)_|Concurrent UDP probes in Stage 1.|Lower this on strict home routers/NAT tables that drop packets under heavy UDP bursts.|
|`-attempts`|`5` _(active by default)_|Handshake probes per `IP:PORT` in Stage 1.|Increase (e.g., `8`–`15`) on lossy networks to catch intermittent packet drops.|
|`-probe-timeout-ms`|`1200` ms _(active by default)_|Stage 1 handshake reply timeout in milliseconds.|Increase on high-latency links so valid but distant colos aren't falsely marked as lost.|
|`-probe-interval-ms`|`30` ms _(active by default)_|Base delay in milliseconds between Stage 1 probes to the same target.|Increase if aggressive ISP rate-limiters drop back-to-back UDP packets.|
|`-probe-jitter-pct`|`30`% _(active by default)_|Randomize probe pacing by `+/-` percentage (`0`–`90`).|Helpful against DPI/rate-limiters that flag uniform packet intervals.|
|`-max-loss`|`20`% _(active filter)_|Max Stage 1 handshake loss percentage.|Tighten (e.g., `0` or `5`) for real-time traffic; relax slightly on unstable links.|
|`-min-rtt-ms`|`0` ms _(unlimited min)_|Min Stage 1 handshake RTT in milliseconds.|Useful for filtering out spoofed/local transparent proxy responses that reply impossibly fast.|
|`-max-rtt-ms`|`1000` ms _(active filter)_|Max Stage 1 handshake RTT in milliseconds.|Lower (e.g., `250`) to cut off high-latency routes before Stage 2 tunnel tests.|
|`-max-jitter-ms`|`0` ms _(unlimited)_|Max Stage 1 handshake jitter in milliseconds (`0` = unlimited).|Set a cap (e.g., `30`–`50`) to prevent stutter even when average ping looks low.|
|`-top`|`5` _(active by default)_|Top Stage 1 candidates to pass to Stage 2.|Increase if several Stage 1 winners fail Stage 2 tunnel or colo checks.|
|`-max-ports-per-ip`|`2` _(active by default)_|Max ports per distinct IP selected before extra ports on same IP (`0` = unlimited).|Ensures endpoint diversity so one IP doesn't monopolize all Stage 2 slots.|

## 3. Stage 2 Tunnel, MTU, Soak, Pins & Geo (`stage2`)

Brings up `wg-quick` tunnel benchmarks against Stage 1 candidates to verify handshakes, Cloudflare edge colos, path MTU, optional paired rounds/finalist re-averaging, A/B soak delta, soak stability, and download/upload throughput. **Stage 2 tunnel benchmarking and download speed tests are on by default** unless skipped with `-no-speed`.

| Flag | Default | Description | When to Use |
| --- | --- | --- | --- |
| `-max-tunnel-tests` | `12` *(active by default)* | Max candidate `IP:PORT` pairs tested in Stage 2. | Lower (`3`–`5`) for faster runs; keep higher when hunting for rare unthrottled routes. |
| `-tunnel-retries` | `2` *(active by default)* | Retries for failed Stage 2 tunnel/curl checks. | Helpful on flaky connections where initial UDP handshakes occasionally drop. |
| `-pair-rounds` | `1` *(active by default)* | Paired Stage 2 benchmark rounds against the current/reference endpoint from `-c`. | Increase (e.g., `2`–`3`) to reduce Wi-Fi drift and time-of-day ISP shaping bias. |
| `-finalist-retests` | `0` *(disabled)* | Additional re-test rounds averaged for the top finalists before final ranking. | Set to `1` or `2` when close candidates need extra confirmation before final ranking. |
| `-allow-active-wg` | **Off** (`false`) | Allow Stage 2 benchmarking even when another WireGuard interface is active. | Use carefully if you already have a live WireGuard interface up and understand routing interactions. |
| `-no-speed` | **Off** (`false`) *(speed test is **On**)* | Skip download speed test in Stage 2. | Great for quick runs, metered connections, or cron checks where bandwidth shouldn't be burned. |
| `-dl-mb` | `25` MB *(active when speed test is on)* | Download test size in MB (`1 MB = 1,000,000 bytes`). | Increase on fast lines for steadier speed readings; decrease on slow/metered connections. |
| `-dl-timeout` | `12` s *(active when speed test is on)* | Download timeout in seconds. | Prevents stalled or heavily throttled endpoints from hanging the run. |
| `-upload` | **Off** (`false`) | Run opt-in upload throughput test in Stage 2. | Enable when verifying symmetric/uplink performance before applying a profile. |
| `-ul-mb` | `10` MB *(active when `-upload` is on)* | Upload test size in MB (`1 MB = 1,000,000 bytes`). | Adjust down on metered links or up for steadier upload averages. |
| `-ul-timeout` | `12` s *(active when `-upload` is on)* | Upload timeout in seconds. | Caps upload probe duration on throttled or asymmetric connections. |
| `-upload-url` | `"[https://speed.cloudflare.com/__up](https://speed.cloudflare.com/__up)"` | Upload test endpoint URL. | Override only if testing against a custom or mirror upload sink. |
| `-loaded-ping` | **Off** (`false`) | Sample additional ping latency for P50/P95 and adjacent jitter in Stage 2. | Use for latency-sensitive workloads (gaming, VoIP, SSH) to catch bufferbloat. |
| `-soak-sec` | `0` s *(disabled)* | Post-handshake soak duration in seconds. When `> 0`, also re-checks the reference endpoint and populates `ab_delta`. | Set (e.g., `10`–`30`) to catch mid-session stalls or drops (`none`, `handshake`, `auth_or_trace`, `mid_soak_stall`, `throughput_drop`) and separate congestion from per-IP throttling. |
| `-soak-interval-ms` | `2000` ms | Soak liveness and transfer poll interval in milliseconds. | Lower for tighter stall detection during short soaks; raise to reduce polling overhead. |
| `-allow-degraded` | **Off** (`false`) | Allow soak-stalled or degraded candidates to rank ahead of clean passes. | Only use for debugging when no endpoint passes soak cleanly. |
| `-sort-by` | `"speed"` *(active by default)* | Rank Stage 2 results by `speed`, `latency`, `upload`, `p95`, or `jitter`. | Switch to `latency`, `p95`, or `jitter` for responsiveness; `upload` for uplink-heavy tasks. |
| `-mtus` | Empty (**Off**) | Optional comma-separated MTUs (e.g., `1280,1420`). | Use when large packets stall or TLS handshakes hang due to path MTU blackholes. |
| `-mtu-probe` | **Off** (`false`) | Probe path MTU before Stage 2 tunnel tests. | Automatically discovers a working path MTU without manual trial and error. |
| `-allow-colo` | Empty (**Off** — all colos allowed) | Comma-separated allowed colo codes. | Lock traffic to specific edge locations with clean peering to your ISP. |
| `-deny-colo` | Empty (**Off** — no colos blocked) | Comma-separated denied colo codes. | Exclude overloaded or poorly routed colos that pass ping checks but crawl under load. |
| `-geo-filter` | Empty (**Off**) | Comma-separated allowed country/loc or colo codes (e.g., `PK`). | Keep routing within preferred countries/regions when anycast sends traffic elsewhere (best-effort). |
| `-no-pin` | **Off** (`false`) | Skip pinned network profile sanity fast-path check. | Use when forcing a full re-evaluation on a previously pinned network. |
| `-pin-ttl` | `72` h | Network pin TTL in hours. | Lower on volatile networks or raise for stable home/ISP fingerprints. |
| `-pin-asn` | **Off** (`false`) | Include best-effort cached trace IP/ASN lookup in network fingerprint. | Experimental/unverified against dedicated ASN APIs; enable only if your network fingerprint needs ASN hints. |

## 4. Output, History & Apply (`apply`)

Controls stdout formatting, CSV/JSON/JSONL history paths, and whether `wtune` writes the winning endpoint to your config and reloads NetworkManager. **History/output defaults are active**, while `-apply` is **Off** (`false`) by default so your config and NetworkManager profile aren't modified unless explicitly requested.

|Flag|Default|Description|When to Use|
|---|---|---|---|
|`-format`|`"table"`|Stdout result format: `table`, `json`, or `csv`.|Use `json` or `csv` for scripting, CI logs, or piping into `jq`.|
|`-csv`|Auto-detected via `paths.go` _(active by default)_|Output CSV path.|Point to a custom path or inspect results for spreadsheets and quick CLI parsing.|
|`-history-json`|Auto-detected via `paths.go` _(active by default)_|Legacy/rolling JSON run history path (retains last 200 runs).|Useful for backwards-compatible dashboards tracking runs over time.|
|`-history-file`|`<state_dir>/warp-tuner/history.jsonl`|Append-only JSONL run history path.|Preferred for structured log ingestion and append-safe auditing.|
|`-history-max-lines`|`1000`|Max JSONL lines retained during rotation (`0` = unlimited).|Lower to cap disk usage or set `0` to keep full history.|
|`-apply`|**Off** (`false`)|Backup (timestamped `.bak.<UTC>`), update `Endpoint`/`MTU`, and reload NetworkManager profile if safe.|Run with `sudo` once you're ready to update your config and reload the profile.|
|`-nm-name`|`"Warp"` _(used when `-apply` runs)_|NetworkManager connection name (always protected by teardown guards).|Change if your NetworkManager WireGuard profile uses a name other than `Warp`.|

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

### Soak + Loaded Latency Check Before Applying

```
sudo ./wtune -loaded-ping -soak-sec 10 -upload -sort-by p95 -format json
```

### Fast Check Without Burning Bandwidth

```
./wtune -no-speed -max-tunnel-tests 3 -sort-by latency
```

### Preflight Diagnostics

```
./wtune doctor -format json
```

### Update a Specific Config and NetworkManager Profile

```
sudo ./wtune -c ~/Wireguard/wgcf-profile.conf -nm-name Warp -apply
```
