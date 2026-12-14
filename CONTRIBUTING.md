# How to Contribute to `wtune` (`Warp-Tuner`)

I'm really glad you're reading this! `wtune` is built to make finding, benchmarking, and applying fast Cloudflare WARP WireGuard endpoints on Linux fast, transparent, and painless—and community contributions make it better for everyone.

Whether you want to report a weird routing edge case, tighten up Stage 1/Stage 2 probing, add unit tests, or improve the docs, we want you working on things you're excited about.

## Initial Resources

- [**Issue Tracker**](https://github.com/LuminousCrystal/Warp-Tuner/issues "null") - Report bugs, check known issues, or discuss larger ideas before writing code.
    
- [**Pull Requests**](https://github.com/LuminousCrystal/Warp-Tuner/pulls "null") - Submit patches, improvements, and documentation updates.
    
- [**CLI Flag Reference (`FLAGS.md`)**](FLAGS.md "null") & [**User Guide (`README.md`)**](README.md "null") - How `wtune` is currently documented for users.
    
- [**Repository & Source Code**](https://github.com/LuminousCrystal/Warp-Tuner "null")
    
## How Can You Help?

### Did you find a bug?

- **Do not open a public GitHub issue if the bug exposes private keys, credentials, or a security vulnerability.** Report it privately to the maintainer first.
    
- **Check existing issues** under [Issues](https://github.com/LuminousCrystal/Warp-Tuner/issues "null") to make sure it hasn't already been reported.
    
- **Open a new issue** with a clear title and include:
    
    - Your Linux distribution, kernel/WireGuard setup (`wg-quick`, NetworkManager, etc.), and Go version (`go version`).
        
    - The exact `wtune` command and flags you ran (**redact any private keys or sensitive IPs**).
        
    - The full terminal output (and relevant rows from `-csv` or `-history-json`, if applicable).
        

### Did you write a patch that fixes a bug?

- Open a [Pull Request](https://github.com/LuminousCrystal/Warp-Tuner/pulls "null") against `main`.
    
- Describe **what broke**, **why it happened**, and **how you verified the fix** (e.g., Stage 1 only vs. full `sudo` Stage 2 + NetworkManager testing). Reference any related issue number.
    

### Did you only fix whitespace or make a purely cosmetic change?

- Formatting with `gofmt` is expected as part of real changes, but standalone cosmetic/whitespace-only PRs that don't improve stability, functionality, readability, or test coverage will generally be closed to keep git history clean.
    

### Do you want to add a new feature or change CLI behavior?

- For big changes (new probing protocols, major flag changes, or new system integrations), open an issue first to discuss the design before spending hours coding.
    
- If you add, rename, or remove any flag in `main.go`, make sure you also update `help.go`, `FLAGS.md`, and `README.md` in the same PR.
    

### Do you want to improve documentation?

- Clearer examples, distro-specific setup notes (`wgcf`, `wireguard-tools`, `nmcli`), and troubleshooting tips in `README.md` or `FLAGS.md` are always appreciated.
    

## Codebase Map

All Go files currently live in the root `main` package:

- `main.go` - CLI flags, WGCF config auto-discovery/import, candidate selection, ranking, CSV/history output, and `--apply` / NetworkManager reload logic.
    
- `targets.go` - Default WARP IPv4/IPv6 CIDRs, DNS resolution, port parsing, and IP/port sampling.
    
- `probe.go` - Stage 1 user-space WireGuard handshake probing (RTT, loss, jitter).
    
- `stage1_cache.go` - 15-minute Stage 1 scan cache (`~/.cache/warp-tuner/stage1.json`).
    
- `tunnel.go` - Stage 2 temporary WireGuard tunnel lifecycle, path MTU probing, `/cdn-cgi/trace` colo/country checks, and download speed tests.
    
- `progress.go` - Terminal progress output helpers.
    
- `help.go` - CLI usage and topic-based help output.
    

## Local Setup & Testing

### Prerequisites

- **Go 1.21+**
    
- **Linux runtime tools** (required only when testing Stage 2 tunnels or `--apply`):
    
    - `wg-quick` (`wireguard-tools`)
        
    - `ip` (`iproute2`)
        
    - `curl`
        
    - `ping` (`iputils`)
        
    - `nmcli` (`networkmanager`, optional, for `-nm-name`)
        

### Build & Run Locally

```
git clone https://github.com/LuminousCrystal/Warp-Tuner.git
cd Warp-Tuner
go build -o wtune .
```

## Coding Conventions

Consider the people who will read your code next and keep the ride smooth:

- **Format with `gofmt`:** Always run `gofmt -w .` before committing.
    
- **Keep commits atomic:** One logical change or feature per commit.
    
- **Protect user systems & secrets:**
    
    - Never leave temporary WireGuard interfaces or routes behind on error, timeout, or `SIGINT`/`SIGTERM`.
        
    - Preserve `.bak` backups and `0600` permissions whenever writing WireGuard config files.
        
    - Never hardcode usernames or paths—resolve user/home paths dynamically (`os.UserHomeDir()`, `SUDO_USER`, XDG directories).
        
- **Write clear commit messages:** One-line summaries work for tiny fixes, while larger changes should include a short body explaining _what_ changed and _why_:
    

```
git commit -m "feat: add country and node filtering in Stage 2

Filter Stage 2 candidates using /cdn-cgi/trace colo and loc fields
before ranking and applying the winning endpoint."
```

## Submitting Changes

1. Fork the repository and create a branch from `main` (e.g., `fix/tunnel-cleanup` or `feat/country-filter`).
    
2. Make your changes, format with `gofmt -w .`, and verify `go build ./...`, `go vet ./...`, and `go test ./...`.
    
3. Open a [GitHub Pull Request](https://github.com/LuminousCrystal/Warp-Tuner/pulls "null") with a clear summary of your changes and how you tested them.
    

Thanks for helping make `wtune` better!
