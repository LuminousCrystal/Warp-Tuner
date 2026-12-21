package main

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

)

type RunRecord struct {
	Timestamp string         `json:"timestamp"`
	SortBy    string         `json:"sort_by"`
	Winner    TunnelResult   `json:"winner"`
	Results   []TunnelResult `json:"results"`
}

func defaultWarpAccountPath() string {
	dirs := resolveUserDirs()
	if dirs.Config != "" {
		return filepath.Join(dirs.Config, "account.json")
	}
	return "/tmp/warp-tuner-account.json"
}

func detectIPv6Available() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip != nil && ip.To4() == nil && ip.IsGlobalUnicast() && !ip.IsPrivate() {
				return true
			}
		}
	}
	return false
}

func resolveIPv6Mode(mode string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "auto":
		return detectIPv6Available(), nil
	case "true", "1", "yes", "on":
		return true, nil
	case "false", "0", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("invalid -ipv6 value %q (use auto, true, or false)", mode)
	}
}

func parseWGConfig(path string) (privKey, pubKey, endpoint string, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", "", "", err
	}
	section := ""
	for _, line := range strings.Split(string(raw), "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, ";") {
			continue
		}
		if strings.HasPrefix(trim, "[") && strings.HasSuffix(trim, "]") {
			section = strings.TrimSpace(trim[1 : len(trim)-1])
			continue
		}
		kv := strings.SplitN(trim, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.TrimSpace(kv[0])
		v := strings.TrimSpace(kv[1])
		switch section {
		case "Interface":
			if k == "PrivateKey" {
				privKey = v
			}
		case "Peer":
			if k == "PublicKey" {
				pubKey = v
			} else if k == "Endpoint" {
				endpoint = v
			}
		}
	}
	if privKey == "" || pubKey == "" {
		return "", "", "", fmt.Errorf("missing PrivateKey or PublicKey in %s", path)
	}
	return privKey, pubKey, endpoint, nil
}

func selectDiverseCandidates(items []ProbeResult, maxCount, maxPortsPerIP int) []ProbeResult {
	if maxCount <= 0 || len(items) == 0 {
		return nil
	}
	if maxPortsPerIP <= 0 {
		if len(items) < maxCount {
			return items
		}
		return items[:maxCount]
	}

	perIP := map[string]int{}
	used := make([]bool, len(items))
	selected := make([]ProbeResult, 0, maxCount)

	for i, item := range items {
		if len(selected) >= maxCount {
			break
		}
		if perIP[item.IP] < maxPortsPerIP {
			perIP[item.IP]++
			used[i] = true
			selected = append(selected, item)
		}
	}

	for i, item := range items {
		if len(selected) >= maxCount {
			break
		}
		if !used[i] {
			used[i] = true
			selected = append(selected, item)
		}
	}
	return selected
}

func checkRequiredBinaries(needStage2, needNM bool) error {
	var base []string
	if needStage2 {
		base = []string{"wg-quick", "ip", "curl", "ping"}
	}
	if needNM {
		base = append(base, "nmcli")
	}
	var missing []string
	for _, bin := range base {
		if _, err := exec.LookPath(bin); err != nil {
			missing = append(missing, bin)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required binary/binaries in PATH: %s", strings.Join(missing, ", "))
	}
	return nil
}

func writeCSV(csvPath string, results []TunnelResult) error {
	if err := os.MkdirAll(filepath.Dir(csvPath), 0755); err != nil {
		return err
	}
	f, err := os.Create(csvPath)
	if err != nil {
		return err
	}
	defer f.Close()

	w := csv.NewWriter(f)
	if err := w.Write([]string{
		"endpoint", "mtu", "dl_mbps", "tunnel_ping_ms", "tunnel_loss_pct",
		"handshake_rtt_ms", "probe_loss_pct", "warp_status", "colo", "loc", "stream_ok",
	}); err != nil {
		return err
	}
	for _, r := range results {
		if err := w.Write([]string{
			r.Endpoint, r.MTU,
			fmt.Sprintf("%.2f", r.DlMbps),
			fmt.Sprintf("%.2f", r.TunnelPingMs),
			fmt.Sprintf("%.1f", r.TunnelLossPct),
			fmt.Sprintf("%.2f", r.HandshakeRTT),
			fmt.Sprintf("%.1f", r.ProbeLossPct),
			r.WarpStatus, r.Colo, r.Loc, strconv.FormatBool(r.StreamOK),
		}); err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}

func appendRunHistory(historyPath, sortBy string, results []TunnelResult) error {
	if strings.TrimSpace(historyPath) == "" || len(results) == 0 {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(historyPath), 0755); err != nil {
		return err
	}

	var history []RunRecord
	if existing, err := os.ReadFile(historyPath); err == nil && len(strings.TrimSpace(string(existing))) > 0 {
		if uErr := json.Unmarshal(existing, &history); uErr != nil {
			corruptPath := historyPath + ".corrupt"
			_ = os.WriteFile(corruptPath, existing, 0600)
			fmt.Fprintf(os.Stderr, "[!] Existing history file was malformed; backed up to %s\n", corruptPath)
			history = nil
		}
	}

	history = append(history, RunRecord{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		SortBy:    sortBy,
		Winner:    results[0],
		Results:   results,
	})

	if len(history) > 200 {
		history = history[len(history)-200:]
	}

	encoded, err := json.MarshalIndent(history, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(historyPath, encoded, 0600)
}

func applyWinner(confPath string, winner TunnelResult, setMTU bool, nmConn string) bool {
	rawBytes, err := os.ReadFile(confPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Failed reading %s: %v\n", confPath, err)
		return false
	}

	stamp := time.Now().UTC().Format("20060102T150405Z")
	bakPath := fmt.Sprintf("%s.bak.%s", confPath, stamp)
	if _, statErr := os.Stat(bakPath); statErr == nil {
		bakPath = fmt.Sprintf("%s.bak.%s.%d", confPath, stamp, os.Getpid())
	}
	if err := os.WriteFile(bakPath, rawBytes, 0600); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Aborting apply: failed writing backup %s: %v\n", bakPath, err)
		return false
	}

	reEP := regexp.MustCompile(`(?m)^\s*Endpoint\s*=.*$`)
	updated := reEP.ReplaceAllString(string(rawBytes), "Endpoint = "+winner.Endpoint)
	if setMTU {
		if strings.EqualFold(strings.TrimSpace(winner.MTU), "auto") || strings.TrimSpace(winner.MTU) == "" {
			reMTU := regexp.MustCompile(`(?m)^\s*MTU\s*=.*\r?\n?`)
			updated = reMTU.ReplaceAllString(updated, "")
		} else if mVal, err := strconv.Atoi(winner.MTU); err == nil && mVal >= 576 && mVal <= 1500 {
			reMTU := regexp.MustCompile(`(?m)^\s*MTU\s*=.*$`)
			if reMTU.MatchString(updated) {
				updated = reMTU.ReplaceAllString(updated, fmt.Sprintf("MTU = %d", mVal))
			} else {
				reSec := regexp.MustCompile(`(?m)^(\[Interface\].*)$`)
				updated = reSec.ReplaceAllString(updated, fmt.Sprintf("${1}\nMTU = %d", mVal))
			}
		} else {
			fmt.Fprintf(os.Stderr, "[!] Skipping MTU update: invalid MTU %q\n", winner.MTU)
		}
	}
	if err := os.WriteFile(confPath, []byte(updated), 0600); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Failed writing %s: %v\n", confPath, err)
		return false
	}
	fmt.Fprintf(os.Stderr, "[+] Updated %s -> Endpoint = %s (backup: %s)\n", confPath, winner.Endpoint, bakPath)

	if nmConn != "" && nmConn != "warp" {
		if _, code := runCmd(5*time.Second, "nmcli", "connection", "show", nmConn); code == 0 {
			activeOut, _ := runCmd(5*time.Second, "nmcli", "-t", "-f", "NAME", "connection", "show", "--active")
			wasActive := false
			for _, line := range strings.Split(activeOut, "\n") {
				if strings.TrimSpace(line) == nmConn {
					wasActive = true
					break
				}
			}
			if wasActive {
				_, _ = runCmd(10*time.Second, "nmcli", "connection", "down", nmConn)
			}
			if _, relCode := runCmd(10*time.Second, "nmcli", "connection", "reload"); relCode == 0 {
				if wasActive {
					_, _ = runCmd(15*time.Second, "nmcli", "connection", "up", nmConn)
				}
				fmt.Fprintf(os.Stderr, "[+] Reloaded existing NetworkManager profile '%s'\n", nmConn)
			}
		} else {
			stem := strings.TrimSuffix(filepath.Base(confPath), filepath.Ext(confPath))
			if stem == nmConn {
				fmt.Fprintf(os.Stderr, "[!] Skipping nmcli import: profile name '%s' collides with config filename stem\n", nmConn)
				return false
			}
			if _, existingCode := runCmd(5*time.Second, "nmcli", "connection", "show", stem); existingCode == 0 {
				fmt.Fprintf(os.Stderr, "[!] Skipping nmcli import: existing profile '%s' collides with config stem\n", stem)
				return false
			}
			if _, impCode := runCmd(10*time.Second, "nmcli", "connection", "import", "type", "wireguard", "file", confPath); impCode == 0 {
				_, _ = runCmd(10*time.Second, "nmcli", "connection", "modify", stem, "connection.id", nmConn)
				fmt.Fprintf(os.Stderr, "[+] Imported new NetworkManager profile '%s'\n", nmConn)
			}
		}
	}
	return true
}

func parseCSVSet(raw string, upper bool) map[string]bool {
	set := map[string]bool{}
	for _, p := range strings.Split(raw, ",") {
		t := strings.TrimSpace(p)
		if t == "" {
			continue
		}
		if upper {
			t = strings.ToUpper(t)
		}
		set[t] = true
	}
	return set
}

func parseMTUList(raw string) []int {
	var out []int
	for _, tok := range strings.Split(raw, ",") {
		if v, err := strconv.Atoi(strings.TrimSpace(tok)); err == nil && v >= 576 && v <= 1500 {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] > out[j] })
	return out
}

func parseEndpointCandidate(ep string) (ProbeResult, bool) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(ep))
	if err != nil {
		return ProbeResult{}, false
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return ProbeResult{}, false
	}
	return ProbeResult{IP: host, Port: p}, true
}

func rankTunnelResults(results []TunnelResult, sortBy string, allowDegraded bool) {
	sort.Slice(results, func(i, j int) bool {
		cleanI := results[i].StreamOK && results[i].SoakOK && !results[i].StallDetected
		cleanJ := results[j].StreamOK && results[j].SoakOK && !results[j].StallDetected
		if !allowDegraded && cleanI != cleanJ {
			return cleanI
		}
		if results[i].StreamOK != results[j].StreamOK {
			return results[i].StreamOK
		}
		switch sortBy {
		case "latency":
			if results[i].TunnelLossPct != results[j].TunnelLossPct {
				return results[i].TunnelLossPct < results[j].TunnelLossPct
			}
			if results[i].TunnelPingMs != results[j].TunnelPingMs {
				return results[i].TunnelPingMs < results[j].TunnelPingMs
			}
			return results[i].DlMbps > results[j].DlMbps
		case "upload":
			if results[i].UploadMbps != results[j].UploadMbps {
				return results[i].UploadMbps > results[j].UploadMbps
			}
			return results[i].TunnelPingMs < results[j].TunnelPingMs
		case "p95":
			if results[i].PingP95Ms != results[j].PingP95Ms {
				return results[i].PingP95Ms < results[j].PingP95Ms
			}
			return results[i].TunnelLossPct < results[j].TunnelLossPct
		case "jitter":
			if results[i].LoadedJitter != results[j].LoadedJitter {
				return results[i].LoadedJitter < results[j].LoadedJitter
			}
			return results[i].TunnelPingMs < results[j].TunnelPingMs
		default:
			if results[i].DlMbps != results[j].DlMbps {
				return results[i].DlMbps > results[j].DlMbps
			}
			if results[i].TunnelLossPct != results[j].TunnelLossPct {
				return results[i].TunnelLossPct < results[j].TunnelLossPct
			}
			return results[i].TunnelPingMs < results[j].TunnelPingMs
		}
	})
}

func buildReserveList(results []TunnelResult, primaryEndpoint string, maxReserves int) []ReserveEndpoint {
	if maxReserves <= 0 || len(results) == 0 {
		return nil
	}
	now := time.Now().UTC()
	var reserves []ReserveEndpoint
	for _, r := range results {
		if r.Endpoint == "" || r.Endpoint == primaryEndpoint {
			continue
		}
		if !r.StreamOK || !r.SoakOK || r.StallDetected {
			continue
		}
		port := 0
		if _, pStr, err := net.SplitHostPort(r.Endpoint); err == nil {
			port, _ = strconv.Atoi(pStr)
		}
		reserves = append(reserves, ReserveEndpoint{
			Endpoint:  r.Endpoint,
			Port:      port,
			MTU:       r.MTU,
			Colo:      r.Colo,
			UpdatedAt: now,
		})
		if len(reserves) >= maxReserves {
			break
		}
	}
	return reserves
}

func findConfInDir(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	preferred := []string{"wgcf-profile.conf", "conf", "wg0.conf"}
	for _, name := range preferred {
		p := filepath.Join(dir, name)
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if strings.HasSuffix(strings.ToLower(e.Name()), ".conf") {
			return filepath.Join(dir, e.Name())
		}
	}
	return ""
}

func importWGCFDir(targetConf string) (string, error) {
	reader := bufio.NewReader(os.Stdin)
	fmt.Fprintf(os.Stderr, "\nNo wgcf .conf found at %s.\n", targetConf)
	fmt.Fprint(os.Stderr, "Enter a WGCF directory or .conf path to import (or press Enter to cancel): ")
	input, err := reader.ReadString('\n')
	if err != nil {
		return "", err
	}
	input = strings.TrimSpace(input)
	if input == "" || strings.EqualFold(input, "n") || strings.EqualFold(input, "no") {
		return "", fmt.Errorf("import skipped")
	}

	if strings.HasPrefix(input, "~/") {
		dirs := resolveUserDirs()
		input = filepath.Join(dirs.Home, input[2:])
	}
	clean := filepath.Clean(input)

	info, err := os.Stat(clean)
	if err != nil {
		return "", fmt.Errorf("path not found: %w", err)
	}

	var srcConf string
	if !info.IsDir() {
		srcConf = clean
	} else {
		srcConf = findConfInDir(clean)
		if srcConf == "" {
			wgcfBin, lookErr := exec.LookPath("wgcf")
			if lookErr != nil {
				return "", fmt.Errorf("no .conf found in %s and 'wgcf' is not in PATH", clean)
			}
			accountFile := filepath.Join(clean, "wgcf-account.toml")
			if _, statErr := os.Stat(accountFile); os.IsNotExist(statErr) {
				fmt.Fprintf(os.Stderr, "No wgcf-account.toml in %s. Register a new WARP account via wgcf? [y/N]: ", clean)
				ans, _ := reader.ReadString('\n')
				ans = strings.TrimSpace(ans)
				if strings.EqualFold(ans, "y") || strings.EqualFold(ans, "yes") {
					cmd := exec.Command(wgcfBin, "register", "--accept-tos")
					cmd.Dir = clean
					cmd.Stdout = os.Stderr
					cmd.Stderr = os.Stderr
					cmd.Stdin = os.Stdin
					if err := cmd.Run(); err != nil {
						return "", fmt.Errorf("wgcf register failed: %w", err)
					}
				} else {
					return "", fmt.Errorf("no .conf or wgcf-account.toml in %s", clean)
				}
			}

			fmt.Fprintf(os.Stderr, "Generating WireGuard profile in %s using wgcf...\n", clean)
			genCmd := exec.Command(wgcfBin, "generate")
			genCmd.Dir = clean
			genCmd.Stdout = os.Stderr
			genCmd.Stderr = os.Stderr
			if err := genCmd.Run(); err != nil {
				return "", fmt.Errorf("wgcf generate failed: %w", err)
			}
			srcConf = findConfInDir(clean)
			if srcConf == "" {
				return "", fmt.Errorf("wgcf generate finished but no .conf file was created in %s", clean)
			}
		}
	}

	raw, err := os.ReadFile(srcConf)
	if err != nil {
		return "", fmt.Errorf("failed reading %s: %w", srcConf, err)
	}

	if filepath.Clean(srcConf) != filepath.Clean(targetConf) {
		if err := os.MkdirAll(filepath.Dir(targetConf), 0755); err != nil {
			return "", fmt.Errorf("failed creating target dir: %w", err)
		}
		if err := os.WriteFile(targetConf, raw, 0600); err != nil {
			return "", fmt.Errorf("failed writing %s: %w", targetConf, err)
		}
		fmt.Fprintf(os.Stderr, "[+] Imported %s -> %s\n", srcConf, targetConf)
	}
	return targetConf, nil
}

func runRegisterSubcommand(args []string) int {
	fs := flag.NewFlagSet("register", flag.ExitOnError)
	acctFile := fs.String("account-file", defaultWarpAccountPath(), "Path to WARP account JSON")
	licenseKey := fs.String("license", "", "Optional WARP+ license key to apply after registration")
	force := fs.Bool("force", false, "Overwrite an existing account file")
	asJSON := fs.Bool("json", false, "Print non-secret summary as JSON")
	_ = fs.Parse(args)

	if !*force {
		if existing, err := LoadAccount(*acctFile); err == nil && existing.ID != "" {
			if *asJSON {
				_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
					"status":       "reused",
					"account_file": *acctFile,
					"account_id":   existing.ID,
				})
			} else {
				fmt.Fprintf(os.Stderr, "[+] Reusing existing WARP account %s (%s)\n", existing.ID, *acctFile)
			}
			return 0
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	client := NewClient("", nil)
	acct, err := client.Register(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}

	if strings.TrimSpace(*licenseKey) != "" {
		updated, licErr := client.UpdateLicense(ctx, acct, *licenseKey)
		if licErr != nil {
			msg := RedactSecrets(licErr.Error(), *licenseKey, acct.AccessToken, acct.LicenseKey, acct.Interface.PrivateKey)
			fmt.Fprintf(os.Stderr, "Error: %s\n", msg)
			return 1
		}
		acct = updated
	}

	if err := SaveAccountAtomic(*acctFile, acct); err != nil {
		msg := RedactSecrets(err.Error(), acct.AccessToken, acct.LicenseKey, acct.Interface.PrivateKey)
		fmt.Fprintf(os.Stderr, "Error: %s\n", msg)
		return 1
	}

	if *asJSON {
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
			"status":       "registered",
			"account_file": *acctFile,
			"account_id":   acct.ID,
			"type":         acct.Type,
		})
	} else {
		fmt.Fprintf(os.Stderr, "[+] Registered WARP account %s -> %s\n", acct.ID, *acctFile)
	}
	return 0
}

func runGenerateSubcommand(args []string) int {
	fs := flag.NewFlagSet("generate", flag.ExitOnError)
	outputPath := fs.String("output", defaultWGConfigPath(), "Output WireGuard .conf path")
	fs.StringVar(outputPath, "o", defaultWGConfigPath(), "Output WireGuard .conf path")
	acctFile := fs.String("account-file", defaultWarpAccountPath(), "Path to WARP account JSON")
	endpoint := fs.String("endpoint", DefaultEndpoint, "WireGuard Peer Endpoint (host:port)")
	dnsRaw := fs.String("dns", strings.Join(DefaultDNS, ","), "Comma-separated DNS servers")
	mtu := fs.Int("mtu", DefaultMTU, "WireGuard Interface MTU")
	stripIPv6 := fs.Bool("strip-ipv6", false, "Remove IPv6 from Address, AllowedIPs, and DNS")
	force := fs.Bool("force", false, "Overwrite existing output .conf")
	asJSON := fs.Bool("json", false, "Print non-secret summary as JSON")
	_ = fs.Parse(args)

	acct, err := LoadAccount(*acctFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading account %s: %v\n", *acctFile, err)
		return 1
	}

	var dns []string
	for _, tok := range strings.Split(*dnsRaw, ",") {
		if t := strings.TrimSpace(tok); t != "" {
			dns = append(dns, t)
		}
	}

	outPath, err := GenerateConfigFile(acct, GenerateOptions{
		OutputPath: *outputPath,
		Endpoint:   *endpoint,
		DNS:        dns,
		MTU:        *mtu,
		StripIPv6:  *stripIPv6,
		Force:      *force,
	})
	if err != nil {
		msg := RedactSecrets(err.Error(), acct.AccessToken, acct.LicenseKey, acct.Interface.PrivateKey)
		fmt.Fprintf(os.Stderr, "Error: %s\n", msg)
		if errors.Is(err, ErrConfigExists) {
			return 2
		}
		return 1
	}

	if *asJSON {
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
			"status":     "generated",
			"output":     outPath,
			"account_id": acct.ID,
			"mtu":        *mtu,
			"strip_ipv6": *stripIPv6,
		})
	} else {
		fmt.Fprintf(os.Stderr, "[+] Generated WireGuard config -> %s\n", outPath)
	}
	return 0
}

func runDoctorSubcommand(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	defaultConf := defaultWGConfigPath()
	confFile := fs.String("c", defaultConf, "Path to wgcf .conf")
	ipv6Mode := fs.String("ipv6", "auto", "Include IPv6 WARP addresses/CIDRs: auto, true, or false")
	nmName := fs.String("nm-name", "Warp", "NetworkManager connection name")
	format := fs.String("format", "table", "Output format: table or json")
	_ = fs.Parse(args)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	report := RunDoctor(ctx, SystemDoctorRunner{}, *confFile, *ipv6Mode, *nmName)
	if err := RenderDoctorReport(report, *format, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	if !report.OK {
		return 1
	}
	return 0
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "register":
			os.Exit(runRegisterSubcommand(os.Args[2:]))
		case "generate":
			os.Exit(runGenerateSubcommand(os.Args[2:]))
		case "doctor":
			os.Exit(runDoctorSubcommand(os.Args[2:]))
		}
	}

	rescan := flag.Bool("rescan", false, "force a fresh Stage 1 scan instead of reusing cached Stage 1 results")
	defaultPortStr := "8854,4500,500,1701,2371,4233,2408,53,443"
	confFile := flag.String("c", defaultWGConfigPath(), "Path to wgcf .conf (auto-detected if omitted)")
	ipFile := flag.String("ip-file", "", "Optional file containing IPs or CIDRs (one per line)")
	ipv6Mode := flag.String("ipv6", "auto", "Include IPv6 WARP addresses/CIDRs: auto, true, or false")
	ipCount := flag.Int("n", 150, "Number of WARP anycast IPs to sample")
	portsRaw := flag.String("p", defaultPortStr, "Comma-separated UDP ports")
	portRange := flag.String("port-range", "", "Optional START-END UDP port range (e.g. 8850-8860)")
	endpointsRaw := flag.String("endpoints", "", "Comma-separated IP or IP:PORT list")
	discoverPorts := flag.Bool("discover-ports", false, "Discover working ports via Stage 2 wg-quick tunnels")
	maxTunnelTests := flag.Int("max-tunnel-tests", 12, "Max candidate IP:PORT pairs tested in Stage 2")
	maxPortsPerIP := flag.Int("max-ports-per-ip", 2, "Max ports per distinct IP selected before extra ports on same IP (0 = unlimited)")
	tunnelRetries := flag.Int("tunnel-retries", 2, "Retries for failed Stage 2 tunnel/curl checks")
	pairRounds := flag.Int("pair-rounds", 1, "Paired benchmark rounds against current/reference endpoint in Stage 2")
	finalistRetests := flag.Int("finalist-retests", 0, "Additional re-test rounds averaged for top finalists before final ranking")
	allowActiveWG := flag.Bool("allow-active-wg", false, "Allow Stage 2 benchmarking even when another WireGuard interface is active")
	concurrency := flag.Int("concurrency", 150, "Concurrent UDP probes in Stage 1")
	attempts := flag.Int("attempts", 5, "Handshake probes per IP:PORT in Stage 1")
	probeTimeoutMs := flag.Int("probe-timeout-ms", 1200, "Stage 1 handshake reply timeout in ms")
	probeIntervalMs := flag.Int("probe-interval-ms", 30, "Base delay in ms between Stage 1 probes to the same target")
	probeJitterPct := flag.Int("probe-jitter-pct", 30, "Randomize probe pacing by +/- percentage (0-90)")
	maxLoss := flag.Float64("max-loss", 20.0, "Max Stage 1 handshake loss %%")
	minRTTMs := flag.Float64("min-rtt-ms", 0.0, "Min Stage 1 handshake RTT in ms")
	maxRTTMs := flag.Float64("max-rtt-ms", 1000.0, "Max Stage 1 handshake RTT in ms")
	maxJitterMs := flag.Float64("max-jitter-ms", 0.0, "Max Stage 1 handshake jitter in ms (0 = unlimited)")
	topN := flag.Int("top", 5, "Top Stage 1 candidates to pass to Stage 2")
	noSpeed := flag.Bool("no-speed", false, "Skip speed test in Stage 2")
	dlMB := flag.Int("dl-mb", 25, "Download test size in MB (1 MB = 1,000,000 bytes)")
	dlTimeout := flag.Int("dl-timeout", 12, "Download timeout in seconds")
	upload := flag.Bool("upload", false, "Run opt-in upload throughput test in Stage 2")
	ulMB := flag.Int("ul-mb", 10, "Upload test size in MB (1 MB = 1,000,000 bytes)")
	ulTimeout := flag.Int("ul-timeout", 12, "Upload timeout in seconds")
	uploadURL := flag.String("upload-url", "https://speed.cloudflare.com/__up", "Upload test endpoint URL")
	loadedPing := flag.Bool("loaded-ping", false, "Sample additional loaded ping latency/jitter in Stage 2")
	soakSec := flag.Int("soak-sec", 0, "Post-handshake soak duration in seconds (0 = disabled)")
	soakIntervalMs := flag.Int("soak-interval-ms", 2000, "Soak liveness/transfer check interval in ms")
	allowDegraded := flag.Bool("allow-degraded", false, "Allow mid-session soak-stalled/degraded candidates to rank ahead of clean passes if needed")
	sortBy := flag.String("sort-by", "speed", "Rank Stage 2 results by 'speed', 'latency', 'upload', 'p95', or 'jitter'")
	mtusRaw := flag.String("mtus", "", "Optional comma-separated MTUs (e.g. 1280,1420)")
	mtuProbe := flag.Bool("mtu-probe", false, "Probe path MTU before Stage 2 tunnel tests")
	allowColoRaw := flag.String("allow-colo", "", "Comma-separated allowed colo codes")
	denyColoRaw := flag.String("deny-colo", "", "Comma-separated denied colo codes")
	geoFilterRaw := flag.String("geo-filter", "", "Comma-separated allowed country/loc or colo codes (e.g. PK)")
	noPin := flag.Bool("no-pin", false, "Disable pinned network profile fast-path check")
	pinTTLHours := flag.Int("pin-ttl", 72, "Network pin TTL in hours")
	pinASN := flag.Bool("pin-asn", false, "Include best-effort cached ASN lookup in network fingerprint")
	outputFormat := flag.String("format", "table", "Output format: table, json, or csv")
	csvPath := flag.String("csv", defaultOutputPath("warp_results.csv"), "Output CSV path")
	historyPath := flag.String("history-json", defaultOutputPath("warp_history.json"), "Persistent JSON history path across runs")
	historyJSONLPath := flag.String("history-file", defaultHistoryJSONLPath(), "Append-only JSONL run history path")
	historyMaxLines := flag.Int("history-max-lines", 1000, "Max JSONL lines retained during rotation (0 = unlimited)")
	apply := flag.Bool("apply", false, "Apply winner to config and reload NetworkManager profile")
	nmName := flag.String("nm-name", "Warp", "NetworkManager connection name")
	if len(os.Args) > 1 && (os.Args[1] == "help" || os.Args[1] == "--help" || os.Args[1] == "-help") {
		topic := ""
		if len(os.Args) > 2 {
			topic = os.Args[2]
		}
		printHelp(topic)
		return
	}
	flag.Usage = func() { printHelp("all") }
	flag.Parse()

	explicitConf := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "c" {
			explicitConf = true
		}
	})
	if !explicitConf {
		*confFile = defaultWGConfigPath()
	}

	if *concurrency <= 0 || *attempts <= 0 || *probeTimeoutMs <= 0 || *probeIntervalMs < 0 || *dlMB <= 0 || *dlTimeout <= 0 || *maxTunnelTests < 0 || *topN < 0 || *tunnelRetries < 0 || *pairRounds <= 0 || *finalistRetests < 0 || *historyMaxLines < 0 || *soakSec < 0 || *soakIntervalMs <= 0 || *ulMB < 0 || *ulTimeout < 0 || *pinTTLHours < 0 {
		fmt.Fprintln(os.Stderr, "Error: numeric flags must be within valid positive/non-negative bounds")
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	tm := NewTeardownManager()
	defer tm.Cleanup()

	enableIPv6, err := resolveIPv6Mode(*ipv6Mode)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		tm.Cleanup()
		os.Exit(1)
	}

	if os.Geteuid() == 0 {
		if err := checkRequiredBinaries(true, *apply && *nmName != ""); err != nil {
			fmt.Fprintf(os.Stderr, "Pre-flight check failed: %v\n", err)
			tm.Cleanup()
			os.Exit(1)
		}
	}

	privKey, pubKey, currentEP, err := parseWGConfig(*confFile)
	if err != nil && os.IsNotExist(err) {
		if importedPath, impErr := importWGCFDir(*confFile); impErr == nil {
			*confFile = importedPath
			privKey, pubKey, currentEP, err = parseWGConfig(*confFile)
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		tm.Cleanup()
		os.Exit(1)
	}
	ports, err := parsePorts(*portsRaw, *portRange)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		tm.Cleanup()
		os.Exit(1)
	}
	switch *sortBy {
	case "speed", "latency", "upload", "p95", "jitter":
	default:
		fmt.Fprintf(os.Stderr, "Invalid --sort-by %q (use 'speed', 'latency', 'upload', 'p95', or 'jitter')\n", *sortBy)
		tm.Cleanup()
		os.Exit(1)
	}

	fileIPs, err := loadIPsFromFile(*ipFile, enableIPv6)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading -ip-file %s: %v\n", *ipFile, err)
		tm.Cleanup()
		os.Exit(1)
	}

	cidrs := append([]string{}, defaultIPv4CIDRs...)
	if enableIPv6 {
		cidrs = append(cidrs, defaultIPv6CIDRs...)
	}

	resolved := resolveWarpHostIPs(warpHost, enableIPv6)
	pinned := append([]string{"162.159.192.1"}, resolved...)
	netCtx := DetectNetworkContext(ctx, *pinASN)
	pinsPath := defaultPinsPath()

	fmt.Fprintf(os.Stderr, "Current Endpoint : %s\n", currentEP)
	fmt.Fprintf(os.Stderr, "IPv6 Mode        : %s (enabled=%v)\n", *ipv6Mode, enableIPv6)
	fmt.Fprintf(os.Stderr, "Resolved %s: %s\n", warpHost, strings.Join(resolved, ", "))
	if netCtx.Fingerprint != "" {
		fmt.Fprintf(os.Stderr, "Network Profile  : %s (gw=%s)\n", netCtx.Fingerprint, netCtx.GatewayIP)
	}
	if len(fileIPs) > 0 {
		fmt.Fprintf(os.Stderr, "Loaded IP file   : %d IP(s) from %s\n", len(fileIPs), *ipFile)
	}

	allowColos := parseCSVSet(*allowColoRaw, true)
	denyColos := parseCSVSet(*denyColoRaw, true)
	geoFilter := parseCSVSet(*geoFilterRaw, true)
	runSpeed := !*noSpeed

	mtuProbeList := parseMTUList(*mtusRaw)
	if len(mtuProbeList) == 0 {
		mtuProbeList = []int{1420, 1380, 1280}
	}

	baseStage2Opts := Stage2Options{
		RunSpeed:       runSpeed,
		DLBytes:        int64(*dlMB) * 1_000_000,
		DLTimeoutSec:   *dlTimeout,
		Upload:         *upload,
		ULBytes:        int64(*ulMB) * 1_000_000,
		ULTimeoutSec:   *ulTimeout,
		UploadURL:      *uploadURL,
		LoadedPing:     *loadedPing,
		SoakSec:        *soakSec,
		SoakIntervalMs: *soakIntervalMs,
		AllowColos:     allowColos,
		DenyColos:      denyColos,
		GeoFilter:      geoFilter,
		Retries:        *tunnelRetries,
	}

	var results []TunnelResult
	usedPinFastPath := false

	if os.Geteuid() == 0 && !*noPin && *pinTTLHours > 0 {
		if pin, ok := GetValidPin(pinsPath, netCtx.Fingerprint, time.Duration(*pinTTLHours)*time.Hour); ok {
			if host, portStr, err := net.SplitHostPort(pin.Endpoint); err == nil {
				if p, pErr := strconv.Atoi(portStr); pErr == nil {
					tm.SweepOrphans(ctx, *nmName, "warp")
					cleanupStaleBenchInterface(ctx)
					activeWG, _ := runCmdCtx(ctx, 3*time.Second, "ip", "-o", "link", "show", "type", "wireguard")
					if strings.TrimSpace(activeWG) == "" || *allowActiveWG {
						baseBytes, rErr := os.ReadFile(*confFile)
						if rErr == nil {
							var mtuPtr *int
							if mVal, mErr := strconv.Atoi(pin.MTU); mErr == nil {
								mtuPtr = &mVal
							}
							pinOpts := baseStage2Opts
							pinOpts.MTU = mtuPtr
							pinOpts.Retries = 0
							fmt.Fprintf(os.Stderr, "[Pin Sanity] Checking pinned endpoint %s (%s)...\n", pin.Endpoint, pin.MTU)
							if res := benchmarkOnce(ctx, tm, string(baseBytes), ProbeResult{IP: host, Port: p}, pinOpts); res != nil && res.StreamOK && res.SoakOK {
								results = append(results, *res)
								usedPinFastPath = true
								fmt.Fprintf(os.Stderr, "[Pin Sanity] OK | colo=%s (%s) | ping=%.2f ms | speed=%.2f Mbps\n", res.Colo, res.Loc, res.TunnelPingMs, res.DlMbps)
							} else {
								fmt.Fprintln(os.Stderr, "[Pin Sanity] Failed or expired; falling back to full scan.")
							}
						}
					}
				}
			}
		}
	}

	if !usedPinFastPath {
		var candidates []ProbeResult
		if *discoverPorts {
			candidates = buildPortDiscoveryCandidates(*endpointsRaw, ports, pinned, cidrs, fileIPs, *ipCount, enableIPv6)
			fmt.Fprintf(os.Stderr, "Port Discovery   : %d IP:PORT pair(s) queued for Stage 2\n", len(candidates))
		} else {
			ips := sampleIPs(cidrs, fileIPs, *ipCount, pinned, enableIPv6)
			totalPairs := len(ips) * len(ports)
			fmt.Fprintf(os.Stderr, "Scanning         : %d IPs x %d ports = %d pairs\n", len(ips), len(ports), totalPairs)
			cacheKey := computeStage1CacheKey(enableIPv6, ports, *maxLoss, *minRTTMs, *maxRTTMs, *maxJitterMs, *ipFile)

			var winners []ProbeResult
			var anyReplies int
			var scanErr error
			if cached, cachedAt, ok := loadStage1Cache(cacheKey, 15*time.Minute); !*rescan && ok {
				winners = cached
				fmt.Fprintf(os.Stderr, "Stage 1 Cache    : reused %d candidate(s) from %s\n", len(cached), cachedAt.Format("15:04:05"))
			} else {
				winners, anyReplies, scanErr = runStage1Scan(
					ctx,
					ips,
					ports,
					privKey,
					pubKey,
					*concurrency,
					*attempts,
					time.Duration(*probeTimeoutMs)*time.Millisecond,
					time.Duration(*probeIntervalMs)*time.Millisecond,
					*probeJitterPct,
					*maxLoss,
					*minRTTMs,
					*maxRTTMs,
					*maxJitterMs,
					enableIPv6,
					nil,
				)
				if scanErr == nil && len(winners) > 0 {
					_ = saveStage1Cache(cacheKey, winners)
				}
			}
			if scanErr != nil && ctx.Err() == nil {
				fmt.Fprintf(os.Stderr, "Stage 1 error: %v\n", scanErr)
				tm.Cleanup()
				os.Exit(1)
			}
			if len(winners) == 0 {
				if anyReplies == 0 {
					fmt.Fprintln(os.Stderr, "\n[!] Zero Type 2 handshake replies received. Raw user-space WireGuard handshakes may be filtered or rate-limited on this path.")
					fmt.Fprintln(os.Stderr, "    Try: ./warp-tuner -endpoints 162.159.192.1 -discover-ports  (or lower -concurrency and raise -probe-interval-ms).")
				} else {
					fmt.Fprintln(os.Stderr, "\nNo responsive IP:PORT pairs met your loss/RTT/jitter filters in Stage 1.")
				}
				tm.Cleanup()
				os.Exit(1)
			}
			diverse := selectDiverseCandidates(winners, *topN, *maxPortsPerIP)
			for i, r := range diverse {
				fmt.Fprintf(os.Stderr, "  %d. %-22s | loss=%5.1f%% | rtt=%6.2f ms | jitter=%5.2f ms\n", i+1, r.Endpoint(), r.LossPct, r.AvgRTTMs, r.JitterMs)
			}
			candidates = diverse
		}

		if ctx.Err() != nil {
			fmt.Fprintln(os.Stderr, "\n[!] Interrupted before Stage 2.")
			return
		}

		if os.Geteuid() != 0 {
			fmt.Fprintln(os.Stderr, "\n[!] Run with sudo for Stage 2 tunnel benchmarking & --apply.")
			return
		}

		tm.SweepOrphans(ctx, *nmName, "warp")
		cleanupStaleBenchInterface(ctx)

		activeWG, _ := runCmdCtx(ctx, 3*time.Second, "ip", "-o", "link", "show", "type", "wireguard")
		if strings.TrimSpace(activeWG) != "" && !*allowActiveWG {
			fmt.Fprintln(os.Stderr, "\n[!] Error: A WireGuard interface is already active; bring it down first or pass -allow-active-wg to override.")
			tm.Cleanup()
			os.Exit(1)
		}

		baseBytes, err := os.ReadFile(*confFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading config: %v\n", err)
			tm.Cleanup()
			os.Exit(1)
		}

		toTest := selectDiverseCandidates(candidates, *maxTunnelTests, *maxPortsPerIP)
		refCand, hasRef := parseEndpointCandidate(currentEP)
		var refSamples []TunnelResult

		type candJob struct {
			cand ProbeResult
			mPtr *int
		}
		var jobs []candJob
		for _, cand := range toTest {
			var mtuPtrs []*int
			if *mtuProbe && (runSpeed || strings.TrimSpace(*mtusRaw) != "") {
				probedMTU := probePathMTU(ctx, cand.IP, mtuProbeList)
				val := probedMTU
				mtuPtrs = []*int{&val}
			} else if strings.TrimSpace(*mtusRaw) != "" {
				for _, m := range mtuProbeList {
					val := m
					mtuPtrs = append(mtuPtrs, &val)
				}
			} else {
				mtuPtrs = []*int{nil}
			}
			for _, mPtr := range mtuPtrs {
				jobs = append(jobs, candJob{cand: cand, mPtr: mPtr})
			}
		}

		samplesByKey := map[string][]TunnelResult{}
		jobMeta := map[string]candJob{}
		var jobOrder []string

		fmt.Fprintf(os.Stderr, "\n[Stage 2] Benchmarking %d candidate(s) across %d paired round(s)...\n", len(jobs), *pairRounds)
		for round := 1; round <= *pairRounds; round++ {
			if ctx.Err() != nil {
				break
			}
			if hasRef && (*pairRounds > 1 || *soakSec > 0) {
				refOpts := baseStage2Opts
				refOpts.Retries = 0
				if refRes := benchmarkOnce(ctx, tm, string(baseBytes), refCand, refOpts); refRes != nil {
					refSamples = append(refSamples, *refRes)
				}
			}
			for _, jb := range jobs {
				if ctx.Err() != nil {
					break
				}
				label := "mtu=auto"
				if jb.mPtr != nil {
					label = fmt.Sprintf("mtu=%d", *jb.mPtr)
				}
				fmt.Fprintf(os.Stderr, "  [r%d] -> %-22s (%s) ... ", round, jb.cand.Endpoint(), label)
				opts := baseStage2Opts
				opts.MTU = jb.mPtr
				res := benchmarkSingleRun(ctx, tm, string(baseBytes), jb.cand, opts)
				if res != nil {
					tag := "OK"
					if res.StallDetected || !res.SoakOK {
						tag = "SOAK-FAIL"
					} else if !res.StreamOK {
						tag = "STALL/DROP"
					}
					fmt.Fprintf(os.Stderr, "%s | colo=%s (%s) | ping=%.2f ms | speed=%.2f Mbps\n", tag, res.Colo, res.Loc, res.TunnelPingMs, res.DlMbps)
					key := jb.cand.Endpoint() + "|" + res.MTU
					if _, exists := jobMeta[key]; !exists {
						jobMeta[key] = jb
						jobOrder = append(jobOrder, key)
					}
					samplesByKey[key] = append(samplesByKey[key], *res)
				} else {
					fmt.Fprintln(os.Stderr, "SKIP/FAIL")
				}
			}
		}

		for _, key := range jobOrder {
			results = append(results, averageTunnelResults(samplesByKey[key]))
		}

		if *finalistRetests > 0 && len(results) > 1 && ctx.Err() == nil {
			rankTunnelResults(results, *sortBy, *allowDegraded)
			limit := 3
			if len(results) < limit {
				limit = len(results)
			}
			fmt.Fprintf(os.Stderr, "[Stage 2] Re-testing top %d finalist(s) x%d round(s)...\n", limit, *finalistRetests)
			for i := 0; i < limit; i++ {
				key := results[i].Endpoint + "|" + results[i].MTU
				jb, ok := jobMeta[key]
				if !ok {
					continue
				}
				for rt := 0; rt < *finalistRetests && ctx.Err() == nil; rt++ {
					opts := baseStage2Opts
					opts.MTU = jb.mPtr
					if res := benchmarkSingleRun(ctx, tm, string(baseBytes), jb.cand, opts); res != nil {
						samplesByKey[key] = append(samplesByKey[key], *res)
					}
				}
			}
			results = results[:0]
			for _, key := range jobOrder {
				results = append(results, averageTunnelResults(samplesByKey[key]))
			}
		}

		if *soakSec > 0 && hasRef && ctx.Err() == nil {
			refOpts := baseStage2Opts
			refOpts.Retries = 0
			if refRes := benchmarkOnce(ctx, tm, string(baseBytes), refCand, refOpts); refRes != nil {
				refSamples = append(refSamples, *refRes)
			}
			if len(refSamples) > 0 {
				refAvg := averageTunnelResults(refSamples)
				for i := range results {
					if results[i].Endpoint == refAvg.Endpoint {
						continue
					}
					delta := computeABDelta(results[i], refAvg)
					results[i].ABDelta = &delta
				}
			}
		}
	}

	if len(results) == 0 {
		if ctx.Err() != nil {
			fmt.Fprintln(os.Stderr, "\n[!] Interrupted during Stage 2.")
		} else {
			fmt.Fprintln(os.Stderr, "\nNo candidates passed Stage 2.")
		}
		tm.Cleanup()
		os.Exit(1)
	}

	rankTunnelResults(results, *sortBy, *allowDegraded)

	if err := writeCSV(*csvPath, results); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Failed writing CSV %s: %v\n", *csvPath, err)
	} else {
		fmt.Fprintf(os.Stderr, "[+] Saved ranked results to %s\n", *csvPath)
	}

	if err := appendRunHistory(*historyPath, *sortBy, results); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Failed updating history %s: %v\n", *historyPath, err)
	} else {
		fmt.Fprintf(os.Stderr, "[+] Appended run record to %s\n", *historyPath)
	}

	if err := RenderResults(os.Stdout, *outputFormat, *sortBy, results); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Failed rendering output: %v\n", err)
	}

	best := results[0]
	if netCtx.Fingerprint != "" && best.StreamOK && best.SoakOK && !best.StallDetected {
		reserves := buildReserveList(results, best.Endpoint, 3)
		if err := UpsertPinWithReserves(pinsPath, NetworkPin{
			Fingerprint: netCtx.Fingerprint,
			Endpoint:    best.Endpoint,
			MTU:         best.MTU,
			Colo:        best.Colo,
		}, reserves); err != nil {
			fmt.Fprintf(os.Stderr, "[!] Failed updating network pin %s: %v\n", pinsPath, err)
		}
	}

	appliedOK := false
	if *apply && ctx.Err() == nil {
		appliedOK = applyWinner(*confFile, best, strings.TrimSpace(*mtusRaw) != "" || *mtuProbe, *nmName)
	}

	entry := HistoryEntry{
		Timestamp:     time.Now().UTC().Format(time.RFC3339),
		NetworkKey:    deriveNetworkKey(enableIPv6, *geoFilterRaw, *allowColoRaw, netCtx.Fingerprint),
		Endpoint:      best.Endpoint,
		MTU:           best.MTU,
		Colo:          best.Colo,
		Loc:           best.Loc,
		HandshakeRTT:  best.HandshakeRTT,
		ProbeLossPct:  best.ProbeLossPct,
		TunnelPingMs:  best.TunnelPingMs,
		PingP50Ms:     best.PingP50Ms,
		PingP95Ms:     best.PingP95Ms,
		LoadedJitter:  best.LoadedJitter,
		TunnelLossPct: best.TunnelLossPct,
		DlMbps:        best.DlMbps,
		UploadMbps:    best.UploadMbps,
		StreamOK:      best.StreamOK,
		SoakOK:        best.SoakOK,
		SoakDrops:     best.SoakDrops,
		StallDetected: best.StallDetected,
		FailureReason: best.FailureReason,
		Applied:       appliedOK,
		SortBy:        *sortBy,
	}
	if err := appendHistoryJSONL(*historyJSONLPath, *historyMaxLines, entry); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Failed appending JSONL history %s: %v\n", *historyJSONLPath, err)
	}
}
