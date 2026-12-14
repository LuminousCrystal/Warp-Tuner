package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"bufio"
	"os/user"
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

func applyWinner(confPath string, winner TunnelResult, setMTU bool, nmConn string) {
	rawBytes, err := os.ReadFile(confPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Failed reading %s: %v\n", confPath, err)
		return
	}
	bakPath := confPath + ".bak"
	if err := os.WriteFile(bakPath, rawBytes, 0600); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Aborting apply: failed writing backup %s: %v\n", bakPath, err)
		return
	}

	reEP := regexp.MustCompile(`(?m)^\s*Endpoint\s*=.*$`)
	updated := reEP.ReplaceAllString(string(rawBytes), "Endpoint = "+winner.Endpoint)
	if setMTU {
		if mVal, err := strconv.Atoi(winner.MTU); err == nil {
			reMTU := regexp.MustCompile(`(?m)^\s*MTU\s*=.*$`)
			if reMTU.MatchString(updated) {
				updated = reMTU.ReplaceAllString(updated, fmt.Sprintf("MTU = %d", mVal))
			} else {
				reSec := regexp.MustCompile(`(?m)^(\[Interface\].*)$`)
				updated = reSec.ReplaceAllString(updated, fmt.Sprintf("${1}\nMTU = %d", mVal))
			}
		}
	}
	if err := os.WriteFile(confPath, []byte(updated), 0600); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Failed writing %s: %v\n", confPath, err)
		return
	}
	fmt.Printf("[+] Updated %s -> Endpoint = %s (backup: %s)\n", confPath, winner.Endpoint, bakPath)

	if nmConn != "" {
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
				fmt.Printf("[+] Reloaded existing NetworkManager profile '%s'\n", nmConn)
			}
		} else {
			if _, impCode := runCmd(10*time.Second, "nmcli", "connection", "import", "type", "wireguard", "file", confPath); impCode == 0 {
				stem := strings.TrimSuffix(filepath.Base(confPath), filepath.Ext(confPath))
				_, _ = runCmd(10*time.Second, "nmcli", "connection", "modify", stem, "connection.id", nmConn)
				fmt.Printf("[+] Imported new NetworkManager profile '%s'\n", nmConn)
			}
		}
	}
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

func candidateHomeDirs() []string {
	var dirs []string
	seen := map[string]struct{}{}
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		clean := filepath.Clean(p)
		if _, ok := seen[clean]; !ok {
			seen[clean] = struct{}{}
			dirs = append(dirs, clean)
		}
	}

	if h, err := os.UserHomeDir(); err == nil {
		add(h)
	}
	add(os.Getenv("HOME"))

	if sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER")); sudoUser != "" && sudoUser != "root" {
		if u, err := user.Lookup(sudoUser); err == nil && u.HomeDir != "" {
			add(u.HomeDir)
		}
		add(filepath.Join("/home", sudoUser))
	}

	return dirs
}

func defaultWGConfigPath() string {
	if envPath := strings.TrimSpace(os.Getenv("WGCF_PROFILE")); envPath != "" {
		return envPath
	}

	var candidates []string
	for _, home := range candidateHomeDirs() {
		candidates = append(candidates,
			filepath.Join(home, "Wireguard", "wgcf-profile.conf"),
			filepath.Join(home, "wireguard", "wgcf-profile.conf"),
			filepath.Join(home, "wgcf-profile.conf"),
			filepath.Join(home, ".config", "wireguard", "wgcf-profile.conf"),
			filepath.Join(home, ".config", "wgcf", "wgcf-profile.conf"),
		)
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		candidates = append(candidates,
			filepath.Join(cfgDir, "wireguard", "wgcf-profile.conf"),
			filepath.Join(cfgDir, "wgcf", "wgcf-profile.conf"),
		)
	}
	candidates = append(candidates,
		"/etc/wireguard/wgcf-profile.conf",
		"/etc/wireguard/warp.conf",
	)

	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}

	if len(candidates) > 0 {
		return candidates[0]
	}
	return "wgcf-profile.conf"
}

func defaultOutputPath(filename string) string {
	homes := candidateHomeDirs()
	if len(homes) > 0 {
		return filepath.Join(homes[0], "Wireguard", filename)
	}
	return filename
}

func findConfInDir(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	preferred := []string{"wgcf-profile.conf", "warp.conf", "wg0.conf"}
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
	fmt.Printf("\nNo wgcf .conf found at %s.\n", targetConf)
	fmt.Print("Enter a WGCF directory or .conf path to import (or press Enter to cancel): ")
	input, err := reader.ReadString('\n')
	if err != nil {
		return "", err
	}
	input = strings.TrimSpace(input)
	if input == "" || strings.EqualFold(input, "n") || strings.EqualFold(input, "no") {
		return "", fmt.Errorf("import skipped")
	}

	if strings.HasPrefix(input, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			input = filepath.Join(h, input[2:])
		}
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
				fmt.Printf("No wgcf-account.toml in %s. Register a new WARP account via wgcf? [y/N]: ", clean)
				ans, _ := reader.ReadString('\n')
				ans = strings.TrimSpace(ans)
				if strings.EqualFold(ans, "y") || strings.EqualFold(ans, "yes") {
					cmd := exec.Command(wgcfBin, "register", "--accept-tos")
					cmd.Dir = clean
					cmd.Stdout = os.Stdout
					cmd.Stderr = os.Stderr
					cmd.Stdin = os.Stdin
					if err := cmd.Run(); err != nil {
						return "", fmt.Errorf("wgcf register failed: %w", err)
					}
				} else {
					return "", fmt.Errorf("no .conf or wgcf-account.toml in %s", clean)
				}
			}

			fmt.Printf("Generating WireGuard profile in %s using wgcf...\n", clean)
			genCmd := exec.Command(wgcfBin, "generate")
			genCmd.Dir = clean
			genCmd.Stdout = os.Stdout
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
		fmt.Printf("[+] Imported %s -> %s\n", srcConf, targetConf)
	}
	return targetConf, nil
}

func main() {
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
	sortBy := flag.String("sort-by", "speed", "Rank Stage 2 results by 'speed' or 'latency'")
	mtusRaw := flag.String("mtus", "", "Optional comma-separated MTUs (e.g. 1280,1420)")
	mtuProbe := flag.Bool("mtu-probe", false, "Probe path MTU before Stage 2 tunnel tests")
	allowColoRaw := flag.String("allow-colo", "", "Comma-separated allowed colo codes")
	denyColoRaw := flag.String("deny-colo", "", "Comma-separated denied colo codes")
	geoFilterRaw := flag.String("geo-filter", "", "Comma-separated allowed country/loc or colo codes (e.g. PK)")
	csvPath := flag.String("csv", defaultOutputPath("warp_results.csv"), "Output CSV path")
	historyPath := flag.String("history-json", defaultOutputPath("warp_history.json"), "Persistent JSON history path across runs")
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

	if *concurrency <= 0 || *attempts <= 0 || *probeTimeoutMs <= 0 || *probeIntervalMs < 0 || *dlMB <= 0 || *dlTimeout <= 0 || *maxTunnelTests < 0 || *topN < 0 || *tunnelRetries < 0 {
		fmt.Fprintln(os.Stderr, "Error: numeric flags must be within valid positive/non-negative bounds")
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	enableIPv6, err := resolveIPv6Mode(*ipv6Mode)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	if os.Geteuid() == 0 {
		if err := checkRequiredBinaries(true, *apply && *nmName != ""); err != nil {
			fmt.Fprintf(os.Stderr, "Pre-flight check failed: %v\n", err)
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
		os.Exit(1)
	}
	ports, err := parsePorts(*portsRaw, *portRange)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	if *sortBy != "speed" && *sortBy != "latency" {
		fmt.Fprintf(os.Stderr, "Invalid --sort-by %q (use 'speed' or 'latency')\n", *sortBy)
		os.Exit(1)
	}

	fileIPs, err := loadIPsFromFile(*ipFile, enableIPv6)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading -ip-file %s: %v\n", *ipFile, err)
		os.Exit(1)
	}

	cidrs := append([]string{}, defaultIPv4CIDRs...)
	if enableIPv6 {
		cidrs = append(cidrs, defaultIPv6CIDRs...)
	}

	resolved := resolveWarpHostIPs(warpHost, enableIPv6)
	pinned := append([]string{"162.159.192.1"}, resolved...)
	fmt.Printf("Current Endpoint : %s\n", currentEP)
	fmt.Printf("IPv6 Mode        : %s (enabled=%v)\n", *ipv6Mode, enableIPv6)
	fmt.Printf("Resolved %s: %s\n", warpHost, strings.Join(resolved, ", "))
	if len(fileIPs) > 0 {
		fmt.Printf("Loaded IP file   : %d IP(s) from %s\n", len(fileIPs), *ipFile)
	}

	var candidates []ProbeResult
	if *discoverPorts {
		candidates = buildPortDiscoveryCandidates(*endpointsRaw, ports, pinned, cidrs, fileIPs, *ipCount, enableIPv6)
		fmt.Printf("Port Discovery   : %d IP:PORT pair(s) queued for Stage 2\n", len(candidates))
	} else {
		ips := sampleIPs(cidrs, fileIPs, *ipCount, pinned, enableIPv6)
		scanPorts := ports
		ips = ips
		ports = scanPorts
		totalPairs := len(ips) * len(ports)
		fmt.Printf("Scanning         : %d IPs x %d ports = %d pairs\n", len(ips), len(ports), totalPairs)
				var winners []ProbeResult
		var anyReplies int
		var scanErr error
		if cached, cachedAt, ok := loadStage1Cache(15 * time.Minute); !*rescan && ok {
			winners = cached
			fmt.Printf("Stage 1 Cache    : reused %d candidate(s) from %s\n", len(cached), cachedAt.Format("15:04:05"))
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
					func(done, total, _ int) {
						if done%100 == 0 || done == total {
							fmt.Printf("\r[Stage 1] Probed %d/%d IP:PORT pairs...", done, total)
						}
					},
				)
			if scanErr == nil && len(winners) > 0 {
				_ = saveStage1Cache(winners)
			}
		}
		fmt.Println()
		if scanErr != nil && ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "Stage 1 error: %v\n", scanErr)
			os.Exit(1)
		}
		if len(winners) == 0 {
			if anyReplies == 0 {
				fmt.Println("\n[!] Zero Type 2 handshake replies received. Raw user-space WireGuard handshakes may be filtered or rate-limited on this path.")
				fmt.Println("    Try: ./warp-tuner -endpoints 162.159.192.1 -discover-ports  (or lower -concurrency and raise -probe-interval-ms).")
			} else {
				fmt.Println("\nNo responsive IP:PORT pairs met your loss/RTT/jitter filters in Stage 1.")
			}
			os.Exit(1)
		}
		diverse := selectDiverseCandidates(winners, *topN, *maxPortsPerIP)
		for i, r := range diverse {
			fmt.Printf("  %d. %-22s | loss=%5.1f%% | rtt=%6.2f ms | jitter=%5.2f ms\n", i+1, r.Endpoint(), r.LossPct, r.AvgRTTMs, r.JitterMs)
		}
		candidates = diverse
	}

	if ctx.Err() != nil {
		fmt.Println("\n[!] Interrupted before Stage 2.")
		return
	}

	if os.Geteuid() != 0 {
		fmt.Println("\n[!] Run with sudo for Stage 2 tunnel benchmarking & --apply.")
		return
	}

	cleanupStaleBenchInterface(ctx)

	activeWG, _ := runCmdCtx(ctx, 3*time.Second, "ip", "-o", "link", "show", "type", "wireguard")
	if strings.TrimSpace(activeWG) != "" && !*allowActiveWG {
		fmt.Fprintln(os.Stderr, "\n[!] Error: A WireGuard interface is already active; bring it down first or pass -allow-active-wg to override.")
		os.Exit(1)
	}

	baseBytes, err := os.ReadFile(*confFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading config: %v\n", err)
		os.Exit(1)
	}

	mtuProbeList := parseMTUList(*mtusRaw)
	if len(mtuProbeList) == 0 {
		mtuProbeList = []int{1420, 1380, 1280}
	}

	allowColos := parseCSVSet(*allowColoRaw, true)
	denyColos := parseCSVSet(*denyColoRaw, true)
	geoFilter := parseCSVSet(*geoFilterRaw, true)
	runSpeed := !*noSpeed

	toTest := selectDiverseCandidates(candidates, *maxTunnelTests, *maxPortsPerIP)

	var results []TunnelResult
	fmt.Printf("\n[Stage 2] Benchmarking %d candidate(s)...\n", len(toTest))
	for _, cand := range toTest {
		if ctx.Err() != nil {
			break
		}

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
			if ctx.Err() != nil {
				break
			}
			label := "mtu=auto"
			if mPtr != nil {
				label = fmt.Sprintf("mtu=%d", *mPtr)
			}
			fmt.Printf("  -> %-22s (%s) ... ", cand.Endpoint(), label)
			res := benchmarkSingleRun(
				ctx,
				string(baseBytes),
				cand,
				runSpeed,
				int64(*dlMB)*1_000_000,
				*dlTimeout,
				mPtr,
				allowColos,
				denyColos,
				geoFilter,
				*tunnelRetries,
			)
			if res != nil {
				tag := "OK"
				if !res.StreamOK {
					tag = "STALL/DROP"
				}
				fmt.Printf("%s | colo=%s (%s) | ping=%.2f ms | speed=%.2f Mbps\n", tag, res.Colo, res.Loc, res.TunnelPingMs, res.DlMbps)
				results = append(results, *res)
			} else {
				fmt.Println("SKIP/FAIL")
			}
		}
	}

	if len(results) == 0 {
		if ctx.Err() != nil {
			fmt.Println("\n[!] Interrupted during Stage 2.")
		} else {
			fmt.Println("\nNo candidates passed Stage 2.")
		}
		os.Exit(1)
	}

	sort.Slice(results, func(i, j int) bool {
		if results[i].StreamOK != results[j].StreamOK {
			return results[i].StreamOK
		}
		if *sortBy == "latency" {
			if results[i].TunnelLossPct != results[j].TunnelLossPct {
				return results[i].TunnelLossPct < results[j].TunnelLossPct
			}
			if results[i].TunnelPingMs != results[j].TunnelPingMs {
				return results[i].TunnelPingMs < results[j].TunnelPingMs
			}
			return results[i].DlMbps > results[j].DlMbps
		}
		if results[i].DlMbps != results[j].DlMbps {
			return results[i].DlMbps > results[j].DlMbps
		}
		if results[i].TunnelLossPct != results[j].TunnelLossPct {
			return results[i].TunnelLossPct < results[j].TunnelLossPct
		}
		return results[i].TunnelPingMs < results[j].TunnelPingMs
	})

	if err := writeCSV(*csvPath, results); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Failed writing CSV %s: %v\n", *csvPath, err)
	} else {
		fmt.Printf("[+] Saved ranked results to %s\n", *csvPath)
	}

	if err := appendRunHistory(*historyPath, *sortBy, results); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Failed updating history %s: %v\n", *historyPath, err)
	} else {
		fmt.Printf("[+] Appended run record to %s\n", *historyPath)
	}

	fmt.Println("\n==================== RANKED TUNNEL RESULTS ====================")
	for i, r := range results {
		fmt.Printf("%d. %-22s | %6.2f Mbps | ping %5.1f ms | loss %4.1f%% | colo %s/%s | %s\n",
			i+1, r.Endpoint, r.DlMbps, r.TunnelPingMs, r.TunnelLossPct, r.Colo, r.Loc, r.MTU)
	}
	fmt.Println("=================================================================")

	best := results[0]
	fmt.Printf("Best Pick: %s (%.2f Mbps, %.1f ms, colo %s)\n", best.Endpoint, best.DlMbps, best.TunnelPingMs, best.Colo)
	if *apply && ctx.Err() == nil {
		applyWinner(*confFile, best, strings.TrimSpace(*mtusRaw) != "" || *mtuProbe, *nmName)
	}
}
