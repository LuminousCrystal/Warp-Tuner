package main

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type ABDelta struct {
	RefEndpoint      string  `json:"ref_endpoint,omitempty"`
	PingDeltaMs      float64 `json:"ping_delta_ms,omitempty"`
	HandshakeDeltaMs float64 `json:"handshake_delta_ms,omitempty"`
	DlDeltaMbps      float64 `json:"dl_delta_mbps,omitempty"`
	LossDeltaPct     float64 `json:"loss_delta_pct,omitempty"`
	Paired           bool    `json:"paired,omitempty"`
}

type TunnelResult struct {
	Endpoint      string   `json:"endpoint"`
	MTU           string   `json:"mtu"`
	HandshakeRTT  float64  `json:"handshake_rtt_ms"`
	ProbeLossPct  float64  `json:"probe_loss_pct"`
	TunnelPingMs  float64  `json:"tunnel_ping_ms"`
	TunnelLossPct float64  `json:"tunnel_loss_pct"`
	PingP50Ms     float64  `json:"ping_p50_ms,omitempty"`
	PingP95Ms     float64  `json:"ping_p95_ms,omitempty"`
	LoadedJitter  float64  `json:"loaded_jitter_ms,omitempty"`
	DlMbps        float64  `json:"dl_mbps"`
	UploadMbps    float64  `json:"upload_mbps,omitempty"`
	WarpStatus    string   `json:"warp_status"`
	Colo          string   `json:"colo"`
	Loc           string   `json:"loc"`
	StreamOK      bool     `json:"stream_ok"`
	SoakOK        bool     `json:"soak_ok"`
	SoakDrops     int      `json:"soak_drops,omitempty"`
	StallDetected bool     `json:"stall_detected,omitempty"`
	FailureReason string   `json:"failure_reason"`
	SampleCount   int      `json:"sample_count,omitempty"`
	ABDelta       *ABDelta `json:"ab_delta,omitempty"`
}

type Stage2Options struct {
	RunSpeed       bool
	DLBytes        int64
	DLTimeoutSec   int
	Upload         bool
	ULBytes        int64
	ULTimeoutSec   int
	UploadURL      string
	LoadedPing     bool
	SoakSec        int
	SoakIntervalMs int
	MTU            *int
	AllowColos     map[string]bool
	DenyColos      map[string]bool
	GeoFilter      map[string]bool
	Retries        int
}

func runCmd(timeout time.Duration, name string, args ...string) (string, int) {
	return runCmdCtx(context.Background(), timeout, name, args...)
}

func runCmdCtx(ctx context.Context, timeout time.Duration, name string, args ...string) (string, int) {
	cmd := exec.Command(name, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out

	done := make(chan error, 1)
	go func() { done <- cmd.Run() }()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case err := <-done:
		if err != nil {
			if exitErr, ok := err.(*exec.ExitError); ok {
				return out.String(), exitErr.ExitCode()
			}
			return out.String(), 1
		}
		return out.String(), 0
	case <-ctx.Done():
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-done
		return out.String(), 130
	case <-timer.C:
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-done
		return out.String(), 124
	}
}

func cleanupStaleBenchInterface(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	if _, code := runCmdCtx(ctx, 3*time.Second, "ip", "link", "show", "dev", "wt_bench"); code == 0 {
		fmt.Fprintln(os.Stderr, "[!] Found leftover wt_bench interface from a previous run; cleaning up...")
		_, _ = runCmd(10*time.Second, "wg-quick", "down", "wt_bench")
		_, _ = runCmd(5*time.Second, "ip", "link", "del", "dev", "wt_bench")
	}
}

func probePathMTU(ctx context.Context, host string, candidates []int) int {
	for _, mtu := range candidates {
		if ctx.Err() != nil {
			break
		}
		payload := mtu - 28
		if payload < 68 {
			continue
		}
		_, code := runCmdCtx(ctx, 3*time.Second, "ping", "-c", "2", "-W", "1", "-M", "do", "-s", strconv.Itoa(payload), host)
		if code == 0 {
			return mtu
		}
	}
	if len(candidates) > 0 {
		return candidates[len(candidates)-1]
	}
	return 1280
}

func buildBenchConf(baseText, endpoint string, mtu *int) string {
	reEP := regexp.MustCompile(`(?m)^\s*Endpoint\s*=.*$`)
	text := reEP.ReplaceAllString(baseText, "Endpoint = "+endpoint)

	if mtu != nil {
		reMTU := regexp.MustCompile(`(?m)^\s*MTU\s*=.*$`)
		if reMTU.MatchString(text) {
			text = reMTU.ReplaceAllString(text, fmt.Sprintf("MTU = %d", *mtu))
		} else {
			reSec := regexp.MustCompile(`(?m)^(\[Interface\].*)$`)
			text = reSec.ReplaceAllString(text, fmt.Sprintf("${1}\nMTU = %d", *mtu))
		}
	}
	return text
}

func parseTraceKV(traceOut string) map[string]string {
	kv := map[string]string{}
	for _, line := range strings.Split(traceOut, "\n") {
		if parts := strings.SplitN(strings.TrimSpace(line), "=", 2); len(parts) == 2 {
			kv[parts[0]] = parts[1]
		}
	}
	return kv
}

func samplePingStats(ctx context.Context, count int) (avgMs float64, lossPct float64, samples []float64) {
	if count <= 0 {
		count = 5
	}
	pingOut, _ := runCmdCtx(ctx, 12*time.Second, "ping", "-c", strconv.Itoa(count), "-i", "0.2", "-W", "2", "1.1.1.1")
	lossPct = 100.0
	reLoss := regexp.MustCompile(`([0-9]+(?:\.[0-9]+)?)%\s+packet loss`)
	reTime := regexp.MustCompile(`time[=<]([0-9]+(?:\.[0-9]+)?)\s*ms`)
	for _, line := range strings.Split(pingOut, "\n") {
		if m := reLoss.FindStringSubmatch(line); len(m) == 2 {
			if v, err := strconv.ParseFloat(m[1], 64); err == nil {
				lossPct = v
			}
		}
		if m := reTime.FindStringSubmatch(line); len(m) == 2 {
			if v, err := strconv.ParseFloat(m[1], 64); err == nil {
				samples = append(samples, v)
			}
		}
		if strings.Contains(line, "min/avg/max") {
			eq := strings.Split(line, "=")
			if len(eq) == 2 {
				stats := strings.Split(strings.TrimSpace(strings.Fields(eq[1])[0]), "/")
				if len(stats) >= 2 {
					if v, err := strconv.ParseFloat(stats[1], 64); err == nil {
						avgMs = v
					}
				}
			}
		}
	}
	if avgMs == 0 && len(samples) > 0 {
		sum := 0.0
		for _, s := range samples {
			sum += s
		}
		avgMs = sum / float64(len(samples))
	}
	return avgMs, lossPct, samples
}

func percentileFloat(samples []float64, p float64) float64 {
	if len(samples) == 0 {
		return 0
	}
	cp := append([]float64(nil), samples...)
	sort.Float64s(cp)
	idx := int(math.Ceil(p*float64(len(cp)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return cp[idx]
}

func adjacentJitter(samples []float64) float64 {
	if len(samples) < 2 {
		return 0
	}
	sum := 0.0
	for i := 1; i < len(samples); i++ {
		sum += math.Abs(samples[i] - samples[i-1])
	}
	return sum / float64(len(samples)-1)
}

func sampleWGTransferBytes(ctx context.Context, iface string) (rx uint64, tx uint64) {
	out, code := runCmdCtx(ctx, 3*time.Second, "wg", "show", iface, "transfer")
	if code != 0 {
		return 0, 0
	}
	fields := strings.Fields(strings.TrimSpace(out))
	if len(fields) >= 3 {
		rx, _ = strconv.ParseUint(fields[len(fields)-2], 10, 64)
		tx, _ = strconv.ParseUint(fields[len(fields)-1], 10, 64)
	}
	return rx, tx
}

func benchmarkOnce(
	ctx context.Context,
	tm *TeardownManager,
	baseText string,
	cand ProbeResult,
	opts Stage2Options,
) *TunnelResult {
	if ctx.Err() != nil {
		return nil
	}
	tmpDir, err := os.MkdirTemp("", "warptuner_")
	if err != nil {
		return nil
	}
	if tm != nil {
		tm.TrackTempDir(tmpDir)
	}
	tmpConf := filepath.Join(tmpDir, "wt_bench.conf")
	ifaceName := "wt_bench"
	cleanup := func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		if ctx.Err() != nil {
			fmt.Fprintln(os.Stderr, "\n[!] Cleaning up temporary WireGuard interface...")
		}
		_, _ = runCmdCtx(cleanupCtx, 10*time.Second, "wg-quick", "down", tmpConf)
		_ = os.RemoveAll(tmpDir)
	}
	defer cleanup()

	if err := os.WriteFile(tmpConf, []byte(buildBenchConf(baseText, cand.Endpoint(), opts.MTU)), 0600); err != nil {
		return nil
	}

	if _, code := runCmdCtx(ctx, 15*time.Second, "wg-quick", "up", tmpConf); code != 0 {
		return nil
	}

	traceOut, code := runCmdCtx(
		ctx,
		10*time.Second,
		"curl", "-s", "--connect-timeout", "5", "-m", "7",
		"https://www.cloudflare.com/cdn-cgi/trace",
	)
	if code != 0 {
		return nil
	}

	kv := parseTraceKV(traceOut)
	warpStatus := kv["warp"]
	colo := strings.ToUpper(kv["colo"])
	if colo == "" {
		colo = "?"
	}
	loc := strings.ToUpper(kv["loc"])
	if loc == "" {
		loc = "?"
	}

	if warpStatus != "on" && warpStatus != "plus" {
		return nil
	}
	if len(opts.AllowColos) > 0 && !opts.AllowColos[colo] {
		return nil
	}
	if opts.DenyColos[colo] {
		return nil
	}
	if len(opts.GeoFilter) > 0 && !opts.GeoFilter[loc] && !opts.GeoFilter[colo] {
		return nil
	}

	pingMs, pingLoss, pingSamples := samplePingStats(ctx, 5)
	if pingMs == 0 {
		pingMs = cand.AvgRTTMs
	}

	dlMbps := 0.0
	streamOK := pingLoss < 100.0
	failureReason := "none"
	if opts.RunSpeed && ctx.Err() == nil {
		url := fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", opts.DLBytes)
		dlOut, dlCode := runCmdCtx(
			ctx,
			time.Duration(opts.DLTimeoutSec+3)*time.Second,
			"curl", "-s", "--connect-timeout", "5", "-m", strconv.Itoa(opts.DLTimeoutSec),
			"-o", "/dev/null", "-w", "%{speed_download}|%{http_code}", url,
		)
		parts := strings.Split(strings.TrimSpace(dlOut), "|")
		if dlCode != 0 || len(parts) < 2 {
			streamOK = false
			failureReason = "throughput_drop"
		} else {
			speedBps, parseErr := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64)
			httpCode := strings.TrimSpace(parts[1])
			if parseErr != nil || speedBps < 0 {
				streamOK = false
				failureReason = "throughput_drop"
			} else {
				dlMbps = (speedBps * 8.0) / 1_000_000.0
				streamOK = strings.HasPrefix(httpCode, "2") && dlMbps > 0.1
				if !streamOK {
					failureReason = "throughput_drop"
				}
			}
		}
	}

	var loadedSamples []float64
	if opts.LoadedPing && ctx.Err() == nil {
		_, _, loadedSamples = samplePingStats(ctx, 5)
	}
	allSamples := append(pingSamples, loadedSamples...)
	p50 := percentileFloat(allSamples, 0.50)
	p95 := percentileFloat(allSamples, 0.95)
	loadedJitter := adjacentJitter(allSamples)

	uploadMbps := 0.0
	if opts.Upload && ctx.Err() == nil && opts.ULBytes > 0 {
		ulURL := strings.TrimSpace(opts.UploadURL)
		if ulURL == "" {
			ulURL = "https://speed.cloudflare.com/__up"
		}
		ulTimeout := opts.ULTimeoutSec
		if ulTimeout <= 0 {
			ulTimeout = 12
		}
		ulOut, ulCode := runCmdCtx(
			ctx,
			time.Duration(ulTimeout+3)*time.Second,
			"curl", "-s", "--connect-timeout", "5", "-m", strconv.Itoa(ulTimeout),
			"-X", "POST", "-T", "/dev/zero", "--max-filesize", strconv.FormatInt(opts.ULBytes, 10),
			"-o", "/dev/null", "-w", "%{speed_upload}|%{http_code}", ulURL,
		)
		parts := strings.Split(strings.TrimSpace(ulOut), "|")
		if ulCode == 0 && len(parts) >= 2 {
			if bps, err := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64); err == nil && bps > 0 {
				uploadMbps = (bps * 8.0) / 1_000_000.0
			}
		}
	}

	soakOK := true
	soakDrops := 0
	stallDetected := false
	if opts.SoakSec > 0 && ctx.Err() == nil {
		intervalMs := opts.SoakIntervalMs
		if intervalMs <= 0 {
			intervalMs = 2000
		}
		deadline := time.Now().Add(time.Duration(opts.SoakSec) * time.Second)
		prevRX, _ := sampleWGTransferBytes(ctx, ifaceName)
		for time.Now().Before(deadline) && ctx.Err() == nil {
			sleepDur := time.Duration(intervalMs) * time.Millisecond
			remaining := time.Until(deadline)
			if remaining < sleepDur {
				sleepDur = remaining
			}
			select {
			case <-time.After(sleepDur):
			case <-ctx.Done():
				break
			}
			if ctx.Err() != nil {
				break
			}
			_, _ = runCmdCtx(ctx, 3*time.Second, "wg", "show", ifaceName, "latest-handshakes")
			chkOut, chkCode := runCmdCtx(ctx, 5*time.Second, "curl", "-s", "--connect-timeout", "3", "-m", "4", "https://www.cloudflare.com/cdn-cgi/trace")
			curRX, _ := sampleWGTransferBytes(ctx, ifaceName)
			if chkCode != 0 || !strings.Contains(chkOut, "warp=") {
				soakDrops++
				soakOK = false
			}
			if opts.RunSpeed && curRX == prevRX && chkCode != 0 {
				stallDetected = true
				soakOK = false
			}
			prevRX = curRX
		}
		if stallDetected || soakDrops > 0 {
			streamOK = false
			failureReason = "mid_soak_stall"
		}
	}

	mtuStr := "auto"
	if opts.MTU != nil {
		mtuStr = strconv.Itoa(*opts.MTU)
	}

	return &TunnelResult{
		Endpoint:      cand.Endpoint(),
		MTU:           mtuStr,
		HandshakeRTT:  round2(cand.AvgRTTMs),
		ProbeLossPct:  round1(cand.LossPct),
		TunnelPingMs:  round2(pingMs),
		TunnelLossPct: round1(pingLoss),
		PingP50Ms:     round2(p50),
		PingP95Ms:     round2(p95),
		LoadedJitter:  round2(loadedJitter),
		DlMbps:        round2(dlMbps),
		UploadMbps:    round2(uploadMbps),
		WarpStatus:    warpStatus,
		Colo:          colo,
		Loc:           loc,
		StreamOK:      streamOK,
		SoakOK:        soakOK,
		SoakDrops:     soakDrops,
		StallDetected: stallDetected,
		FailureReason: failureReason,
		SampleCount:   1,
	}
}

func benchmarkSingleRun(
	ctx context.Context,
	tm *TeardownManager,
	baseText string,
	cand ProbeResult,
	opts Stage2Options,
) *TunnelResult {
	retries := opts.Retries
	if retries < 0 {
		retries = 0
	}
	for attempt := 0; attempt <= retries; attempt++ {
		if ctx.Err() != nil {
			return nil
		}
		res := benchmarkOnce(ctx, tm, baseText, cand, opts)
		if res != nil {
			return res
		}
		if attempt < retries {
			select {
			case <-time.After(time.Duration(attempt+1) * 500 * time.Millisecond):
			case <-ctx.Done():
				return nil
			}
		}
	}
	return nil
}

func averageTunnelResults(samples []TunnelResult) TunnelResult {
	if len(samples) == 0 {
		return TunnelResult{}
	}
	if len(samples) == 1 {
		out := samples[0]
		if out.SampleCount == 0 {
			out.SampleCount = 1
		}
		return out
	}

	n := float64(len(samples))
	var sumRTT, sumProbeLoss, sumPing, sumLoss, sumP50, sumP95, sumJitter, sumDL, sumUL float64
	var sumDrops int
	allStreamOK := true
	allSoakOK := true
	anyStall := false
	failureReason := "none"

	for _, s := range samples {
		sumRTT += s.HandshakeRTT
		sumProbeLoss += s.ProbeLossPct
		sumPing += s.TunnelPingMs
		sumLoss += s.TunnelLossPct
		sumP50 += s.PingP50Ms
		sumP95 += s.PingP95Ms
		sumJitter += s.LoadedJitter
		sumDL += s.DlMbps
		sumUL += s.UploadMbps
		sumDrops += s.SoakDrops
		if !s.StreamOK {
			allStreamOK = false
		}
		if !s.SoakOK {
			allSoakOK = false
		}
		if s.StallDetected {
			anyStall = true
		}
		if failureReason == "none" && s.FailureReason != "" && s.FailureReason != "none" {
			failureReason = s.FailureReason
		}
	}

	base := samples[len(samples)-1]
	base.HandshakeRTT = round2(sumRTT / n)
	base.ProbeLossPct = round1(sumProbeLoss / n)
	base.TunnelPingMs = round2(sumPing / n)
	base.TunnelLossPct = round1(sumLoss / n)
	base.PingP50Ms = round2(sumP50 / n)
	base.PingP95Ms = round2(sumP95 / n)
	base.LoadedJitter = round2(sumJitter / n)
	base.DlMbps = round2(sumDL / n)
	base.UploadMbps = round2(sumUL / n)
	base.SoakDrops = sumDrops
	base.StreamOK = allStreamOK
	base.SoakOK = allSoakOK
	base.StallDetected = anyStall
	base.FailureReason = failureReason
	base.SampleCount = len(samples)
	return base
}

func computeABDelta(cand, ref TunnelResult) ABDelta {
	return ABDelta{
		RefEndpoint:      ref.Endpoint,
		PingDeltaMs:      round2(cand.TunnelPingMs - ref.TunnelPingMs),
		HandshakeDeltaMs: round2(cand.HandshakeRTT - ref.HandshakeRTT),
		DlDeltaMbps:      round2(cand.DlMbps - ref.DlMbps),
		LossDeltaPct:     round1(cand.TunnelLossPct - ref.TunnelLossPct),
		Paired:           true,
	}
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }
func round2(v float64) float64 { return math.Round(v*100) / 100 }
