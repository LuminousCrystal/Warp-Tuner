package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type TunnelResult struct {
	Endpoint      string
	MTU           string
	HandshakeRTT  float64
	ProbeLossPct  float64
	TunnelPingMs  float64
	TunnelLossPct float64
	DlMbps        float64
	WarpStatus    string
	Colo          string
	Loc           string
	StreamOK      bool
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
	if _, code := runCmdCtx(ctx, 3*time.Second, "ip", "link", "show", "dev", "wt_bench"); code == 0 {
		fmt.Println("[!] Found leftover wt_bench interface from a previous run; cleaning up...")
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

func benchmarkOnce(
	ctx context.Context,
	baseText string,
	cand ProbeResult,
	runSpeed bool,
	dlBytes int64,
	dlTimeoutSec int,
	mtu *int,
	allowColos map[string]bool,
	denyColos map[string]bool,
	geoFilter map[string]bool,
) *TunnelResult {
	if ctx.Err() != nil {
		return nil
	}
	tmpDir, err := os.MkdirTemp("", "warptuner_")
	if err != nil {
		return nil
	}
	tmpConf := filepath.Join(tmpDir, "wt_bench.conf")
	cleanup := func() {
		if ctx.Err() != nil {
			fmt.Println("\n[!] Cleaning up temporary WireGuard interface...")
		}
		_, _ = runCmd(10*time.Second, "wg-quick", "down", tmpConf)
		_ = os.RemoveAll(tmpDir)
	}
	defer cleanup()

	if err := os.WriteFile(tmpConf, []byte(buildBenchConf(baseText, cand.Endpoint(), mtu)), 0600); err != nil {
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

	kv := map[string]string{}
	for _, line := range strings.Split(traceOut, "\n") {
		if parts := strings.SplitN(strings.TrimSpace(line), "=", 2); len(parts) == 2 {
			kv[parts[0]] = parts[1]
		}
	}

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
	if len(allowColos) > 0 && !allowColos[colo] {
		return nil
	}
	if denyColos[colo] {
		return nil
	}
	if len(geoFilter) > 0 && !geoFilter[loc] && !geoFilter[colo] {
		return nil
	}

	pingOut, _ := runCmdCtx(ctx, 10*time.Second, "ping", "-c", "5", "-i", "0.2", "-W", "2", "1.1.1.1")
	pingMs := cand.AvgRTTMs
	pingLoss := 0.0
	reLoss := regexp.MustCompile(`([0-9]+(?:\.[0-9]+)?)%\s+packet loss`)
	for _, line := range strings.Split(pingOut, "\n") {
		if m := reLoss.FindStringSubmatch(line); len(m) == 2 {
			if v, err := strconv.ParseFloat(m[1], 64); err == nil {
				pingLoss = v
			}
		}
		if strings.Contains(line, "min/avg/max") {
			eq := strings.Split(line, "=")
			if len(eq) == 2 {
				stats := strings.Split(strings.TrimSpace(strings.Fields(eq[1])[0]), "/")
				if len(stats) >= 2 {
					if v, err := strconv.ParseFloat(stats[1], 64); err == nil {
						pingMs = v
					}
				}
			}
		}
	}

	dlMbps := 0.0
	streamOK := pingLoss < 100.0
	if runSpeed && ctx.Err() == nil {
		url := fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", dlBytes)
		dlOut, dlCode := runCmdCtx(
			ctx,
			time.Duration(dlTimeoutSec+3)*time.Second,
			"curl", "-s", "--connect-timeout", "5", "-m", strconv.Itoa(dlTimeoutSec),
			"-o", "/dev/null", "-w", "%{speed_download}|%{http_code}", url,
		)
		parts := strings.Split(strings.TrimSpace(dlOut), "|")
		speedBps, _ := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64)
		httpCode := ""
		if len(parts) > 1 {
			httpCode = strings.TrimSpace(parts[1])
		}
		dlMbps = (speedBps * 8.0) / 1_000_000.0
		streamOK = dlCode == 0 && strings.HasPrefix(httpCode, "2") && dlMbps > 0.1
	}

	mtuStr := "auto"
	if mtu != nil {
		mtuStr = strconv.Itoa(*mtu)
	}

	return &TunnelResult{
		Endpoint:      cand.Endpoint(),
		MTU:           mtuStr,
		HandshakeRTT:  round2(cand.AvgRTTMs),
		ProbeLossPct:  round1(cand.LossPct),
		TunnelPingMs:  round2(pingMs),
		TunnelLossPct: round1(pingLoss),
		DlMbps:        round2(dlMbps),
		WarpStatus:    warpStatus,
		Colo:          colo,
		Loc:           loc,
		StreamOK:      streamOK,
	}
}

func benchmarkSingleRun(
	ctx context.Context,
	baseText string,
	cand ProbeResult,
	runSpeed bool,
	dlBytes int64,
	dlTimeoutSec int,
	mtu *int,
	allowColos map[string]bool,
	denyColos map[string]bool,
	geoFilter map[string]bool,
	retries int,
) *TunnelResult {
	if retries < 0 {
		retries = 0
	}
	for attempt := 0; attempt <= retries; attempt++ {
		if ctx.Err() != nil {
			return nil
		}
		res := benchmarkOnce(ctx, baseText, cand, runSpeed, dlBytes, dlTimeoutSec, mtu, allowColos, denyColos, geoFilter)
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

func round1(v float64) float64 { return float64(int(v*10+0.5)) / 10.0 }
func round2(v float64) float64 { return float64(int(v*100+0.5)) / 100.0 }
