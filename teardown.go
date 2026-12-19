package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type TeardownManager struct {
	mu         sync.Mutex
	interfaces []string
	tempDirs   []string
	seq        int
}

func NewTeardownManager() *TeardownManager {
	return &TeardownManager{}
}

func (tm *TeardownManager) NextProbeInterfaceName() string {
	tm.mu.Lock()
	tm.seq++
	seq := tm.seq
	name := fmt.Sprintf("wt-probe-%d-%d", os.Getpid(), seq)
	tm.interfaces = append(tm.interfaces, name)
	tm.mu.Unlock()
	return name
}

func (tm *TeardownManager) TrackInterface(name string) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	tm.mu.Lock()
	for _, existing := range tm.interfaces {
		if existing == name {
			tm.mu.Unlock()
			return
		}
	}
	tm.interfaces = append(tm.interfaces, name)
	tm.mu.Unlock()
}

func (tm *TeardownManager) TrackTempDir(dir string) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return
	}
	tm.mu.Lock()
	for _, existing := range tm.tempDirs {
		if existing == dir {
			tm.mu.Unlock()
			return
		}
	}
	tm.tempDirs = append(tm.tempDirs, dir)
	tm.mu.Unlock()
}

func (tm *TeardownManager) Cleanup() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	tm.mu.Lock()
	ifaces := append([]string(nil), tm.interfaces...)
	dirs := append([]string(nil), tm.tempDirs...)
	tm.interfaces = nil
	tm.tempDirs = nil
	tm.mu.Unlock()

	for i := len(ifaces) - 1; i >= 0; i-- {
		ifName := ifaces[i]
		if ifName == "" || ifName == "warp" {
			continue
		}
		confPath := filepath.Join("/etc/wireguard", ifName+".conf")
		if _, err := os.Stat(confPath); err == nil {
			_, _ = runCmdCtx(ctx, 8*time.Second, "wg-quick", "down", confPath)
		}
		if _, code := runCmdCtx(ctx, 3*time.Second, "ip", "link", "show", "dev", ifName); code == 0 {
			_, _ = runCmdCtx(ctx, 5*time.Second, "ip", "link", "del", "dev", ifName)
		}
	}

	for i := len(dirs) - 1; i >= 0; i-- {
		d := dirs[i]
		if d == "" {
			continue
		}
		confPath := filepath.Join(d, "wt_bench.conf")
		if _, err := os.Stat(confPath); err == nil {
			_, _ = runCmdCtx(ctx, 8*time.Second, "wg-quick", "down", confPath)
		}
		_ = os.RemoveAll(d)
	}
}

func isProtectedInterface(name string, protected map[string]bool) bool {
	if name == "" {
		return true
	}
	if name == "warp" {
		return true
	}
	if protected[name] {
		return true
	}
	return false
}

func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	_, err := os.Stat(filepath.Join("/proc", strconv.Itoa(pid)))
	return err == nil
}

func (tm *TeardownManager) SweepOrphans(ctx context.Context, protectedNames ...string) {
	if os.Geteuid() != 0 {
		return
	}
	protected := map[string]bool{"warp": true}
	for _, p := range protectedNames {
		if strings.TrimSpace(p) != "" {
			protected[strings.TrimSpace(p)] = true
		}
	}

	out, code := runCmdCtx(ctx, 4*time.Second, "ip", "-o", "link", "show")
	if code != 0 || strings.TrimSpace(out) == "" {
		return
	}

	probeRe := regexp.MustCompile(`^wt-probe-(\d+)-\d+$`)
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 2 {
			continue
		}
		ifName := strings.TrimSpace(fields[1])
		if idx := strings.Index(ifName, "@"); idx != -1 {
			ifName = ifName[:idx]
		}
		if isProtectedInterface(ifName, protected) {
			continue
		}

		if ifName == "wt_bench" {
			fmt.Fprintf(os.Stderr, "[!] Sweeping orphaned bench interface %s\n", ifName)
			_, _ = runCmd(8*time.Second, "ip", "link", "del", "dev", ifName)
			continue
		}

		if m := probeRe.FindStringSubmatch(ifName); len(m) == 2 {
			pid, err := strconv.Atoi(m[1])
			if err == nil && pid != os.Getpid() && !pidAlive(pid) {
				fmt.Fprintf(os.Stderr, "[!] Sweeping orphaned probe interface %s (dead PID %d)\n", ifName, pid)
				_, _ = runCmd(8*time.Second, "ip", "link", "del", "dev", ifName)
			}
		}
	}

	tmpEntries, err := os.ReadDir("/tmp")
	if err != nil {
		return
	}
	for _, entry := range tmpEntries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "warptuner_") {
			continue
		}
		fullPath := filepath.Join("/tmp", entry.Name())
		info, statErr := entry.Info()
		if statErr != nil {
			continue
		}
		if time.Since(info.ModTime()) > 2*time.Hour {
			_ = os.RemoveAll(fullPath)
		}
	}
}
