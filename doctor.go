package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

)

type DoctorStatus string

const (
	DoctorPass DoctorStatus = "PASS"
	DoctorWarn DoctorStatus = "WARN"
	DoctorFail DoctorStatus = "FAIL"
)

type DoctorCheck struct {
	Name    string       `json:"name"`
	Status  DoctorStatus `json:"status"`
	Message string       `json:"message"`
}

type DoctorReport struct {
	Timestamp string        `json:"timestamp"`
	Config    string        `json:"config"`
	Checks    []DoctorCheck `json:"checks"`
	Passed    int           `json:"passed"`
	Warnings  int           `json:"warnings"`
	Failures  int           `json:"failures"`
	OK        bool          `json:"ok"`
}

type DoctorRunner interface {
	LookPath(file string) (string, error)
	Run(ctx context.Context, timeout time.Duration, name string, args ...string) (string, int)
	Stat(path string) (os.FileInfo, error)
	ReadFile(path string) ([]byte, error)
	Geteuid() int
}

type SystemDoctorRunner struct{}

func (SystemDoctorRunner) LookPath(file string) (string, error) {
	return exec.LookPath(file)
}

func (SystemDoctorRunner) Run(ctx context.Context, timeout time.Duration, name string, args ...string) (string, int) {
	return runCmdCtx(ctx, timeout, name, args...)
}

func (SystemDoctorRunner) Stat(path string) (os.FileInfo, error) {
	return os.Stat(path)
}

func (SystemDoctorRunner) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func (SystemDoctorRunner) Geteuid() int {
	return os.Geteuid()
}

func checkDirWritable(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return fmt.Errorf("empty directory path")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".wt_doctor_*")
	if err != nil {
		return err
	}
	name := f.Name()
	_ = f.Close()
	return os.Remove(name)
}

func RunDoctor(ctx context.Context, runner DoctorRunner, confPath string, ipv6Mode string, nmName string) DoctorReport {
	if runner == nil {
		runner = SystemDoctorRunner{}
	}

	report := DoctorReport{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Config:    confPath,
	}

	add := func(name string, status DoctorStatus, msg string) {
		report.Checks = append(report.Checks, DoctorCheck{
			Name:    name,
			Status:  status,
			Message: msg,
		})
		switch status {
		case DoctorPass:
			report.Passed++
		case DoctorWarn:
			report.Warnings++
		case DoctorFail:
			report.Failures++
		}
	}

	// 1. Required and optional binaries
	requiredBins := []string{"wg-quick", "ip", "curl", "ping"}
	for _, bin := range requiredBins {
		if p, err := runner.LookPath(bin); err != nil {
			add("bin_"+bin, DoctorFail, fmt.Sprintf("missing required binary %q in PATH", bin))
		} else {
			add("bin_"+bin, DoctorPass, fmt.Sprintf("found %s", p))
		}
	}
	if p, err := runner.LookPath("nmcli"); err != nil {
		add("bin_nmcli", DoctorWarn, "nmcli not found in PATH; NetworkManager --apply integration unavailable")
	} else {
		add("bin_nmcli", DoctorPass, fmt.Sprintf("found %s", p))
	}

	// 2. Config file readability, permissions, and basic WireGuard syntax
	if info, err := runner.Stat(confPath); err != nil {
		add("config_file", DoctorFail, fmt.Sprintf("config %s not accessible: %v", confPath, err))
	} else if info.IsDir() {
		add("config_file", DoctorFail, fmt.Sprintf("config path %s is a directory", confPath))
	} else {
		mode := info.Mode().Perm()
		if mode&0o077 != 0 {
			add("config_perms", DoctorWarn, fmt.Sprintf("config %s has permissions %#o (recommend 0600)", confPath, mode))
		} else {
			add("config_perms", DoctorPass, fmt.Sprintf("config %s permissions %#o", confPath, mode))
		}
		if raw, err := runner.ReadFile(confPath); err != nil {
			add("config_syntax", DoctorFail, fmt.Sprintf("failed reading %s: %v", confPath, err))
		} else {
			txt := string(raw)
			hasInterface := strings.Contains(txt, "[Interface]")
			hasPeer := strings.Contains(txt, "[Peer]")
			hasPriv := strings.Contains(txt, "PrivateKey")
			hasPub := strings.Contains(txt, "PublicKey")
			if !hasInterface || !hasPeer || !hasPriv || !hasPub {
				add("config_syntax", DoctorFail, fmt.Sprintf("config %s missing required WireGuard sections/keys", confPath))
			} else {
				add("config_syntax", DoctorPass, fmt.Sprintf("config %s has [Interface], [Peer], PrivateKey, and PublicKey", confPath))
			}
		}
	}

	// 3. Privileges, /dev/net/tun, CAP_NET_ADMIN hint, and XDG directories
	euid := runner.Geteuid()
	if euid == 0 {
		add("privileges", DoctorPass, "running as root (euid=0); Stage 2 tunnel tests and --apply permitted")
	} else {
		add("privileges", DoctorWarn, fmt.Sprintf("running as euid=%d; Stage 1 probing works, sudo/CAP_NET_ADMIN required for Stage 2", euid))
	}

	if _, err := runner.Stat("/dev/net/tun"); err != nil {
		add("tun_device", DoctorWarn, fmt.Sprintf("/dev/net/tun not accessible: %v", err))
	} else {
		add("tun_device", DoctorPass, "/dev/net/tun present")
	}

	if _, err := runner.LookPath("capsh"); err == nil {
		if out, code := runner.Run(ctx, 3*time.Second, "capsh", "--print"); code == 0 && strings.Contains(out, "cap_net_admin") {
			add("cap_net_admin", DoctorPass, "CAP_NET_ADMIN detected via capsh")
		} else if euid == 0 {
			add("cap_net_admin", DoctorPass, "root euid implies CAP_NET_ADMIN")
		} else {
			add("cap_net_admin", DoctorWarn, "CAP_NET_ADMIN not confirmed in current capability set")
		}
	} else if euid == 0 {
		add("cap_net_admin", DoctorPass, "root euid implies CAP_NET_ADMIN")
	} else {
		add("cap_net_admin", DoctorWarn, "capsh unavailable; unable to verify CAP_NET_ADMIN directly")
	}

	dirs := resolveUserDirs()
	for label, dir := range map[string]string{
		"cache_dir":  dirs.Cache,
		"state_dir":  dirs.State,
		"config_dir": dirs.Config,
	} {
		if err := checkDirWritable(dir); err != nil {
			add(label, DoctorWarn, fmt.Sprintf("%s (%s) not writable: %v", label, dir, err))
		} else {
			add(label, DoctorPass, fmt.Sprintf("%s writable (%s)", label, filepath.Clean(dir)))
		}
	}

	// 3b. Offline WARP account check
	acctPath := defaultWarpAccountPath()
	if info, err := runner.Stat(acctPath); err != nil {
		add("warp_account", DoctorWarn, fmt.Sprintf("WARP account not found at %s (run: wtune register)", acctPath))
	} else if info.IsDir() {
		add("warp_account", DoctorFail, fmt.Sprintf("WARP account path %s is a directory", acctPath))
	} else {
		mode := info.Mode().Perm()
		if mode&0o077 != 0 {
			add("warp_account_perms", DoctorWarn, fmt.Sprintf("WARP account %s has permissions %#o (expected 0600)", acctPath, mode))
		} else {
			add("warp_account_perms", DoctorPass, fmt.Sprintf("WARP account %s permissions %#o", acctPath, mode))
		}
		if raw, err := runner.ReadFile(acctPath); err != nil {
			add("warp_account_read", DoctorFail, fmt.Sprintf("failed reading WARP account %s: %v", acctPath, err))
		} else {
			var acct Account
			if err := json.Unmarshal(raw, &acct); err != nil || acct.ID == "" || (acct.Interface.PrivateKey == "" && acct.Keys.PrivateKey == "") {
				add("warp_account_read", DoctorFail, fmt.Sprintf("WARP account %s is incomplete or malformed", acctPath))
			} else {
				add("warp_account_read", DoctorPass, "WARP account JSON ready (keys and ID present)")
			}
		}
	}

	// 4. Routing state, active WireGuard interfaces, and IPv6 mode
	if routeOut, code := runner.Run(ctx, 4*time.Second, "ip", "route", "show", "default"); code != 0 || strings.TrimSpace(routeOut) == "" {
		add("default_route_v4", DoctorWarn, "no IPv4 default route detected")
	} else {
		add("default_route_v4", DoctorPass, "IPv4 default route present")
	}

	ipv6Enabled, ipv6Err := resolveIPv6Mode(ipv6Mode)
	if ipv6Err != nil {
		add("ipv6_mode", DoctorFail, ipv6Err.Error())
	} else if route6Out, code := runner.Run(ctx, 4*time.Second, "ip", "-6", "route", "show", "default"); code != 0 || strings.TrimSpace(route6Out) == "" {
		if strings.EqualFold(strings.TrimSpace(ipv6Mode), "true") {
			add("ipv6_route", DoctorWarn, "ipv6=true requested, but no default IPv6 route detected")
		} else {
			add("ipv6_route", DoctorWarn, fmt.Sprintf("no IPv6 default route detected (ipv6 enabled=%v)", ipv6Enabled))
		}
	} else {
		add("ipv6_route", DoctorPass, fmt.Sprintf("IPv6 default route present (enabled=%v)", ipv6Enabled))
	}

	if wgOut, code := runner.Run(ctx, 4*time.Second, "ip", "-o", "link", "show", "type", "wireguard"); code == 0 && strings.TrimSpace(wgOut) != "" {
		var active []string
		for _, line := range strings.Split(strings.TrimSpace(wgOut), "\n") {
			parts := strings.Split(line, ":")
			if len(parts) >= 2 {
				name := strings.TrimSpace(parts[1])
				if idx := strings.Index(name, "@"); idx != -1 {
					name = name[:idx]
				}
				if name != "" {
					active = append(active, name)
				}
			}
		}
		if len(active) > 0 {
			msg := fmt.Sprintf("active WireGuard interface(s): %s (pass -allow-active-wg for Stage 2)", strings.Join(active, ", "))
			if nmName != "" && len(active) == 1 && active[0] == nmName {
				msg = fmt.Sprintf("active WireGuard interface %q matches -nm-name (pass -allow-active-wg for Stage 2)", active[0])
			}
			add("active_wg", DoctorWarn, msg)
		}
	} else {
		add("active_wg", DoctorPass, "no conflicting active WireGuard interfaces")
	}

	report.OK = report.Failures == 0
	return report
}

func RenderDoctorReport(report DoctorReport, format string, stdout io.Writer, stderr io.Writer) error {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "table", "text":
		for _, chk := range report.Checks {
			line := fmt.Sprintf("[%s] %-16s %s\n", chk.Status, chk.Name, chk.Message)
			if chk.Status == DoctorPass {
				_, _ = fmt.Fprint(stdout, line)
			} else {
				_, _ = fmt.Fprint(stderr, line)
			}
		}
		summary := fmt.Sprintf("Doctor summary: %d passed, %d warnings, %d failures (ok=%v)\n",
			report.Passed, report.Warnings, report.Failures, report.OK)
		if report.OK {
			_, _ = fmt.Fprint(stdout, summary)
		} else {
			_, _ = fmt.Fprint(stderr, summary)
		}
		return nil
	case "json":
		for _, chk := range report.Checks {
			if chk.Status == DoctorWarn {
				_, _ = fmt.Fprintf(stderr, "[WARN] %s: %s\n", chk.Name, chk.Message)
			}
		}
		enc, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, string(enc))
		return err
	default:
		return fmt.Errorf("unsupported doctor format %q (use table or json)", format)
	}
}
