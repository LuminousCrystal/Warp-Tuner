package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type HistoryEntry struct {
	Timestamp     string  `json:"timestamp"`
	NetworkKey    string  `json:"network_key"`
	Endpoint      string  `json:"endpoint"`
	MTU           string  `json:"mtu"`
	Colo          string  `json:"colo"`
	Loc           string  `json:"loc"`
	HandshakeRTT  float64 `json:"handshake_rtt_ms"`
	ProbeLossPct  float64 `json:"probe_loss_pct"`
	TunnelPingMs  float64 `json:"tunnel_ping_ms"`
	PingP50Ms     float64 `json:"ping_p50_ms,omitempty"`
	PingP95Ms     float64 `json:"ping_p95_ms,omitempty"`
	LoadedJitter  float64 `json:"loaded_jitter_ms,omitempty"`
	TunnelLossPct float64 `json:"tunnel_loss_pct"`
	DlMbps        float64 `json:"dl_mbps"`
	UploadMbps    float64 `json:"upload_mbps,omitempty"`
	StreamOK      bool    `json:"stream_ok"`
	SoakOK        bool    `json:"soak_ok"`
	SoakDrops     int     `json:"soak_drops,omitempty"`
	StallDetected bool    `json:"stall_detected,omitempty"`
	FailureReason string  `json:"failure_reason"`
	Applied       bool    `json:"applied"`
	SortBy        string  `json:"sort_by"`
}

func defaultHistoryJSONLPath() string {
	dirs := resolveUserDirs()
	if dirs.State != "" {
		return filepath.Join(dirs.State, "history.jsonl")
	}
	return "/tmp/warp-tuner-history.jsonl"
}

func deriveNetworkKey(enableIPv6 bool, geoFilter string, allowColo string, fingerprint string) string {
	parts := []string{fmt.Sprintf("ipv6=%t", enableIPv6)}
	if strings.TrimSpace(fingerprint) != "" {
		parts = append(parts, "net="+strings.TrimSpace(fingerprint))
	}
	if strings.TrimSpace(geoFilter) != "" {
		parts = append(parts, "geo="+strings.ToUpper(strings.TrimSpace(geoFilter)))
	}
	if strings.TrimSpace(allowColo) != "" {
		parts = append(parts, "colo="+strings.ToUpper(strings.TrimSpace(allowColo)))
	}
	return strings.Join(parts, ";")
}

func appendHistoryJSONL(path string, maxLines int, entry HistoryEntry) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	if entry.Timestamp == "" {
		entry.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}

	lineBytes, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	line := string(lineBytes) + "\n"

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(line); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	if maxLines > 0 {
		return rotateHistoryJSONL(path, maxLines)
	}
	return nil
}

func rotateHistoryJSONL(path string, maxLines int) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	var lines []string
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		s := strings.TrimSpace(scanner.Text())
		if s != "" {
			lines = append(lines, s)
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}

	if len(lines) <= maxLines {
		return nil
	}
	kept := lines[len(lines)-maxLines:]
	tmpPath := path + ".tmp"
	content := strings.Join(kept, "\n") + "\n"
	if err := os.WriteFile(tmpPath, []byte(content), 0o600); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}
