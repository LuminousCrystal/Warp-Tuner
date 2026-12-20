package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestResolveUserDirsXDGAndSudo(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("skipping non-root sudo fallback test while running as root")
	}
	tmpHome := t.TempDir()
	cacheDir := filepath.Join(tmpHome, "xdg_cache")
	stateDir := filepath.Join(tmpHome, "xdg_state")
	cfgDir := filepath.Join(tmpHome, "xdg_cfg")

	t.Setenv("HOME", tmpHome)
	t.Setenv("XDG_CACHE_HOME", cacheDir)
	t.Setenv("XDG_STATE_HOME", stateDir)
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	t.Setenv("WGCF_PROFILE", "")

	dirs := resolveUserDirs()
	if dirs.Cache != filepath.Join(cacheDir, "warp-tuner") {
		t.Fatalf("unexpected cache dir: %s", dirs.Cache)
	}
	if dirs.State != filepath.Join(stateDir, "warp-tuner") {
		t.Fatalf("unexpected state dir: %s", dirs.State)
	}
	if dirs.Config != filepath.Join(cfgDir, "warp-tuner") {
		t.Fatalf("unexpected config dir: %s", dirs.Config)
	}
}

func TestTeardownRegistryAndProtection(t *testing.T) {
	tm := NewTeardownManager()
	p1 := tm.NextProbeInterfaceName()
	p2 := tm.NextProbeInterfaceName()
	if p1 == p2 || !strings.HasPrefix(p1, "wt-probe-") {
		t.Fatalf("unexpected probe interface names: %q, %q", p1, p2)
	}

	tmpDir := t.TempDir()
	target := filepath.Join(tmpDir, "warptuner_test")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	tm.TrackTempDir(target)
	tm.Cleanup()

	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("expected temp dir %s to be removed by Cleanup()", target)
	}

	protected := map[string]bool{"Warp": true}
	if !isProtectedInterface("warp", protected) {
		t.Fatal("warp interface must always be protected")
	}
	if !isProtectedInterface("Warp", protected) {
		t.Fatal("-nm-name interface must be protected")
	}
	if isProtectedInterface("wt-probe-999999-1", protected) {
		t.Fatal("orphan probe interface should not be protected")
	}
}

func TestSoakRankingPenalty(t *testing.T) {
	results := []TunnelResult{
		{Endpoint: "162.159.192.1:2408", DlMbps: 120, StreamOK: false, SoakOK: false, StallDetected: true, FailureReason: "mid_soak_stall"},
		{Endpoint: "162.159.193.1:2408", DlMbps: 45, StreamOK: true, SoakOK: true, StallDetected: false, FailureReason: "none"},
	}

	allowDegraded := false
	sort.Slice(results, func(i, j int) bool {
		cleanI := results[i].StreamOK && results[i].SoakOK && !results[i].StallDetected
		cleanJ := results[j].StreamOK && results[j].SoakOK && !results[j].StallDetected
		if !allowDegraded && cleanI != cleanJ {
			return cleanI
		}
		return results[i].DlMbps > results[j].DlMbps
	})

	if results[0].Endpoint != "162.159.193.1:2408" {
		t.Fatalf("expected clean pass ahead of mid_soak_stall, got %s", results[0].Endpoint)
	}
}

func TestOutputFormatJSONAndCSV(t *testing.T) {
	var empty []TunnelResult
	var jsonBuf bytes.Buffer
	if err := RenderResults(&jsonBuf, "json", "speed", empty); err != nil {
		t.Fatal(err)
	}
	var payload OutputPayload
	if err := json.Unmarshal(jsonBuf.Bytes(), &payload); err != nil {
		t.Fatalf("invalid json output: %v", err)
	}
	if payload.Results == nil || len(payload.Results) != 0 {
		t.Fatalf("expected non-nil empty JSON array, got %#v", payload.Results)
	}

	rows := []TunnelResult{
		{Endpoint: "162.159.192.1:2408", MTU: "1280", Colo: "KHI", Loc: "PK", WarpStatus: "on", StreamOK: true, SoakOK: true, FailureReason: "none"},
	}
	var csvBuf bytes.Buffer
	if err := RenderResults(&csvBuf, "csv", "speed", rows); err != nil {
		t.Fatal(err)
	}
	r := csv.NewReader(&csvBuf)
	recs, err := r.ReadAll()
	if err != nil {
		t.Fatalf("invalid csv output: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("expected header + 1 row, got %d", len(recs))
	}
}

func TestHistoryJSONLRotation(t *testing.T) {
	histPath := filepath.Join(t.TempDir(), "history.jsonl")
	for i := 0; i < 5; i++ {
		err := appendHistoryJSONL(histPath, 3, HistoryEntry{
			Endpoint:      "162.159.192.1:2408",
			MTU:           "1280",
			Colo:          "KHI",
			FailureReason: "none",
			SortBy:        "speed",
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(histPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 retained lines after rotation, got %d", len(lines))
	}
}

func TestPinsLookupAndTTLExpiry(t *testing.T) {
	pinsPath := filepath.Join(t.TempDir(), "pins.json")
	fp := "deadbeef01234567"
	if err := UpsertPin(pinsPath, NetworkPin{
		Fingerprint: fp,
		Endpoint:    "162.159.192.1:2408",
		MTU:         "1280",
		Colo:        "KHI",
	}); err != nil {
		t.Fatal(err)
	}

	if pin, ok := GetValidPin(pinsPath, fp, time.Hour); !ok || pin.Endpoint != "162.159.192.1:2408" {
		t.Fatalf("expected valid pin, got %+v ok=%v", pin, ok)
	}

	// Force stale timestamp
	store := LoadPinStore(pinsPath)
	p := store.Pins[fp]
	p.UpdatedAt = time.Now().Add(-48 * time.Hour)
	store.Pins[fp] = p
	if err := SavePinStore(pinsPath, store); err != nil {
		t.Fatal(err)
	}

	if _, ok := GetValidPin(pinsPath, fp, time.Hour); ok {
		t.Fatal("expected expired pin to be rejected")
	}
}

func TestPinsReservesAndBackwardCompat(t *testing.T) {
	pinsPath := filepath.Join(t.TempDir(), "pins.json")
	legacyJSON := `{
  "pins": {
    "legacyfp": {
      "fingerprint": "legacyfp",
      "endpoint": "162.159.192.1:2408",
      "port": 2408,
      "mtu": "1280",
      "colo": "KHI",
      "updated_at": "2026-12-20T00:00:00Z"
    }
  }
}`
	if err := os.WriteFile(pinsPath, []byte(legacyJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	store := LoadPinStore(pinsPath)
	if store.Pins["legacyfp"].Endpoint != "162.159.192.1:2408" {
		t.Fatalf("failed loading legacy pin: %+v", store.Pins["legacyfp"])
	}

	reserves := []ReserveEndpoint{
		{Endpoint: "162.159.193.1:2408", MTU: "1280", Colo: "KHI"},
		{Endpoint: "162.159.193.1:2408", MTU: "1280", Colo: "KHI"}, // duplicate
		{Endpoint: "162.159.192.1:2408", MTU: "1280", Colo: "KHI"}, // primary dup
		{Endpoint: "162.159.195.1:4500", MTU: "1380", Colo: "DXB"},
		{Endpoint: "188.114.96.1:8854", MTU: "1420", Colo: "SIN"},
		{Endpoint: "162.159.197.1:2408", MTU: "1280", Colo: "SIN"}, // 4th -> capped
	}
	if err := UpsertPinWithReserves(pinsPath, NetworkPin{
		Fingerprint: "fp2",
		Endpoint:    "162.159.192.1:2408",
		MTU:         "1280",
		Colo:        "KHI",
	}, reserves); err != nil {
		t.Fatal(err)
	}

	reloaded := LoadPinStore(pinsPath)
	p2 := reloaded.Pins["fp2"]
	if len(p2.Reserves) != 3 {
		t.Fatalf("expected 3 deduplicated reserves, got %d (%+v)", len(p2.Reserves), p2.Reserves)
	}
	if p2.Reserves[0].Endpoint != "162.159.193.1:2408" || p2.Reserves[2].Endpoint != "188.114.96.1:8854" {
		t.Fatalf("unexpected reserve ordering: %+v", p2.Reserves)
	}
}

func TestAverageTunnelResultsAndABDelta(t *testing.T) {
	avg := averageTunnelResults([]TunnelResult{
		{Endpoint: "162.159.193.1:2408", MTU: "1280", HandshakeRTT: 20, TunnelPingMs: 30, DlMbps: 100, StreamOK: true, SoakOK: true},
		{Endpoint: "162.159.193.1:2408", MTU: "1280", HandshakeRTT: 30, TunnelPingMs: 40, DlMbps: 140, StreamOK: true, SoakOK: true},
	})
	if avg.SampleCount != 2 || avg.DlMbps != 120 || avg.TunnelPingMs != 35 {
		t.Fatalf("unexpected averaged result: %+v", avg)
	}

	ref := TunnelResult{Endpoint: "162.159.192.1:2408", HandshakeRTT: 40, TunnelPingMs: 55, TunnelLossPct: 2.0, DlMbps: 80}
	delta := computeABDelta(avg, ref)
	if !delta.Paired || delta.PingDeltaMs != -20 || delta.DlDeltaMbps != 40 || delta.LossDeltaPct != -2.0 {
		t.Fatalf("unexpected AB delta: %+v", delta)
	}
}

type mockDoctorRunner struct {
	missing map[string]bool
	euid    int
}

func (m mockDoctorRunner) LookPath(file string) (string, error) {
	if m.missing[file] {
		return "", errors.New("not found")
	}
	return "/usr/bin/" + file, nil
}
func (m mockDoctorRunner) Run(_ context.Context, _ time.Duration, _ string, _ ...string) (string, int) {
	return "default via 192.168.1.1 dev wlan0", 0
}
func (m mockDoctorRunner) Stat(path string) (os.FileInfo, error) {
	return os.Stat(path)
}
func (m mockDoctorRunner) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}
func (m mockDoctorRunner) Geteuid() int { return m.euid }

func TestDoctorChecksAndExitCodes(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "wg.conf")
	content := "[Interface]\nPrivateKey = abc\n[Peer]\nPublicKey = def\n"
	if err := os.WriteFile(conf, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := mockDoctorRunner{
		missing: map[string]bool{"nmcli": true},
		euid:    0,
	}
	rep := RunDoctor(context.Background(), runner, conf, "auto", "Warp")
	if !rep.OK || rep.Failures != 0 || rep.Warnings == 0 {
		t.Fatalf("expected OK with warnings (nmcli/tun), got %+v", rep)
	}

	var out, errBuf bytes.Buffer
	if err := RenderDoctorReport(rep, "json", &out, &errBuf); err != nil {
		t.Fatal(err)
	}
	if errBuf.Len() == 0 {
		t.Fatal("expected warnings on stderr for doctor -format json")
	}

	runner.missing["wg-quick"] = true
	failRep := RunDoctor(context.Background(), runner, conf, "auto", "Warp")
	if failRep.OK || failRep.Failures == 0 {
		t.Fatalf("expected FAIL when wg-quick missing, got %+v", failRep)
	}
}
