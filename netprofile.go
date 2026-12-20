package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type ReserveEndpoint struct {
	Endpoint  string    `json:"endpoint"`
	Port      int       `json:"port,omitempty"`
	MTU       string    `json:"mtu,omitempty"`
	Colo      string    `json:"colo,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`
}

type NetworkPin struct {
	Fingerprint string            `json:"fingerprint"`
	Endpoint    string            `json:"endpoint"`
	Port        int               `json:"port"`
	MTU         string            `json:"mtu"`
	Colo        string            `json:"colo"`
	UpdatedAt   time.Time         `json:"updated_at"`
	Reserves    []ReserveEndpoint `json:"reserves,omitempty"`
}

type PinStore struct {
	Pins map[string]NetworkPin `json:"pins"`
}

func (s *PinStore) UnmarshalJSON(data []byte) error {
	var wrapper struct {
		Pins map[string]json.RawMessage `json:"pins"`
	}
	if err := json.Unmarshal(data, &wrapper); err != nil {
		return err
	}
	s.Pins = make(map[string]NetworkPin, len(wrapper.Pins))
	for k, raw := range wrapper.Pins {
		var pin NetworkPin
		if err := json.Unmarshal(raw, &pin); err == nil {
			if pin.Fingerprint == "" {
				pin.Fingerprint = k
			}
			s.Pins[k] = pin
		}
	}
	return nil
}

type NetworkContext struct {
	Fingerprint string `json:"fingerprint"`
	GatewayIP   string `json:"gateway_ip"`
	NeighborMAC string `json:"neighbor_mac"`
	NMProfile   string `json:"nm_profile"`
	SSID        string `json:"ssid"`
	ASN         string `json:"asn"`
}

func defaultPinsPath() string {
	dirs := resolveUserDirs()
	if dirs.Config != "" {
		return filepath.Join(dirs.Config, "pins.json")
	}
	return "/tmp/warp-tuner-pins.json"
}

func detectDefaultGatewayIPv4(ctx context.Context) string {
	out, code := runCmdCtx(ctx, 3*time.Second, "ip", "-4", "route", "show", "default")
	if code != 0 {
		return ""
	}
	fields := strings.Fields(out)
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "via" {
			return strings.TrimSpace(fields[i+1])
		}
	}
	return ""
}

func detectNeighborMAC(ctx context.Context, gw string) string {
	if strings.TrimSpace(gw) == "" {
		return ""
	}
	out, code := runCmdCtx(ctx, 3*time.Second, "ip", "neigh", "show", gw)
	if code != 0 {
		return ""
	}
	macRe := regexp.MustCompile(`([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})`)
	if m := macRe.FindStringSubmatch(out); len(m) == 2 {
		return strings.ToLower(m[1])
	}
	return ""
}

func detectActiveNMConnection(ctx context.Context) (profile string, ssid string) {
	if _, err := exec.LookPath("nmcli"); err != nil {
		return "", ""
	}
	out, code := runCmdCtx(ctx, 3*time.Second, "nmcli", "-t", "-f", "NAME,TYPE,DEVICE", "connection", "show", "--active")
	if code != 0 {
		return "", ""
	}
	for _, line := range strings.Split(out, "\n") {
		parts := strings.Split(strings.TrimSpace(line), ":")
		if len(parts) < 2 {
			continue
		}
		if parts[1] == "802-11-wireless" || parts[1] == "wifi" {
			profile = parts[0]
			break
		}
		if profile == "" && parts[1] != "wireguard" {
			profile = parts[0]
		}
	}
	if profile != "" {
		wifiOut, wCode := runCmdCtx(ctx, 3*time.Second, "nmcli", "-t", "-f", "ACTIVE,SSID", "dev", "wifi")
		if wCode == 0 {
			for _, line := range strings.Split(wifiOut, "\n") {
				if strings.HasPrefix(line, "yes:") {
					ssid = strings.TrimPrefix(line, "yes:")
					break
				}
			}
		}
	}
	return profile, ssid
}

func lookupCachedASN(ctx context.Context, cacheDir string, gw string) string {
	cacheFile := ""
	if strings.TrimSpace(cacheDir) != "" {
		cacheFile = filepath.Join(cacheDir, "asn_cache.json")
	}
	type asnCache struct {
		ASN       string    `json:"asn"`
		UpdatedAt time.Time `json:"updated_at"`
	}
	if cacheFile != "" {
		if raw, err := os.ReadFile(cacheFile); err == nil {
			var ac asnCache
			if json.Unmarshal(raw, &ac) == nil && ac.ASN != "" && time.Since(ac.UpdatedAt) < 24*time.Hour {
				return ac.ASN
			}
		}
	}

	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "https://www.cloudflare.com/cdn-cgi/trace", nil)
	if err != nil {
		return ""
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	buf := make([]byte, 2048)
	n, _ := resp.Body.Read(buf)
	asn := ""
	for _, line := range strings.Split(string(buf[:n]), "\n") {
		if strings.HasPrefix(line, "ip=") {
			asn = strings.TrimSpace(strings.TrimPrefix(line, "ip="))
			break
		}
	}
	if asn != "" && cacheFile != "" {
		_ = os.MkdirAll(filepath.Dir(cacheFile), 0o700)
		if data, mErr := json.Marshal(asnCache{ASN: asn, UpdatedAt: time.Now().UTC()}); mErr == nil {
			_ = os.WriteFile(cacheFile, data, 0o600)
		}
	}
	_ = gw
	return asn
}

func DetectNetworkContext(ctx context.Context, enableASN bool) NetworkContext {
	dirs := resolveUserDirs()
	gw := detectDefaultGatewayIPv4(ctx)
	mac := detectNeighborMAC(ctx, gw)
	nmProf, ssid := detectActiveNMConnection(ctx)
	asn := ""
	if enableASN {
		asn = lookupCachedASN(ctx, dirs.Cache, gw)
	}

	raw := strings.Join([]string{
		"nm=" + nmProf,
		"ssid=" + ssid,
		"gw=" + gw,
		"mac=" + mac,
		"asn=" + asn,
	}, "|")
	sum := sha256.Sum256([]byte(raw))
	fp := hex.EncodeToString(sum[:8])

	return NetworkContext{
		Fingerprint: fp,
		GatewayIP:   gw,
		NeighborMAC: mac,
		NMProfile:   nmProf,
		SSID:        ssid,
		ASN:         asn,
	}
}

func LoadPinStore(path string) PinStore {
	store := PinStore{Pins: map[string]NetworkPin{}}
	if strings.TrimSpace(path) == "" {
		return store
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return store
	}
	var parsed PinStore
	if err := json.Unmarshal(raw, &parsed); err == nil && parsed.Pins != nil {
		return parsed
	}
	var legacyMap map[string]NetworkPin
	if err := json.Unmarshal(raw, &legacyMap); err == nil && len(legacyMap) > 0 {
		for k, pin := range legacyMap {
			if pin.Fingerprint == "" {
				pin.Fingerprint = k
			}
			store.Pins[k] = pin
		}
		return store
	}
	return store
}

func SavePinStore(path string, store PinStore) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	if store.Pins == nil {
		store.Pins = map[string]NetworkPin{}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func GetValidPin(path, fingerprint string, ttl time.Duration) (NetworkPin, bool) {
	if ttl <= 0 || strings.TrimSpace(fingerprint) == "" {
		return NetworkPin{}, false
	}
	store := LoadPinStore(path)
	pin, ok := store.Pins[fingerprint]
	if !ok || strings.TrimSpace(pin.Endpoint) == "" {
		return NetworkPin{}, false
	}
	if time.Since(pin.UpdatedAt) > ttl {
		return NetworkPin{}, false
	}
	return pin, true
}

func normalizeReserves(primaryEndpoint string, candidates []ReserveEndpoint, now time.Time, maxCount int) []ReserveEndpoint {
	if maxCount <= 0 {
		return nil
	}
	seen := map[string]bool{strings.TrimSpace(primaryEndpoint): true}
	out := make([]ReserveEndpoint, 0, maxCount)
	for _, r := range candidates {
		ep := strings.TrimSpace(r.Endpoint)
		if ep == "" || seen[ep] {
			continue
		}
		seen[ep] = true
		if r.Port == 0 {
			if _, portStr, err := net.SplitHostPort(ep); err == nil {
				if p, pErr := strconv.Atoi(portStr); pErr == nil {
					r.Port = p
				}
			}
		}
		if r.UpdatedAt.IsZero() {
			r.UpdatedAt = now
		}
		out = append(out, r)
		if len(out) >= maxCount {
			break
		}
	}
	return out
}

func UpsertPin(path string, pin NetworkPin) error {
	return UpsertPinWithReserves(path, pin, pin.Reserves)
}

func UpsertPinWithReserves(path string, pin NetworkPin, reserves []ReserveEndpoint) error {
	if strings.TrimSpace(pin.Fingerprint) == "" || strings.TrimSpace(pin.Endpoint) == "" {
		return nil
	}
	store := LoadPinStore(path)
	now := time.Now().UTC()
	pin.UpdatedAt = now
	if pin.Port == 0 {
		if _, portStr, err := net.SplitHostPort(pin.Endpoint); err == nil {
			if p, pErr := strconv.Atoi(portStr); pErr == nil {
				pin.Port = p
			}
		}
	}
	pin.Reserves = normalizeReserves(pin.Endpoint, reserves, now, 3)
	store.Pins[pin.Fingerprint] = pin
	return SavePinStore(path, store)
}

func (s PinStore) SortedKeys() []string {
	keys := make([]string, 0, len(s.Pins))
	for k := range s.Pins {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
