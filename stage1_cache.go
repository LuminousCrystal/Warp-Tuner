package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type stage1CacheFile struct {
	SavedAt  time.Time     `json:"saved_at"`
	CacheKey string        `json:"cache_key"`
	Results  []ProbeResult `json:"results"`
}

func computeStage1CacheKey(
	enableIPv6 bool,
	ports []int,
	maxLoss, minRTTMs, maxRTTMs, maxJitterMs float64,
	ipFile string,
) string {
	sortedPorts := append([]int(nil), ports...)
	sort.Ints(sortedPorts)
	portStrs := make([]string, len(sortedPorts))
	for i, p := range sortedPorts {
		portStrs[i] = strconv.Itoa(p)
	}

	ipFileSig := ""
	cleanIPFile := strings.TrimSpace(ipFile)
	if cleanIPFile != "" {
		absPath, err := filepath.Abs(cleanIPFile)
		if err != nil {
			absPath = filepath.Clean(cleanIPFile)
		}
		if info, err := os.Stat(absPath); err == nil {
			ipFileSig = fmt.Sprintf("%s:%d:%d", absPath, info.Size(), info.ModTime().UnixNano())
		} else {
			ipFileSig = absPath + ":missing"
		}
	}

	payload := strings.Join([]string{
		fmt.Sprintf("ipv6=%t", enableIPv6),
		"ports=" + strings.Join(portStrs, ","),
		fmt.Sprintf("maxLoss=%.6f", maxLoss),
		fmt.Sprintf("minRTT=%.6f", minRTTMs),
		fmt.Sprintf("maxRTT=%.6f", maxRTTMs),
		fmt.Sprintf("maxJitter=%.6f", maxJitterMs),
		"ipFile=" + ipFileSig,
	}, "|")

	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

func stage1CachePath() string {
	dirs := resolveUserDirs()
	if dirs.Cache != "" {
		return filepath.Join(dirs.Cache, "stage1.json")
	}
	return "/tmp/warp-tuner-stage1.json"
}

func saveStage1Cache(cacheKey string, results []ProbeResult) error {
	path := stage1CachePath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	payload := stage1CacheFile{
		SavedAt:  time.Now(),
		CacheKey: cacheKey,
		Results:  results,
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func loadStage1Cache(expectedKey string, maxAge time.Duration) ([]ProbeResult, time.Time, bool) {
	data, err := os.ReadFile(stage1CachePath())
	if err != nil {
		return nil, time.Time{}, false
	}
	var payload stage1CacheFile
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, time.Time{}, false
	}
	if payload.CacheKey == "" || payload.CacheKey != expectedKey {
		return nil, time.Time{}, false
	}
	if len(payload.Results) == 0 || time.Since(payload.SavedAt) > maxAge {
		return nil, time.Time{}, false
	}
	return payload.Results, payload.SavedAt, true
}
