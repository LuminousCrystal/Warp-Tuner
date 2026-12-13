package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

type stage1CacheFile struct {
	SavedAt time.Time     `json:"saved_at"`
	Results []ProbeResult `json:"results"`
}

func stage1CachePath() string {
	if dir, err := os.UserCacheDir(); err == nil && dir != "" {
		return filepath.Join(dir, "warp-tuner", "stage1.json")
	}
	return "/tmp/warp-tuner-stage1.json"
}

func saveStage1Cache(results []ProbeResult) error {
	path := stage1CachePath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	payload := stage1CacheFile{
		SavedAt: time.Now(),
		Results: results,
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func loadStage1Cache(maxAge time.Duration) ([]ProbeResult, time.Time, bool) {
	data, err := os.ReadFile(stage1CachePath())
	if err != nil {
		return nil, time.Time{}, false
	}
	var payload stage1CacheFile
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, time.Time{}, false
	}
	if len(payload.Results) == 0 || time.Since(payload.SavedAt) > maxAge {
		return nil, time.Time{}, false
	}
	return payload.Results, payload.SavedAt, true
}
