package main

import (
	"os"
	"os/user"
	"path/filepath"
	"strings"
)

type UserDirs struct {
	Home     string
	Cache    string
	State    string
	Config   string
	IsSudo   bool
	SudoUser string
}

func resolveUserDirs() UserDirs {
	home := ""
	isSudo := os.Geteuid() == 0
	sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER"))

	if isSudo && sudoUser != "" && sudoUser != "root" {
		if u, err := user.Lookup(sudoUser); err == nil && u.HomeDir != "" {
			home = filepath.Clean(u.HomeDir)
		} else {
			candidate := filepath.Join("/home", sudoUser)
			if info, err := os.Stat(candidate); err == nil && info.IsDir() {
				home = candidate
			}
		}
	}

	if home == "" {
		if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
			home = filepath.Clean(h)
		} else if envHome := strings.TrimSpace(os.Getenv("HOME")); envHome != "" {
			home = filepath.Clean(envHome)
		} else if isSudo {
			home = "/root"
		} else {
			home = "/tmp"
		}
	}

	cacheBase := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME"))
	if cacheBase == "" || (isSudo && !filepath.HasPrefix(filepath.Clean(cacheBase), home)) {
		if isSudo && sudoUser != "" && sudoUser != "root" {
			cacheBase = filepath.Join(home, ".cache")
		} else if cacheBase == "" {
			cacheBase = filepath.Join(home, ".cache")
		}
	}
	cacheBase = filepath.Clean(cacheBase)

	stateBase := strings.TrimSpace(os.Getenv("XDG_STATE_HOME"))
	if stateBase == "" || (isSudo && !filepath.HasPrefix(filepath.Clean(stateBase), home)) {
		stateBase = filepath.Join(home, ".local", "state")
	}
	stateBase = filepath.Clean(stateBase)

	configBase := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME"))
	if configBase == "" || (isSudo && !filepath.HasPrefix(filepath.Clean(configBase), home)) {
		configBase = filepath.Join(home, ".config")
	}
	configBase = filepath.Clean(configBase)

	return UserDirs{
		Home:     home,
		Cache:    filepath.Join(cacheBase, "warp-tuner"),
		State:    filepath.Join(stateBase, "warp-tuner"),
		Config:   filepath.Join(configBase, "warp-tuner"),
		IsSudo:   isSudo,
		SudoUser: sudoUser,
	}
}

func defaultWGConfigPath() string {
	if envPath := strings.TrimSpace(os.Getenv("WGCF_PROFILE")); envPath != "" {
		return envPath
	}

	dirs := resolveUserDirs()
	candidates := []string{
		filepath.Join(dirs.Home, "Wireguard", "wgcf-profile.conf"),
		filepath.Join(dirs.Home, "wireguard", "wgcf-profile.conf"),
		filepath.Join(dirs.Home, "wgcf-profile.conf"),
		filepath.Join(dirs.Config, "wireguard", "wgcf-profile.conf"),
		filepath.Join(dirs.Config, "wgcf", "wgcf-profile.conf"),
		filepath.Join(dirs.Home, ".config", "wireguard", "wgcf-profile.conf"),
		filepath.Join(dirs.Home, ".config", "wgcf", "wgcf-profile.conf"),
		"/etc/wireguard/wgcf-profile.conf",
		"/etc/wireguard/warp.conf",
	}

	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}

	return candidates[0]
}

func defaultOutputPath(filename string) string {
	dirs := resolveUserDirs()
	if dirs.Home != "" && dirs.Home != "/tmp" {
		return filepath.Join(dirs.Home, "Wireguard", filename)
	}
	return filepath.Join("/tmp", filename)
}
