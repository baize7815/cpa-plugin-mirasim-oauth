package cpa

import (
	"os"
	"path/filepath"
	"strings"
)

const (
	defaultAuthBaseURL  = "https://auth.mirasim.ai"
	defaultSiteBaseURL  = "https://mirasim.ai"
	defaultRelayBaseURL = "https://relay.mirasim.ai"
	defaultClientVer    = "0.0.857"
)

type PluginConfig struct {
	AuthDir           string
	ModelPrefix       string
	RelayBaseURL      string
	AuthBaseURL       string
	SiteBaseURL       string
	ClientVersion     string
	PublicBaseURL     string
	AutoConfirmDevice bool
}

func DefaultAuthDir() string {
	if env := strings.TrimSpace(os.Getenv("MIRASIM_HOME")); env != "" {
		return env
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".mirasim")
	}
	return ".mirasim"
}

func DefaultPluginConfig() PluginConfig {
	return PluginConfig{
		AuthDir:           DefaultAuthDir(),
		ModelPrefix:       "mirasim",
		RelayBaseURL:      defaultRelayBaseURL,
		AuthBaseURL:       defaultAuthBaseURL,
		SiteBaseURL:       defaultSiteBaseURL,
		ClientVersion:     defaultClientVer,
		PublicBaseURL:     "http://127.0.0.1:8317",
		AutoConfirmDevice: true,
	}
}

func ParsePluginConfig(raw []byte) PluginConfig {
	cfg := DefaultPluginConfig()
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "auth_dir":
			if v != "" {
				cfg.AuthDir = v
			}
		case "model_prefix":
			cfg.ModelPrefix = v
		case "base_url", "relay_base_url":
			if v != "" {
				cfg.RelayBaseURL = strings.TrimRight(v, "/")
			}
		case "auth_base_url":
			if v != "" {
				cfg.AuthBaseURL = strings.TrimRight(v, "/")
			}
		case "site_base_url":
			if v != "" {
				cfg.SiteBaseURL = strings.TrimRight(v, "/")
			}
		case "client_version":
			if v != "" {
				cfg.ClientVersion = v
			}
		case "public_base_url":
			if v != "" {
				cfg.PublicBaseURL = strings.TrimRight(v, "/")
			}
		case "auto_confirm_device":
			low := strings.ToLower(v)
			cfg.AutoConfirmDevice = low != "false" && low != "0" && low != "no"
		}
	}
	return cfg
}
