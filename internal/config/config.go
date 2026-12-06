// SPDX-License-Identifier: AGPL-3.0-or-later

// Package config loads Vanguard's YAML config with environment overrides.
package config

import (
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Config holds all runtime configuration for Vanguard.
type Config struct {
	ListenAddr  string `yaml:"listen_addr"`
	DataDir     string `yaml:"data_dir"`
	TLSCertFile string `yaml:"tls_cert_file"`
	TLSKeyFile  string `yaml:"tls_key_file"`

	// PollInterval is how often each enrolled Webux node is polled.
	PollInterval time.Duration `yaml:"poll_interval"`

	Session SessionConfig `yaml:"session"`
}

// SessionConfig controls operator session lifetime.
type SessionConfig struct {
	// IdleTimeout ends a session after this long without a request.
	IdleTimeout time.Duration `yaml:"idle_timeout"`
	// MaxLifetime ends a session this long after login, regardless of activity.
	MaxLifetime time.Duration `yaml:"max_lifetime"`
}

// Load reads config from a YAML file (missing file = defaults), then
// overlays VANGUARD_* environment variables.
func Load(path string) (*Config, error) {
	cfg := Defaults()

	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if err == nil {
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return nil, err
		}
	}

	if v := os.Getenv("VANGUARD_LISTEN_ADDR"); v != "" {
		cfg.ListenAddr = v
	}
	if v := os.Getenv("VANGUARD_DATA_DIR"); v != "" {
		cfg.DataDir = v
	}
	return cfg, nil
}

// Defaults returns the built-in configuration.
func Defaults() *Config {
	return &Config{
		ListenAddr:   ":9443",
		DataDir:      "/var/lib/vanguard",
		PollInterval: 60 * time.Second,
		Session: SessionConfig{
			IdleTimeout: 30 * time.Minute,
			MaxLifetime: 12 * time.Hour,
		},
	}
}
