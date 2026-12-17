// SPDX-License-Identifier: AGPL-3.0-or-later

// Package config loads Vanguard's YAML config with environment overrides.
package config

import (
	"errors"
	"os"
	"strings"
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

	// PAM signs operators in with their Linux account on this host.
	PAM PAMConfig `yaml:"pam"`
}

// PAMConfig controls sign-in with the host's own accounts, like Webux:
// anyone who can log in to this server and is in Group may use Vanguard.
// 2FA is still required after the PAM check.
type PAMConfig struct {
	// Enabled turns on PAM sign-in. Local Vanguard accounts keep working.
	Enabled bool `yaml:"enabled"`
	// Service is the /etc/pam.d file to use (falls back to "login" if missing).
	Service string `yaml:"service"`
	// Group a Linux user must belong to (primary or supplementary) to sign in.
	Group string `yaml:"group"`
	// AdminGroup, if set, makes its members admins and every other member of
	// Group an operator, re-checked at each sign-in. If empty, new PAM users
	// get DefaultRole once and admins can change it on the Operators page.
	AdminGroup string `yaml:"admin_group"`
	// DefaultRole for new PAM users when AdminGroup is empty: admin or operator.
	DefaultRole string `yaml:"default_role"`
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
	if v := os.Getenv("VANGUARD_PAM_ENABLED"); v != "" {
		cfg.PAM.Enabled = v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
	}
	if v := os.Getenv("VANGUARD_PAM_SERVICE"); v != "" {
		cfg.PAM.Service = v
	}
	if v := os.Getenv("VANGUARD_PAM_GROUP"); v != "" {
		cfg.PAM.Group = v
	}
	if v, ok := os.LookupEnv("VANGUARD_PAM_ADMIN_GROUP"); ok {
		cfg.PAM.AdminGroup = v
	}
	if v := os.Getenv("VANGUARD_PAM_DEFAULT_ROLE"); v != "" {
		cfg.PAM.DefaultRole = v
	}
	if cfg.PAM.Enabled {
		if cfg.PAM.Group == "" {
			return nil, errors.New("pam.group must be set when pam.enabled is true")
		}
		if cfg.PAM.Service == "" {
			cfg.PAM.Service = "vanguard"
		}
		if cfg.PAM.DefaultRole != "admin" && cfg.PAM.DefaultRole != "operator" {
			return nil, errors.New("pam.default_role must be admin or operator")
		}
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
		PAM: PAMConfig{
			Enabled:     true,
			Service:     "vanguard",
			Group:       "webux",
			DefaultRole: "admin",
		},
	}
}
