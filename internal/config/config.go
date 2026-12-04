// Package config loads the daemon configuration. Parsing is strict (unknown keys are errors, so a secret
// pasted into the wrong field is rejected, not ignored) and secrets are only ever referenced, never inlined.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"

	"xfer/internal/policy"
)

type Backend struct {
	Type            string `json:"type"` // "http" (mock or compatible) or "xcloud" (the xcloud control plane, upload only)
	URL             string `json:"url"`
	StorageDial     string `json:"storage_dial,omitempty"` // xcloud only, test clusters: connect storage PUTs to host:port, keep the presigned Host
	TokenFile       string `json:"token_file,omitempty"`
	TokenEnv        string `json:"token_env,omitempty"`
	TokenCredential string `json:"token_credential,omitempty"` // systemd LoadCredential= name
}

type TLS struct {
	Cert     string `json:"cert"`
	Key      string `json:"key"`
	ClientCA string `json:"client_ca"`
}

type Config struct {
	Mode         policy.Mode `json:"mode"`
	StateDir     string      `json:"state_dir"`
	Listen       string      `json:"listen"`
	SocketMode   string      `json:"socket_mode,omitempty"`
	AllowedUIDs  []int       `json:"allowed_uids,omitempty"`
	AllowedRoots []string    `json:"allowed_roots"`
	Backend      Backend     `json:"backend"`

	Workers           int     `json:"workers,omitempty"`
	MaxActive         int     `json:"max_active,omitempty"`
	MemoryBudgetMB    int     `json:"memory_budget_mb,omitempty"`
	ChunkSizeMB       int     `json:"chunk_size_mb,omitempty"`
	UploadBPS         int64   `json:"upload_bps,omitempty"`
	DownloadBPS       int64   `json:"download_bps,omitempty"`
	AllowSourceDelete bool    `json:"allow_source_delete,omitempty"`
	AllowRemoteDelete bool    `json:"allow_remote_delete,omitempty"`
	DefaultExpiryH    int     `json:"default_expiry_hours,omitempty"`
	MaxExpiryH        int     `json:"max_expiry_hours,omitempty"`
	RateLimitPerSec   float64 `json:"rate_limit_per_sec,omitempty"`
	StallTimeoutS     int     `json:"stall_timeout_s,omitempty"`
	CleanupDays       int     `json:"cleanup_days,omitempty"`

	AuditLog   string                  `json:"audit_log,omitempty"`
	TLS        *TLS                    `json:"tls,omitempty"`
	Privileged policy.PrivilegedConfig `json:"privileged,omitempty"`
	PolicyFile string                  `json:"policy_file,omitempty"`
}

// Load reads and strictly validates the config file. A group- or world-writable config is refused.
func Load(path string) (*Config, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("config %s is writable by group or others (mode %o); fix with chmod 640", path, st.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

func Parse(b []byte) (*Config, error) {
	var c Config
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("config: trailing data")
	}
	if c.Mode == "" {
		c.Mode = policy.ModeUnprivileged
	}
	if c.Mode != policy.ModeUnprivileged && c.Mode != policy.ModePrivileged {
		return nil, fmt.Errorf("config: unknown mode %q", c.Mode)
	}
	if c.StateDir == "" || !filepath.IsAbs(c.StateDir) {
		return nil, errors.New("config: state_dir must be an absolute path")
	}
	if c.Listen == "" {
		c.Listen = "unix://" + filepath.Join(c.StateDir, "run", "xferd.sock")
	}
	if len(c.AllowedRoots) == 0 && c.Mode == policy.ModeUnprivileged {
		return nil, errors.New("config: allowed_roots is required (no default folder access)")
	}
	if c.Backend.Type == "" {
		c.Backend.Type = "http"
	}
	if (c.Backend.Type != "http" && c.Backend.Type != "xcloud") || c.Backend.URL == "" {
		return nil, errors.New("config: backend.type must be \"http\" or \"xcloud\" with a url")
	}
	if c.Backend.StorageDial != "" {
		if c.Backend.Type != "xcloud" {
			return nil, errors.New("config: backend.storage_dial is only for type \"xcloud\"")
		}
		if _, _, err := net.SplitHostPort(c.Backend.StorageDial); err != nil {
			return nil, fmt.Errorf("config: backend.storage_dial must be host:port: %w", err)
		}
	}
	n := 0
	for _, s := range []string{c.Backend.TokenFile, c.Backend.TokenEnv, c.Backend.TokenCredential} {
		if s != "" {
			n++
		}
	}
	if n != 1 {
		return nil, errors.New("config: exactly one of backend.token_file, token_env, token_credential is required")
	}
	return &c, nil
}

// BackendToken resolves the backend credential from a file (mode 0600/0400), an environment variable or a systemd credential.
func (c *Config) BackendToken() (string, error) {
	switch {
	case c.Backend.TokenCredential != "":
		dir := os.Getenv("CREDENTIALS_DIRECTORY")
		if dir == "" || strings.ContainsAny(c.Backend.TokenCredential, "/\\") {
			return "", errors.New("systemd credential not available (CREDENTIALS_DIRECTORY unset)")
		}
		b, err := os.ReadFile(filepath.Join(dir, c.Backend.TokenCredential))
		return strings.TrimSpace(string(b)), err
	case c.Backend.TokenFile != "":
		st, err := os.Stat(c.Backend.TokenFile)
		if err != nil {
			return "", err
		}
		if st.Mode().Perm()&0o077 != 0 {
			return "", fmt.Errorf("token file %s has mode %o; it must be 0600 or 0400", c.Backend.TokenFile, st.Mode().Perm())
		}
		b, err := os.ReadFile(c.Backend.TokenFile)
		return strings.TrimSpace(string(b)), err
	default:
		v := os.Getenv(c.Backend.TokenEnv)
		if v == "" {
			return "", fmt.Errorf("environment variable %s is empty", c.Backend.TokenEnv)
		}
		return v, nil
	}
}
