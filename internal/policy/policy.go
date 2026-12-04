// Package policy holds the safety rules: resource limits, path allowlisting,
// the two deployment modes (unprivileged default, opt-in privileged) and the
// administrator policy file that clamps whatever a user config asks for.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type Mode string

const (
	ModeUnprivileged Mode = "unprivileged"
	ModePrivileged   Mode = "privileged"
)

// AckPhrase must be typed into the config verbatim to turn privileged mode on.
const AckPhrase = "I-UNDERSTAND-THIS-DAEMON-CAN-READ-ANY-FILE-IN-ITS-ROOTS"

type Limits struct {
	MaxWorkers     int   `json:"max_workers"`
	MaxMemoryBytes int64 `json:"max_memory_bytes"`
	MinChunk       int64 `json:"min_chunk"`
	MaxChunk       int64 `json:"max_chunk"`
	MaxChunks      int64 `json:"max_chunks"`
}

func DefaultLimits() Limits {
	return Limits{MaxWorkers: 64, MaxMemoryBytes: 512 << 20, MinChunk: 5 << 20, MaxChunk: 5 << 30, MaxChunks: 10000}
}

func (l Limits) CheckWorkers(n int) error {
	if n < 1 || n > l.MaxWorkers {
		return fmt.Errorf("workers must be between 1 and %d (got %d)", l.MaxWorkers, n)
	}
	return nil
}

func (l Limits) CheckChunk(c int64) error {
	if c < l.MinChunk || c > l.MaxChunk {
		return fmt.Errorf("chunk size must be between %d and %d bytes (got %d)", l.MinChunk, l.MaxChunk, c)
	}
	return nil
}

// ChunkFor grows the requested chunk size so that size fits within MaxChunks.
func (l Limits) ChunkFor(size, want int64) (int64, error) {
	c := want
	if c < l.MinChunk {
		c = l.MinChunk
	}
	if size > 0 && (size+c-1)/c > l.MaxChunks {
		c = (size + l.MaxChunks - 1) / l.MaxChunks
		// round up to a MiB to keep part sizes tidy
		c = (c + (1 << 20) - 1) &^ ((1 << 20) - 1)
	}
	if c > l.MaxChunk {
		return 0, fmt.Errorf("file of %d bytes cannot be split into %d chunks of at most %d bytes", size, l.MaxChunks, l.MaxChunk)
	}
	return c, nil
}

// ---- path guard ----

type Guard struct {
	roots []string // resolved absolute roots
	deny  []string
}

// ErrDenied is wrapped by every path-guard refusal so callers can map it to 403.
var ErrDenied = errors.New("path denied")

var defaultDenyNames = []string{".ssh", ".gnupg", ".aws", ".kube", ".docker", ".config/gcloud"}
var defaultDenyPrefixes = []string{"/proc", "/sys", "/dev", "/boot", "/etc/shadow", "/etc/sudoers", "/etc/xfer", "/var/lib/xfer"}

// NewGuard builds a guard for the given allowed roots. Filesystem roots ("/", "C:\") are refused.
func NewGuard(roots []string, extraDeny []string) (*Guard, error) {
	if len(roots) == 0 {
		return nil, errors.New("at least one allowed root is required")
	}
	g := &Guard{deny: append(append([]string{}, defaultDenyPrefixes...), extraDeny...)}
	for _, r := range roots {
		if !filepath.IsAbs(r) {
			return nil, fmt.Errorf("root %q must be absolute", r)
		}
		res, err := filepath.EvalSymlinks(filepath.Clean(r))
		if err != nil {
			return nil, fmt.Errorf("root %q: %w", r, err)
		}
		if res == filepath.VolumeName(res)+string(filepath.Separator) {
			return nil, fmt.Errorf("root %q is a filesystem root; list specific directories", r)
		}
		g.roots = append(g.roots, res)
	}
	return g, nil
}

func within(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// Check returns the symlink-resolved path if it lies inside an allowed root and outside denied locations.
// The path itself need not exist (downloads), but its nearest existing ancestor is resolved.
func (g *Guard) Check(p string) (string, error) {
	res, _, err := g.Resolve(p)
	return res, err
}

// Resolve is Check that also returns the allowed root containing the result, so callers can pin that root
// (os.OpenRoot) and reach the result relative to it instead of by absolute pathname.
func (g *Guard) Resolve(p string) (resolved, root string, err error) {
	if !filepath.IsAbs(p) {
		return "", "", fmt.Errorf("%w: path must be absolute", ErrDenied)
	}
	p = filepath.Clean(p)
	res, err := resolveLoose(p)
	if err != nil {
		return "", "", err
	}
	ok := false
	for _, r := range g.roots {
		if within(r, res) {
			ok = true
			root = r
			// denied sub-locations are checked relative to the root so a root that legitimately is /home/x works
			rel, _ := filepath.Rel(r, res)
			for _, comp := range defaultDenyNames {
				if strings.HasPrefix(filepath.ToSlash(rel)+"/", comp+"/") || strings.Contains("/"+filepath.ToSlash(rel)+"/", "/"+comp+"/") {
					return "", "", fmt.Errorf("%w: protected location (%s)", ErrDenied, comp)
				}
			}
			break
		}
	}
	if !ok {
		return "", "", fmt.Errorf("%w: outside the allowed roots", ErrDenied)
	}
	for _, d := range g.deny {
		if within(d, res) {
			return "", "", fmt.Errorf("%w: protected system location", ErrDenied)
		}
	}
	return res, root, nil
}

func resolveLoose(p string) (string, error) {
	var tail []string
	cur := p
	for {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				r = filepath.Join(r, tail[i])
			}
			return r, nil
		} else if !os.IsNotExist(err) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", errors.New("no existing ancestor")
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func (g *Guard) Roots() []string { return append([]string{}, g.roots...) }

// ---- startup gates ----

type PrivilegedConfig struct {
	Enabled     bool   `json:"enabled"`
	Acknowledge string `json:"acknowledge"`
}

type Startup struct {
	Mode          Mode
	EUID          int // -1 on windows
	OS            string
	Privileged    PrivilegedConfig
	Policy        *AdminPolicy
	PolicyTrusted bool
	// CapDACReadSearch is true when a non-root process holds CAP_DAC_READ_SEARCH in its effective set (Linux).
	CapDACReadSearch bool
}

var privilegedOS = map[string]bool{"linux": true, "darwin": true, "windows": true, "freebsd": true}

// CheckStartup enforces the deployment-mode rules. Unprivileged mode refuses to run as root.
// Privileged mode needs every gate: config flag, verbatim acknowledgement, a trusted admin policy that
// allows it, a supported OS, and (on unix) actually running as root.
func CheckStartup(s Startup) error {
	switch s.Mode {
	case ModeUnprivileged, "":
		if s.EUID == 0 {
			return errors.New("refusing to run as root in unprivileged mode: run as a dedicated user, or enable privileged mode deliberately (see DESIGN.md section 6)")
		}
		return nil
	case ModePrivileged:
		var missing []string
		if !s.Privileged.Enabled {
			missing = append(missing, "privileged.enabled=true")
		}
		if s.Privileged.Acknowledge != AckPhrase {
			missing = append(missing, "privileged.acknowledge phrase")
		}
		if s.Policy == nil || !s.Policy.AllowPrivileged {
			missing = append(missing, "admin policy allow_privileged=true")
		}
		if !s.PolicyTrusted {
			missing = append(missing, "admin policy file owned by the daemon owner or root and not group/world writable")
		}
		if !privilegedOS[s.OS] {
			missing = append(missing, "a supported OS (got "+s.OS+")")
		}
		if s.OS != "windows" && s.EUID != 0 && !s.CapDACReadSearch {
			missing = append(missing, "running as root (uid 0) or holding CAP_DAC_READ_SEARCH")
		}
		if len(missing) > 0 {
			return fmt.Errorf("privileged mode refused, missing: %s", strings.Join(missing, "; "))
		}
		return nil
	}
	return fmt.Errorf("unknown mode %q", s.Mode)
}

// ---- admin policy ----

// AdminPolicy is the file an enterprise administrator controls. It can only tighten what users configure,
// except AllowPrivileged/PrivilegedRoots which are the administrator's explicit grant.
type AdminPolicy struct {
	AllowPrivileged   bool     `json:"allow_privileged"`
	PrivilegedRoots   []string `json:"privileged_roots,omitempty"`
	MaxWorkers        int      `json:"max_workers,omitempty"`
	MaxMemoryBytes    int64    `json:"max_memory_bytes,omitempty"`
	AllowedRoots      []string `json:"allowed_roots,omitempty"`
	AllowSourceDelete *bool    `json:"allow_source_delete,omitempty"`
	AllowedBackends   []string `json:"allowed_backend_hosts,omitempty"`
	MaxUploadBytesDay int64    `json:"max_upload_bytes_per_day,omitempty"`
	RequireMTLS       bool     `json:"require_mtls_for_tcp,omitempty"`
}

func (a *AdminPolicy) Apply(l Limits) Limits {
	if a == nil {
		return l
	}
	if a.MaxWorkers > 0 && (l.MaxWorkers == 0 || a.MaxWorkers < l.MaxWorkers) {
		l.MaxWorkers = a.MaxWorkers
	}
	if a.MaxMemoryBytes > 0 && (l.MaxMemoryBytes == 0 || a.MaxMemoryBytes < l.MaxMemoryBytes) {
		l.MaxMemoryBytes = a.MaxMemoryBytes
	}
	return l
}

// ClampRoots keeps only the user's roots that sit inside the administrator's AllowedRoots (if any are set).
func (a *AdminPolicy) ClampRoots(roots []string) []string {
	if a == nil || len(a.AllowedRoots) == 0 {
		return roots
	}
	var out []string
	for _, r := range roots {
		for _, ar := range a.AllowedRoots {
			if within(filepath.Clean(ar), filepath.Clean(r)) {
				out = append(out, r)
				break
			}
		}
	}
	return out
}

// LoadAdminPolicy reads the policy file. trusted is false if it is group/world writable or owned by someone else.
func LoadAdminPolicy(path string) (*AdminPolicy, bool, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, false, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	var p AdminPolicy
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, false, fmt.Errorf("policy %s: %w", path, err)
	}
	trusted := st.Mode().Perm()&0o022 == 0 && ownerOK(st)
	return &p, trusted, nil
}
