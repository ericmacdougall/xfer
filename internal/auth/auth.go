// Package auth provides per-client scoped bearer tokens (stored only as hashes), per-principal rate
// limiting, short-lived confirmation tokens for destructive actions, and the Authenticator seam that
// an OIDC/SSO implementation plugs into.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type Scope string

const (
	ScopeRead       Scope = "read"       // list/inspect transfers, automations, settings
	ScopeTransfer   Scope = "transfer"   // create/pause/resume/cancel transfers
	ScopeAutomation Scope = "automation" // manage watch folders
	ScopeDelete     Scope = "delete"     // delete remote packages / local source files (still needs confirmation)
	ScopeSettings   Scope = "settings"   // change workers, rate limits
	ScopeAdmin      Scope = "admin"      // manage tokens, read audit log
	ScopePrivileged Scope = "privileged" // use privileged-mode roots (only meaningful in privileged mode)
)

var validScopes = map[Scope]bool{ScopeRead: true, ScopeTransfer: true, ScopeAutomation: true, ScopeDelete: true, ScopeSettings: true, ScopeAdmin: true, ScopePrivileged: true}

type Principal struct {
	ID         string
	Label      string
	Source     string // "token", "oidc", ...
	Scopes     map[Scope]bool
	DryRunOnly bool // agent-safe: every mutating call is forced into dry-run
	RatePerSec float64
}

func (p *Principal) Has(s Scope) bool {
	return p != nil && (p.Scopes[s] || p.Scopes[ScopeAdmin] && s != ScopePrivileged && s != ScopeDelete)
}

// Authenticator is the seam for other identity sources (OIDC JWT validation, mTLS client cert subject mapping).
type Authenticator interface {
	Authenticate(r *http.Request) (*Principal, error)
}

type Record struct {
	ID         string    `json:"id"`
	Label      string    `json:"label"`
	Hash       string    `json:"hash"` // hex sha256 of the secret part
	Scopes     []Scope   `json:"scopes"`
	Created    time.Time `json:"created"`
	Expires    time.Time `json:"expires,omitempty"`
	Revoked    bool      `json:"revoked,omitempty"`
	DryRunOnly bool      `json:"dry_run_only,omitempty"`
	RatePerSec float64   `json:"rate_per_sec,omitempty"`
}

type CreateOpts struct {
	Label      string
	Scopes     []Scope
	TTL        time.Duration
	DryRunOnly bool
	RatePerSec float64
}

type Store struct {
	mu   sync.Mutex
	path string
	recs map[string]*Record
	now  func() time.Time
}

var ErrUnauthorized = errors.New("invalid, expired or revoked token")

func OpenStore(path string) (*Store, error) {
	s := &Store{path: path, recs: map[string]*Record{}, now: time.Now}
	st, err := os.Stat(path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("token file %s has mode %o; it must not be accessible to group or others (chmod 600)", path, st.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f struct {
		Tokens []*Record `json:"tokens"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("token file: %w", err)
	}
	for _, r := range f.Tokens {
		s.recs[r.ID] = r
	}
	return s, nil
}

func (s *Store) save() error {
	var f struct {
		Tokens []*Record `json:"tokens"`
	}
	for _, r := range s.recs {
		f.Tokens = append(f.Tokens, r)
	}
	sort.Slice(f.Tokens, func(i, j int) bool { return f.Tokens[i].Created.Before(f.Tokens[j].Created) })
	b, _ := json.MarshalIndent(f, "", " ")
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func randB64(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashSecret(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])
}

// Create returns the plaintext token exactly once; only a hash is stored.
func (s *Store) Create(o CreateOpts) (string, *Record, error) {
	if strings.TrimSpace(o.Label) == "" {
		return "", nil, errors.New("label is required")
	}
	if len(o.Scopes) == 0 {
		return "", nil, errors.New("at least one scope is required")
	}
	for _, sc := range o.Scopes {
		if !validScopes[sc] {
			return "", nil, fmt.Errorf("unknown scope %q", sc)
		}
	}
	idb := make([]byte, 4)
	rand.Read(idb)
	id := hex.EncodeToString(idb)
	secret := randB64(32)
	r := &Record{ID: id, Label: o.Label, Hash: hashSecret(secret), Scopes: o.Scopes, Created: s.now(), DryRunOnly: o.DryRunOnly, RatePerSec: o.RatePerSec}
	if o.TTL > 0 {
		r.Expires = s.now().Add(o.TTL)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recs[id] = r
	if err := s.save(); err != nil {
		delete(s.recs, id)
		return "", nil, err
	}
	return "xf_" + id + "_" + secret, r, nil
}

func (s *Store) Authenticate(tok string) (*Principal, error) {
	rest, ok := strings.CutPrefix(tok, "xf_")
	if !ok {
		return nil, ErrUnauthorized
	}
	id, secret, ok := strings.Cut(rest, "_")
	if !ok || len(id) != 8 || len(secret) != 43 {
		return nil, ErrUnauthorized
	}
	s.mu.Lock()
	r := s.recs[id]
	s.mu.Unlock()
	want := hashSecret("dummy")
	if r != nil {
		want = r.Hash
	}
	got := hashSecret(secret)
	eq := subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
	if r == nil || !eq || r.Revoked || (!r.Expires.IsZero() && s.now().After(r.Expires)) {
		return nil, ErrUnauthorized
	}
	p := &Principal{ID: r.ID, Label: r.Label, Source: "token", Scopes: map[Scope]bool{}, DryRunOnly: r.DryRunOnly, RatePerSec: r.RatePerSec}
	for _, sc := range r.Scopes {
		p.Scopes[sc] = true
	}
	return p, nil
}

func (s *Store) Revoke(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.recs[id]
	if !ok {
		return errors.New("no such token")
	}
	r.Revoked = true
	return s.save()
}

// Info is the public view of a token record: it never includes secret material, not even the hash.
type Info struct {
	ID         string    `json:"id"`
	Label      string    `json:"label"`
	Scopes     []Scope   `json:"scopes"`
	Created    time.Time `json:"created"`
	Expires    time.Time `json:"expires,omitempty"`
	Revoked    bool      `json:"revoked,omitempty"`
	DryRunOnly bool      `json:"dry_run_only,omitempty"`
	RatePerSec float64   `json:"rate_per_sec,omitempty"`
}

func (s *Store) List() []Info {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Info
	for _, r := range s.recs {
		out = append(out, Info{r.ID, r.Label, r.Scopes, r.Created, r.Expires, r.Revoked, r.DryRunOnly, r.RatePerSec})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out
}

// BearerAuthenticator adapts Store to the Authenticator interface.
type BearerAuthenticator struct{ Store *Store }

func (b BearerAuthenticator) Authenticate(r *http.Request) (*Principal, error) {
	h := r.Header.Get("Authorization")
	tok, ok := strings.CutPrefix(h, "Bearer ")
	if !ok {
		return nil, ErrUnauthorized
	}
	return b.Store.Authenticate(strings.TrimSpace(tok))
}

// ---- rate limit ----

type bucket struct {
	tokens float64
	last   time.Time
}

type RateLimiter struct {
	mu sync.Mutex
	b  map[string]*bucket
}

func NewRateLimiter() *RateLimiter { return &RateLimiter{b: map[string]*bucket{}} }

func (r *RateLimiter) Allow(key string, perSec float64, burst float64) bool {
	if perSec <= 0 {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	b := r.b[key]
	if b == nil {
		b = &bucket{tokens: burst, last: now}
		r.b[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * perSec
	if b.tokens > burst {
		b.tokens = burst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// ---- confirmation tokens for destructive actions ----

type Confirmer struct {
	key []byte
	ttl time.Duration
	now func() time.Time
}

func NewConfirmer(ttl time.Duration) *Confirmer {
	k := make([]byte, 32)
	rand.Read(k)
	return &Confirmer{key: k, ttl: ttl, now: time.Now}
}

func (c *Confirmer) mac(exp int64, principal, op, target string) string {
	m := hmac.New(sha256.New, c.key)
	fmt.Fprintf(m, "%d|%s|%s|%s", exp, principal, op, target)
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (c *Confirmer) Issue(principal, op, target string) string {
	exp := c.now().Add(c.ttl).Unix()
	return fmt.Sprintf("%d.%s", exp, c.mac(exp, principal, op, target))
}

func (c *Confirmer) Verify(tok, principal, op, target string) bool {
	es, mac, ok := strings.Cut(tok, ".")
	if !ok {
		return false
	}
	var exp int64
	if _, err := fmt.Sscanf(es, "%d", &exp); err != nil || c.now().Unix() > exp {
		return false
	}
	return hmac.Equal([]byte(mac), []byte(c.mac(exp, principal, op, target)))
}
