package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xfer/internal/audit"
	"xfer/internal/auth"
	"xfer/internal/backend/httpbackend"
	"xfer/internal/backend/mockcloud"
	"xfer/internal/engine"
	"xfer/internal/policy"
	"xfer/internal/retry"
)

type fx struct {
	t      testing.TB
	root   string
	srv    *Server
	h      http.Handler
	store  *auth.Store
	admin  string
	auditP string
	en     *engine.Engine
}

func newFx(t testing.TB, mode policy.Mode, tweak func(*engine.Config)) *fx {
	t.Helper()
	root := t.TempDir()
	m, _ := mockcloud.New(mockcloud.Options{DataDir: t.TempDir(), Token: "bt"})
	ts := httptest.NewServer(m)
	t.Cleanup(ts.Close)
	g, _ := policy.NewGuard([]string{root}, nil)
	lim := policy.DefaultLimits()
	lim.MinChunk = 64 << 10
	cfg := engine.Config{StateDir: t.TempDir(), Backend: httpbackend.New(ts.URL, "bt"), Guard: g, Limits: lim, Workers: 4, MemoryBudget: 64 << 20, ChunkSize: 256 << 10,
		Retry: retry.Policy{Base: time.Millisecond, Max: 2 * time.Millisecond, Attempts: 3}, AutoResume: true, DefaultExpiry: time.Hour, MaxExpiry: 24 * time.Hour}
	ap := filepath.Join(t.TempDir(), "audit.log")
	al, err := audit.Open(ap, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Audit = al
	if tweak != nil {
		tweak(&cfg)
	}
	en, err := engine.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	en.Start()
	t.Cleanup(func() { en.Close(); al.Close() })
	store, _ := auth.OpenStore(filepath.Join(t.TempDir(), "tokens.json"))
	admin, _, _ := store.Create(auth.CreateOpts{Label: "admin", Scopes: []auth.Scope{auth.ScopeAdmin, auth.ScopeRead, auth.ScopeTransfer, auth.ScopeAutomation, auth.ScopeSettings, auth.ScopeDelete, auth.ScopePrivileged}})
	s := &Server{Engine: en, Auth: auth.BearerAuthenticator{Store: store}, Store: store, Audit: al, AuditPath: ap, Confirm: auth.NewConfirmer(time.Minute), Rate: auth.NewRateLimiter(), Mode: mode, DefaultRate: 1000, Version: "test"}
	return &fx{t: t, root: root, srv: s, h: s.Handler(), store: store, admin: admin, auditP: ap, en: en}
}

func (f *fx) do(tok, method, path string, body any) (*httptest.ResponseRecorder, map[string]any) {
	var rd io.Reader
	if s, ok := body.(string); ok {
		rd = strings.NewReader(s)
	} else if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	r := httptest.NewRequest(method, path, rd)
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

func (f *fx) file(name string, n int) string {
	p := filepath.Join(f.root, name)
	os.WriteFile(p, bytes.Repeat([]byte("z"), n), 0o600)
	return p
}

func (f *fx) token(scopes ...auth.Scope) string {
	tok, _, err := f.store.Create(auth.CreateOpts{Label: "t", Scopes: scopes})
	if err != nil {
		f.t.Fatal(err)
	}
	return tok
}

func TestUnauthenticatedRejected(t *testing.T) {
	f := newFx(t, policy.ModeUnprivileged, nil)
	for _, p := range [][2]string{{"GET", "/v1/transfers"}, {"POST", "/v1/transfers"}, {"GET", "/v1/stats"}, {"GET", "/v1/tokens"}, {"GET", "/v1/audit"}, {"PUT", "/v1/settings"}, {"GET", "/v1/whoami"}, {"DELETE", "/v1/transfers/x"}} {
		w, _ := f.do("", p[0], p[1], nil)
		if w.Code != 401 {
			t.Errorf("%s %s without token: %d", p[0], p[1], w.Code)
		}
		w, _ = f.do("xf_deadbeef_"+strings.Repeat("A", 43), p[0], p[1], nil)
		if w.Code != 401 {
			t.Errorf("%s %s with bad token: %d", p[0], p[1], w.Code)
		}
	}
	w, _ := f.do("", "GET", "/healthz", nil)
	if w.Code != 200 || strings.Contains(w.Body.String(), "test") {
		t.Fatalf("healthz must be open and reveal nothing: %d %s", w.Code, w.Body)
	}
}

func TestScopesEnforced(t *testing.T) {
	f := newFx(t, policy.ModeUnprivileged, nil)
	ro := f.token(auth.ScopeRead)
	if w, _ := f.do(ro, "GET", "/v1/transfers", nil); w.Code != 200 {
		t.Fatal(w.Code)
	}
	p := f.file("a.bin", 1000)
	if w, _ := f.do(ro, "POST", "/v1/transfers", map[string]any{"kind": "upload", "path": p}); w.Code != 403 {
		t.Fatalf("read-only token created transfer: %d", w.Code)
	}
	if w, _ := f.do(ro, "GET", "/v1/tokens", nil); w.Code != 403 {
		t.Fatalf("read token listed tokens: %d", w.Code)
	}
	if w, _ := f.do(ro, "PUT", "/v1/settings", map[string]any{"workers": 2}); w.Code != 403 {
		t.Fatal(w.Code)
	}
	tr := f.token(auth.ScopeTransfer)
	if w, _ := f.do(tr, "GET", "/v1/transfers", nil); w.Code != 403 {
		t.Fatalf("transfer-only token can read: %d", w.Code)
	}
}

func TestCreateListGetUpload(t *testing.T) {
	f := newFx(t, policy.ModeUnprivileged, nil)
	p := f.file("a.bin", 300000)
	w, out := f.do(f.admin, "POST", "/v1/transfers", map[string]any{"kind": "upload", "path": p})
	if w.Code != 202 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	id := out["id"].(string)
	ctx, c := context.WithTimeout(context.Background(), 10*time.Second)
	defer c()
	if _, err := f.en.WaitDone(ctx, id); err != nil {
		t.Fatal(err)
	}
	w, out = f.do(f.admin, "GET", "/v1/transfers/"+id, nil)
	if w.Code != 200 || out["state"] != "completed" {
		t.Fatalf("%d %v", w.Code, out)
	}
	if w, _ := f.do(f.admin, "GET", "/v1/transfers/nope", nil); w.Code != 404 {
		t.Fatal(w.Code)
	}
}

func TestDryRun(t *testing.T) {
	f := newFx(t, policy.ModeUnprivileged, nil)
	p := f.file("d.bin", 1<<20)
	w, out := f.do(f.admin, "POST", "/v1/transfers?dry_run=true", map[string]any{"kind": "upload", "path": p})
	if w.Code != 200 || out["dry_run"] != true || out["plan"] == nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if len(f.en.List()) != 0 {
		t.Fatal("dry run created a transfer")
	}
	// a dry-run-only token is forced into dry-run even if it asks for a real call
	agent, _, _ := f.store.Create(auth.CreateOpts{Label: "agent", Scopes: []auth.Scope{auth.ScopeRead, auth.ScopeTransfer}, DryRunOnly: true})
	w, out = f.do(agent, "POST", "/v1/transfers", map[string]any{"kind": "upload", "path": p})
	if w.Code != 200 || out["dry_run"] != true || len(f.en.List()) != 0 {
		t.Fatalf("dry-run-only token performed a real action: %d %s", w.Code, w.Body)
	}
	if w, _ := f.do(agent, "PUT", "/v1/settings", map[string]any{"workers": 2}); w.Code == 200 || w.Code == 202 {
		t.Fatalf("dry-run-only token changed settings: %d", w.Code)
	}
}

func TestRemoteDeleteNeedsScopeAndConfirmation(t *testing.T) {
	f := newFx(t, policy.ModeUnprivileged, func(c *engine.Config) { c.AllowRemoteDelete = true })
	p := f.file("r.bin", 1000)
	_, out := f.do(f.admin, "POST", "/v1/transfers", map[string]any{"kind": "upload", "path": p})
	id := out["id"].(string)
	ctx, c := context.WithTimeout(context.Background(), 10*time.Second)
	defer c()
	f.en.WaitDone(ctx, id)
	w, out := f.do(f.admin, "DELETE", "/v1/transfers/"+id+"?remote=true", nil)
	if w.Code != 409 || out["confirm_token"] == nil {
		t.Fatalf("expected confirmation challenge: %d %s", w.Code, w.Body)
	}
	ct := out["confirm_token"].(string)
	if _, ok := f.en.Get(id); !ok {
		t.Fatal("deleted without confirmation")
	}
	if w, _ := f.do(f.admin, "DELETE", "/v1/transfers/"+id+"?remote=true&confirm=bogus", nil); w.Code != 403 {
		t.Fatalf("bogus confirm: %d", w.Code)
	}
	noDel := f.token(auth.ScopeRead, auth.ScopeTransfer)
	if w, _ := f.do(noDel, "DELETE", "/v1/transfers/"+id+"?remote=true&confirm="+ct, nil); w.Code != 403 {
		t.Fatalf("token without delete scope succeeded: %d", w.Code)
	}
	if w, _ := f.do(f.admin, "DELETE", "/v1/transfers/"+id+"?remote=true&confirm="+ct, nil); w.Code != 204 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if _, ok := f.en.Get(id); ok {
		t.Fatal("still present")
	}
}

func TestRateLimited(t *testing.T) {
	f := newFx(t, policy.ModeUnprivileged, nil)
	lim, _, _ := f.store.Create(auth.CreateOpts{Label: "slow", Scopes: []auth.Scope{auth.ScopeRead}, RatePerSec: 5})
	n429 := 0
	for i := 0; i < 60; i++ {
		w, _ := f.do(lim, "GET", "/v1/transfers", nil)
		if w.Code == 429 {
			n429++
			if w.Header().Get("Retry-After") == "" {
				t.Fatal("429 without Retry-After")
			}
		}
	}
	if n429 < 30 {
		t.Fatalf("only %d of 60 limited", n429)
	}
	if w, _ := f.do(f.admin, "GET", "/v1/transfers", nil); w.Code != 200 {
		t.Fatal("limit leaked to another principal")
	}
}

func TestInputHardening(t *testing.T) {
	f := newFx(t, policy.ModeUnprivileged, nil)
	big := `{"kind":"upload","path":"` + strings.Repeat("a", 2<<20) + `"}`
	if w, _ := f.do(f.admin, "POST", "/v1/transfers", big); w.Code != 413 {
		t.Errorf("oversize body: %d", w.Code)
	}
	if w, _ := f.do(f.admin, "POST", "/v1/transfers", `{"kind":"upload","path":"/x","evil":1}`); w.Code != 400 {
		t.Errorf("unknown field: %d", w.Code)
	}
	if w, _ := f.do(f.admin, "POST", "/v1/transfers", `{not json`); w.Code != 400 {
		t.Errorf("malformed: %d", w.Code)
	}
	if w, _ := f.do(f.admin, "POST", "/v1/transfers", `{"kind":"upload","path":"/x"} {"again":1}`); w.Code != 400 {
		t.Errorf("trailing data: %d", w.Code)
	}
	r := httptest.NewRequest("POST", "/v1/transfers", strings.NewReader(`{}`))
	r.Header.Set("Authorization", "Bearer "+f.admin)
	r.Header.Set("Content-Type", "text/plain")
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	if w.Code != 415 {
		t.Errorf("wrong content-type: %d", w.Code)
	}
	if w, _ := f.do(f.admin, "POST", "/v1/transfers", map[string]any{"kind": "upload", "path": "/etc/passwd"}); w.Code != 403 && w.Code != 400 {
		t.Errorf("outside root: %d", w.Code)
	}
	if w, out := f.do(f.admin, "GET", "/v1/transfers/../../etc/passwd", nil); w.Code == 200 {
		t.Errorf("traversal: %v", out)
	}
}

func TestErrorsDoNotLeakInternals(t *testing.T) {
	f := newFx(t, policy.ModeUnprivileged, nil)
	w, _ := f.do(f.admin, "POST", "/v1/transfers", map[string]any{"kind": "upload", "path": filepath.Join(f.root, "missing")})
	body := w.Body.String()
	if strings.Contains(body, "sql") || strings.Contains(body, f.root) || strings.Contains(body, "goroutine") {
		t.Fatalf("error leaks internals: %s", body)
	}
}

func TestSettingsValidation(t *testing.T) {
	f := newFx(t, policy.ModeUnprivileged, nil)
	for _, n := range []int{0, -1, 99999, 1 << 40} {
		if w, _ := f.do(f.admin, "PUT", "/v1/settings", map[string]any{"workers": n}); w.Code != 400 {
			t.Errorf("workers=%d: %d", n, w.Code)
		}
	}
	if w, _ := f.do(f.admin, "PUT", "/v1/settings", map[string]any{"upload_bps": -5}); w.Code != 400 {
		t.Errorf("negative rate: %d", w.Code)
	}
	if w, _ := f.do(f.admin, "PUT", "/v1/settings", map[string]any{"workers": 6, "upload_bps": 1000000}); w.Code != 200 {
		t.Errorf("valid: %d", w.Code)
	}
	if s := f.en.Settings(); s.Workers != 6 || s.UploadBPS != 1000000 {
		t.Errorf("%+v", s)
	}
}

func TestPrivilegedModeNeedsPrivilegedScope(t *testing.T) {
	f := newFx(t, policy.ModePrivileged, nil)
	p := f.file("p.bin", 1000)
	tr := f.token(auth.ScopeRead, auth.ScopeTransfer)
	if w, _ := f.do(tr, "POST", "/v1/transfers", map[string]any{"kind": "upload", "path": p}); w.Code != 403 {
		t.Fatalf("privileged mode accepted token without privileged scope: %d", w.Code)
	}
	pr := f.token(auth.ScopeRead, auth.ScopeTransfer, auth.ScopePrivileged)
	if w, _ := f.do(pr, "POST", "/v1/transfers", map[string]any{"kind": "upload", "path": p}); w.Code != 202 {
		t.Fatalf("%d", w.Code)
	}
	// and in unprivileged mode the privileged scope is meaningless but harmless
}

// tokenSecret returns the secret part of a token: everything after the hex ID, as auth.Authenticate parses it.
// these assertions used the text after the last "_", but base64url secrets can contain "_", so a
// short tail could occur in the response or log by chance.
func tokenSecret(t *testing.T, tok string) string {
	t.Helper()
	_, secret, _ := strings.Cut(strings.TrimPrefix(tok, "xf_"), "_")
	if len(secret) < 40 {
		t.Fatalf("unexpected token layout %q", tok)
	}
	return secret
}

func TestTokenManagement(t *testing.T) {
	f := newFx(t, policy.ModeUnprivileged, nil)
	w, out := f.do(f.admin, "POST", "/v1/tokens", map[string]any{"label": "ci", "scopes": []string{"read"}, "ttl_s": 3600})
	if w.Code != 201 || out["token"] == nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	tok := out["token"].(string)
	if w, _ := f.do(tok, "GET", "/v1/whoami", nil); w.Code != 200 {
		t.Fatal(w.Code)
	}
	w, _ = f.do(f.admin, "GET", "/v1/tokens", nil)
	if strings.Contains(w.Body.String(), tokenSecret(t, tok)) || strings.Contains(w.Body.String(), `"hash"`) {
		t.Fatal("token list leaks secret material")
	}
	if w, _ := f.do(f.admin, "POST", "/v1/tokens", map[string]any{"label": "x", "scopes": []string{"root"}}); w.Code != 400 {
		t.Fatalf("bad scope: %d", w.Code)
	}
	id := out["id"].(string)
	if w, _ := f.do(f.admin, "DELETE", "/v1/tokens/"+id, nil); w.Code != 204 {
		t.Fatal(w.Code)
	}
	if w, _ := f.do(tok, "GET", "/v1/whoami", nil); w.Code != 401 {
		t.Fatalf("revoked token still works: %d", w.Code)
	}
}

func TestAuditTrailAndNoSecrets(t *testing.T) {
	f := newFx(t, policy.ModeUnprivileged, nil)
	f.do("xf_deadbeef_"+strings.Repeat("S", 43), "GET", "/v1/transfers", nil)
	f.do(f.admin, "POST", "/v1/transfers", map[string]any{"kind": "upload", "path": f.file("au.bin", 100)})
	b, _ := os.ReadFile(f.auditP)
	s := string(b)
	if !strings.Contains(s, "auth.fail") || !strings.Contains(s, "transfer.create") {
		t.Fatalf("missing audit events:\n%s", s)
	}
	if strings.Contains(s, strings.Repeat("S", 20)) || strings.Contains(s, tokenSecret(t, f.admin)) {
		t.Fatal("secret in audit log")
	}
	if n, err := audit.Verify(f.auditP); err != nil || n < 2 {
		t.Fatal(n, err)
	}
}

func TestToolsCatalog(t *testing.T) {
	f := newFx(t, policy.ModeUnprivileged, nil)
	w, out := f.do(f.admin, "GET", "/v1/tools", nil)
	tools, _ := out["tools"].([]any)
	if w.Code != 200 || len(tools) < 6 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for _, x := range tools {
		m := x.(map[string]any)
		if m["name"] == nil || m["input_schema"] == nil || m["scope"] == nil {
			t.Fatalf("incomplete tool %v", m)
		}
	}
}

// ---------- listeners ----------

func TestUnixSocketPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	ln, err := Listen("unix://"+filepath.Join(dir, "x.sock"), ListenOpts{})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	st, _ := os.Stat(filepath.Join(dir, "x.sock"))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode %v", st.Mode().Perm())
	}
	ds, _ := os.Stat(dir)
	if ds.Mode().Perm()&0o077 != 0 {
		t.Fatalf("socket dir mode %v", ds.Mode().Perm())
	}
	// a world-writable directory is refused
	bad := filepath.Join(t.TempDir(), "bad")
	os.Mkdir(bad, 0o777)
	os.Chmod(bad, 0o777)
	if _, err := Listen("unix://"+filepath.Join(bad, "x.sock"), ListenOpts{}); err == nil {
		t.Fatal("socket in world-writable dir accepted")
	}
	// requested 0666 is refused
	if _, err := Listen("unix://"+filepath.Join(t.TempDir(), "s", "y.sock"), ListenOpts{SocketMode: 0o666}); err == nil {
		t.Fatal("0666 socket accepted")
	}
}

func TestTCPListenRules(t *testing.T) {
	for _, bad := range []string{"tcp://0.0.0.0:0", "tcp://:0", "tcp://[::]:0", "tcp://192.0.2.1:0", "tcp://example.com:0"} {
		if ln, err := Listen(bad, ListenOpts{}); err == nil {
			ln.Close()
			t.Errorf("%s accepted without mTLS", bad)
		}
	}
	ln, err := Listen("tcp://127.0.0.1:0", ListenOpts{})
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	if _, err := Listen("ftp://x", ListenOpts{}); err == nil {
		t.Fatal("unknown scheme accepted")
	}
}

func TestPeerCredentialAllowlist(t *testing.T) {
	if !peerCredSupported {
		t.Skip("no peer credentials on this OS")
	}
	sock := filepath.Join(t.TempDir(), "p", "p.sock")
	// allow only a uid that is not ours: connection must be dropped
	ln, err := Listen("unix://"+sock, ListenOpts{AllowedUIDs: []int{os.Geteuid() + 12345}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// An accepted connection answers "accepted", so an empty read can only mean the listener dropped it.
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("accepted"))
			c.Close()
		}
	}()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	c.Write([]byte("GET /healthz HTTP/1.0\r\n\r\n"))
	b, _ := io.ReadAll(c)
	if len(b) != 0 {
		t.Fatalf("disallowed uid got a response: %q", b)
	}
	// and our own uid is allowed
	sock2 := filepath.Join(t.TempDir(), "q", "q.sock")
	ln2, err := Listen("unix://"+sock2, ListenOpts{AllowedUIDs: []int{os.Geteuid()}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	go func() {
		for {
			c, err := ln2.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("accepted"))
			c.Close()
		}
	}()
	c2, err := net.Dial("unix", sock2)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	c2.SetReadDeadline(time.Now().Add(5 * time.Second)) // bounded: a wrongly rejected peer fails, not hangs
	if b, _ := io.ReadAll(c2); string(b) != "accepted" {
		t.Fatalf("own uid rejected (read %q)", b)
	}
}

// ---------- fuzz ----------

func FuzzRequests(f *testing.F) {
	fx := newFx(f, policy.ModeUnprivileged, nil)
	f.Add("GET", "/v1/transfers", "", "application/json")
	f.Add("POST", "/v1/transfers", `{"kind":"upload","path":"/x"}`, "application/json")
	f.Add("DELETE", "/v1/transfers/../x?remote=true&confirm=a.b", "", "")
	f.Add("PUT", "/v1/settings", `{"workers":-1}`, "application/json")
	f.Add("POST", "/v1/automations", `{"name":"x","dir":"/","post":"delete"}`, "application/json")
	f.Add("POST", "/v1/transfers/abc/pause", "", "")
	f.Fuzz(func(t *testing.T, method, path, body, ctype string) {
		if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, " \r\n\x00") || strings.ContainsAny(method, " \r\n\x00") || method == "" {
			return
		}
		u, err := parseURL(path)
		if err != nil {
			return
		}
		r := &http.Request{Method: method, URL: u, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}
		r.Header.Set("Authorization", "Bearer "+fx.admin)
		r.Header.Set("Content-Type", ctype)
		w := httptest.NewRecorder()
		fx.h.ServeHTTP(w, r)
		if w.Code >= 500 {
			t.Fatalf("%s %s %q -> %d %s", method, path, body, w.Code, w.Body)
		}
	})
}
