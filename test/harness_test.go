package test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

var binDir string

func TestMain(m *testing.M) {
	wd, _ := os.Getwd()
	binDir = filepath.Join(filepath.Dir(wd), "bin")
	os.MkdirAll(binDir, 0o755)
	for _, c := range []string{"xferd", "xfer", "mockcloud"} {
		args := []string{"build"}
		if os.Getenv("XFER_RACE_BUILD") != "" {
			args = append(args, "-race") // run the real daemon processes under the race detector
		}
		args = append(args, "-o", filepath.Join(binDir, c), "./cmd/"+c)
		cmd := exec.Command("go", args...)
		cmd.Dir = filepath.Dir(wd)
		if out, err := cmd.CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "build %s: %v\n%s", c, err, out)
			os.Exit(1)
		}
	}
	os.Exit(m.Run())
}

func freePort(t testing.TB) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

type rig struct {
	t       testing.TB
	dir     string // work dir
	root    string // allowed root
	state   string
	sock    string
	tokFile string
	cfgPath string
	cfg     map[string]any
	mock    *exec.Cmd
	mockURL string
	daemon  *exec.Cmd
	logf    *os.File
}

type rigOpts struct {
	discard  bool
	latency  string
	tweakCfg func(map[string]any)
	noMock   bool
}

// workBase returns the scratch root for rigs: XFER_WORK_DIR if set, else
// <module root>/.work. Only the socket may need a shorter private directory.
func workBase() string {
	if d := os.Getenv("XFER_WORK_DIR"); d != "" {
		return d
	}
	if abs, err := filepath.Abs(filepath.Join("..", ".work")); err == nil {
		return abs
	}
	return filepath.Join(os.TempDir(), "xfer-work")
}

func newRig(t testing.TB, o rigOpts) *rig {
	t.Helper()
	base := workBase()
	os.MkdirAll(base, 0o755)
	dir, err := os.MkdirTemp(base, "rig-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	r := &rig{t: t, dir: dir, root: filepath.Join(dir, "files"), state: filepath.Join(dir, "state"), sock: filepath.Join(dir, "run", "xferd.sock")}
	os.MkdirAll(r.root, 0o700)
	// Leave room for a terminating byte on systems with a 104-byte sun_path.
	if len(r.sock) >= 104 {
		base := os.TempDir()
		if len(filepath.Join(base, "xfer-4294967295", "xferd.sock")) >= 104 {
			base = "/tmp"
		}
		short, err := os.MkdirTemp(base, "xfer-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(short) })
		r.sock = filepath.Join(short, "xferd.sock")
	} else if err := os.MkdirAll(filepath.Dir(r.sock), 0o700); err != nil {
		t.Fatal(err)
	}
	if !o.noMock {
		// backend credential
		btok := filepath.Join(dir, "backend.token")
		os.WriteFile(btok, []byte("BACKEND-SECRET-abc123\n"), 0o600)
		addr := freePort(t)
		args := []string{"-listen", addr, "-token-file", btok}
		if o.discard {
			args = append(args, "-discard")
		} else {
			args = append(args, "-data", filepath.Join(dir, "cloud"))
		}
		if o.latency != "" {
			args = append(args, "-latency", o.latency)
		}
		r.mock = exec.Command(filepath.Join(binDir, "mockcloud"), args...)
		r.mock.Stderr = io.Discard
		if err := r.mock.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.mock.Process.Kill(); r.mock.Wait() })
		r.mockURL = "http://" + addr
		waitTCP(t, addr)
		r.cfg = map[string]any{
			"state_dir": r.state, "listen": "unix://" + r.sock, "allowed_roots": []string{r.root},
			"backend": map[string]any{"type": "http", "url": r.mockURL, "token_file": btok},
			"workers": 8, "chunk_size_mb": 5, "memory_budget_mb": 128, "max_active": 8,
		}
		if o.tweakCfg != nil {
			o.tweakCfg(r.cfg)
		}
		r.writeCfg()
		r.tokFile = filepath.Join(dir, "admin.token")
		if out, err := exec.Command(filepath.Join(binDir, "xferd"), "init", "--config", r.cfgPath, "--token-out", r.tokFile).CombinedOutput(); err != nil {
			t.Fatalf("init: %v %s", err, out)
		}
	}
	return r
}

func waitTCP(t testing.TB, addr string) {
	for i := 0; i < 100; i++ {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("tcp not up", addr)
}

func (r *rig) writeCfg() {
	r.cfgPath = filepath.Join(r.dir, "xferd.json")
	b, _ := json.Marshal(r.cfg)
	os.WriteFile(r.cfgPath, b, 0o640)
}

func (r *rig) start() {
	r.t.Helper()
	r.writeCfg()
	lf, _ := os.OpenFile(filepath.Join(r.dir, "xferd.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	r.logf = lf
	r.daemon = exec.Command(filepath.Join(binDir, "xferd"), "run", "--config", r.cfgPath)
	r.daemon.Stderr, r.daemon.Stdout = lf, lf
	if err := r.daemon.Start(); err != nil {
		r.t.Fatal(err)
	}
	d := r.daemon
	r.t.Cleanup(func() { d.Process.Kill(); d.Wait() })
	for i := 0; i < 200; i++ {
		if _, err := r.cli("health"); err == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	b, _ := os.ReadFile(filepath.Join(r.dir, "xferd.log"))
	r.t.Fatalf("daemon did not start:\n%s", b)
}

func (r *rig) kill9() {
	r.daemon.Process.Signal(syscall.SIGKILL)
	r.daemon.Wait()
}

func (r *rig) stop() {
	r.daemon.Process.Signal(syscall.SIGTERM)
	r.daemon.Wait()
}

func (r *rig) cli(args ...string) (string, error) {
	full := append([]string{"--server", "unix://" + r.sock, "--token-file", r.tokFile}, args...)
	cmd := exec.Command(filepath.Join(binDir, "xfer"), full...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if err != nil {
		return out.String() + errb.String(), err
	}
	return out.String(), nil
}

func (r *rig) cliJSON(args ...string) map[string]any {
	r.t.Helper()
	s, err := r.cli(args...)
	if err != nil {
		r.t.Fatalf("xfer %v: %v\n%s", args, err, s)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		r.t.Fatalf("xfer %v: bad json: %v\n%s", args, err, s)
	}
	return m
}

func (r *rig) transfer(id string) map[string]any { r.t.Helper(); return r.cliJSON("status", id) }

func (r *rig) waitState(id string, d time.Duration, states ...string) map[string]any {
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		m := r.transfer(id)
		for _, s := range states {
			if m["state"] == s {
				return m
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	r.t.Fatalf("transfer %s did not reach %v: %v", id, states, r.transfer(id))
	return nil
}

func (r *rig) randomFile(name string, size int64) (string, string) {
	p := filepath.Join(r.root, name)
	f, err := os.Create(p)
	if err != nil {
		r.t.Fatal(err)
	}
	h := sha256.New()
	buf := make([]byte, 1<<20)
	for left := size; left > 0; {
		n := int64(len(buf))
		if left < n {
			n = left
		}
		rand.Read(buf[:n])
		f.Write(buf[:n])
		h.Write(buf[:n])
		left -= n
	}
	f.Close()
	return p, hex.EncodeToString(h.Sum(nil))
}

func fileSHA(t testing.TB, p string) string {
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil))
}

func num(m map[string]any, k string) int64 { v, _ := m[k].(float64); return int64(v) }

func vmHWM(pid int) int64 { // peak resident set in bytes
	b, _ := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "VmHWM:") {
			f := strings.Fields(l)
			v, _ := strconv.ParseInt(f[1], 10, 64)
			return v * 1024
		}
	}
	return -1
}

func fmtInt(i int) string { return strconv.Itoa(i) }

// The socket limit is in bytes. A long scratch path must still work and keep
// all transfer data on the filesystem the caller selected.
func TestRigLongScratchPath(t *testing.T) {
	base := filepath.Join(t.TempDir(), strings.Repeat("folder", 20))
	t.Setenv("XFER_WORK_DIR", base)
	r := newRig(t, rigOpts{noMock: true})
	if filepath.Dir(r.dir) != base {
		t.Fatal("changed scratch filesystem")
	}
	st, err := os.Stat(filepath.Dir(r.sock))
	if err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("socket needs a private directory: %v %v", st, err)
	}
	l, err := net.Listen("unix", r.sock)
	if err != nil {
		t.Fatalf("bind failed for %d-byte path: %v", len(r.sock), err)
	}
	l.Close()
}
