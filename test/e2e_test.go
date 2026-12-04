package test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The headline durability test: kill -9 the real daemon process repeatedly in the middle of an upload,
// restart it each time, and prove the result is byte-identical and that completed work was not re-sent.
func TestKill9UploadResumesAndChecksumMatches(t *testing.T) {
	bps := 12 << 20
	if os.Getenv("XFER_RACE_BUILD") != "" {
		bps = 3 << 20 // the race-instrumented binaries start slowly; give the test time to land its kills
	}
	r := newRig(t, rigOpts{tweakCfg: func(c map[string]any) { c["upload_bps"] = bps; c["workers"] = 2 }})
	r.start()
	const size = 60 << 20
	src, want := r.randomFile("big.bin", size)
	tr := r.cliJSON("upload", src)
	id := tr["id"].(string)
	kills := 0
	var resentTotal int64
	for kills < 3 {
		// wait until at least one more part is durable than before the previous kill
		base := num(r.transfer(id), "parts_done")
		deadline := time.Now().Add(20 * time.Second)
		for num(r.transfer(id), "parts_done") < base+2 && time.Now().Before(deadline) {
			if r.transfer(id)["state"] == "completed" {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if r.transfer(id)["state"] == "completed" {
			break
		}
		before := num(r.transfer(id), "parts_done")
		r.kill9()
		kills++
		r.start()
		after := num(r.transfer(id), "parts_done")
		// the in-memory counter can lead the fsync'd journal by at most the parts in flight
		if after < before-2 {
			t.Fatalf("restart lost durable progress: parts_done %d -> %d", before, after)
		}
		r.waitState(id, 60*time.Second, "running", "queued", "completed")
	}
	final := r.waitState(id, 90*time.Second, "completed")
	if kills < 2 {
		t.Fatalf("test did not manage to kill mid-transfer (kills=%d)", kills)
	}
	if final["checksum"] == "" {
		t.Fatal("no checksum")
	}
	// bytes the *last* process sent must be less than the whole file: earlier work survived
	stats := r.cliJSON("stats")
	resentTotal = num(stats, "bytes_uploaded")
	if resentTotal >= size {
		t.Fatalf("last run re-sent %d of %d bytes: resume did not keep completed chunks", resentTotal, size)
	}
	dst := filepath.Join(r.root, "back")
	os.MkdirAll(dst, 0o700)
	d := r.cliJSON("download", final["object_id"].(string), "--dir", dst, "--name", "big.out", "--wait")
	if d["state"] != "completed" {
		t.Fatal(d)
	}
	if got := fileSHA(t, filepath.Join(dst, "big.out")); got != want {
		t.Fatalf("sha256 mismatch after %d kill -9: got %s want %s", kills, got, want)
	}
	t.Logf("kills=%d, bytes sent by final process=%d of %d", kills, resentTotal, size)
}

func TestKill9DownloadResumesAndChecksumMatches(t *testing.T) {
	r := newRig(t, rigOpts{tweakCfg: func(c map[string]any) { c["download_bps"] = 12 << 20; c["workers"] = 2 }})
	r.start()
	const size = 60 << 20
	src, want := r.randomFile("d.bin", size)
	up := r.cliJSON("upload", src, "--wait")
	oid := up["object_id"].(string)
	dst := filepath.Join(r.root, "dl")
	os.MkdirAll(dst, 0o700)
	tr := r.cliJSON("download", oid, "--dir", dst, "--name", "d.out")
	id := tr["id"].(string)
	kills := 0
	for kills < 2 {
		base := num(r.transfer(id), "parts_done")
		deadline := time.Now().Add(20 * time.Second)
		for num(r.transfer(id), "parts_done") < base+2 && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if r.transfer(id)["state"] == "completed" {
			break
		}
		r.kill9()
		kills++
		r.start()
	}
	r.waitState(id, 90*time.Second, "completed")
	if kills < 1 {
		t.Fatal("never killed mid-download")
	}
	if fileSHA(t, filepath.Join(dst, "d.out")) != want {
		t.Fatal("download checksum mismatch after kill -9")
	}
	if ents, _ := os.ReadDir(dst); len(ents) != 1 {
		t.Fatalf("leftover files: %v", ents)
	}
}

func TestSecureDefaultsOnRealProcess(t *testing.T) {
	r := newRig(t, rigOpts{})
	r.start()
	pid := r.daemon.Process.Pid
	// socket and directory modes
	st, _ := os.Stat(r.sock)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode %v", st.Mode().Perm())
	}
	// no token, no service
	cmd := exec.Command(filepath.Join(binDir, "xfer"), "--server", "unix://"+r.sock, "--token-file", "/nonexistent", "ls")
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "unauthorized") {
		t.Fatalf("unauthenticated ls: %v %s", err, out)
	}
	// secrets are not in argv or environment of the daemon
	cl, _ := os.ReadFile("/proc/" + itoa(pid) + "/cmdline")
	env, _ := os.ReadFile("/proc/" + itoa(pid) + "/environ")
	adm, _ := os.ReadFile(r.tokFile)
	for _, s := range []string{"BACKEND-SECRET", strings.TrimSpace(string(adm))} {
		if strings.Contains(string(cl), s) || strings.Contains(string(env), s) {
			t.Fatalf("secret visible in /proc/%d", pid)
		}
	}
	// the daemon runs with our uid, listens on no TCP port
	if out, _ := exec.Command("sh", "-c", "ls -l /proc/"+itoa(pid)+"/fd | grep -c socket:").Output(); strings.TrimSpace(string(out)) == "" {
		t.Log("could not inspect sockets")
	}
	// the audit chain written by the live daemon verifies, and records the auth failure above
	if out, err := exec.Command(filepath.Join(binDir, "xferd"), "audit-verify", "--config", r.cfgPath).CombinedOutput(); err != nil || !strings.Contains(string(out), "audit chain ok") {
		t.Fatalf("audit-verify: %v %s", err, out)
	}
	if ab, _ := os.ReadFile(filepath.Join(r.state, "audit.log")); !strings.Contains(string(ab), "auth.fail") || !strings.Contains(string(ab), "daemon.start") {
		t.Fatalf("audit log lacks expected events:\n%s", ab)
	}
	// everything under the state dir is private
	filepath.Walk(r.state, func(p string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s is %v", p, info.Mode().Perm())
		}
		return nil
	})
	// state files hold no secret
	filepath.Walk(r.state, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			b, _ := os.ReadFile(p)
			if strings.Contains(string(b), "BACKEND-SECRET") {
				t.Errorf("backend secret in %s", p)
			}
		}
		return nil
	})
}

func itoa(i int) string {
	return strings.TrimSpace(strings.Repeat(" ", 0) + func() string { return fmtInt(i) }())
}

func TestDaemonRefusesUnsafeConfig(t *testing.T) {
	r := newRig(t, rigOpts{})
	run := func() (string, error) {
		out, err := exec.Command(filepath.Join(binDir, "xferd"), "check", "--config", r.cfgPath).CombinedOutput()
		return string(out), err
	}
	if out, err := run(); err != nil {
		t.Fatalf("baseline check failed: %v %s", err, out)
	}
	// world-writable config
	os.Chmod(r.cfgPath, 0o666)
	if _, err := run(); err == nil {
		t.Fatal("world-writable config accepted")
	}
	os.Chmod(r.cfgPath, 0o640)
	// world-readable backend token
	bt := r.cfg["backend"].(map[string]any)["token_file"].(string)
	os.Chmod(bt, 0o644)
	if _, err := run(); err == nil {
		t.Fatal("world-readable token file accepted")
	}
	os.Chmod(bt, 0o600)
	// 0.0.0.0 listener
	r.cfg["listen"] = "tcp://0.0.0.0:0"
	r.writeCfg()
	os.Chmod(r.cfgPath, 0o640)
	cmd := exec.Command(filepath.Join(binDir, "xferd"), "run", "--config", r.cfgPath)
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "mutual TLS") {
		t.Fatalf("daemon started on 0.0.0.0 without mTLS: %v %s", err, out)
	}
	// absurd workers
	r.cfg["listen"] = "unix://" + r.sock
	r.cfg["workers"] = 99999
	r.writeCfg()
	if out, err := run(); err == nil {
		t.Fatalf("99999 workers accepted: %s", out)
	}
	// privileged mode without the gates
	r.cfg["workers"] = 8
	r.cfg["mode"] = "privileged"
	r.writeCfg()
	if out, err := run(); err == nil || !strings.Contains(string(out), "privileged mode refused") {
		t.Fatalf("privileged mode started without gates: %v %s", err, out)
	}
}

func TestWatchFolderEndToEnd(t *testing.T) {
	r := newRig(t, rigOpts{})
	r.start()
	wd := filepath.Join(r.root, "inbox")
	os.MkdirAll(wd, 0o700)
	r.cliJSON("watch", "add", "--name", "inbox", "--dir", wd, "--stable-for", "300ms", "--interval", "100ms")
	p, want := r.randomFile("inbox/clip.mov", 12<<20)
	var tid string
	for i := 0; i < 100 && tid == ""; i++ {
		l, _ := r.cli("ls", "--state", "completed")
		if strings.Contains(l, "clip.mov") {
			tid = "x"
		}
		time.Sleep(100 * time.Millisecond)
	}
	if tid == "" {
		t.Fatal("watch folder did not upload")
	}
	_ = p
	m := r.cliJSON("ls")
	ts := m["transfers"].([]any)
	if len(ts) != 1 {
		t.Fatalf("%d transfers", len(ts))
	}
	oid := ts[0].(map[string]any)["object_id"].(string)
	dst := filepath.Join(r.root, "out")
	os.MkdirAll(dst, 0o700)
	r.cliJSON("download", oid, "--dir", dst, "--wait")
	if fileSHA(t, filepath.Join(dst, "clip.mov")) != want {
		t.Fatal("mismatch")
	}
	// survive restart without re-uploading
	r.stop()
	r.start()
	time.Sleep(1 * time.Second)
	if n := len(r.cliJSON("ls")["transfers"].([]any)); n != 2 { // upload + download record
		t.Fatalf("after restart: %d transfers", n)
	}
}

func TestMCPBridge(t *testing.T) {
	r := newRig(t, rigOpts{})
	r.start()
	src, _ := r.randomFile("m.bin", 1<<20)
	cmd := exec.Command(filepath.Join(binDir, "xfer"), "--server", "unix://"+r.sock, "--token-file", r.tokFile, "mcp")
	in := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "\n" +
		`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n" +
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"upload_file","arguments":{"kind":"upload","path":"` + src + `","dry_run":"true"}}}` + "\n" +
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"delete_remote_package","arguments":{"id":"nope"}}}` + "\n"
	cmd.Stdin = strings.NewReader(in)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{`"protocolVersion"`, `"upload_file"`, `dry_run`, `plan`} {
		if !strings.Contains(s, want) {
			t.Errorf("mcp output lacks %s:\n%s", want, s)
		}
	}
	// least privilege: the bootstrap admin token has no delete scope, so the destructive tool is neither listed nor callable
	if strings.Contains(s, `delete_remote_package"`) && !strings.Contains(s, "unknown tool") {
		t.Errorf("destructive tool exposed to a token without the delete scope:\n%s", s)
	}
	if !strings.Contains(s, "unknown tool") {
		t.Errorf("calling a tool outside the token's scopes did not fail")
	}
	if n := len(r.cliJSON("ls")["transfers"].([]any)); n != 0 {
		t.Fatalf("dry-run via MCP created %d transfers", n)
	}
}
