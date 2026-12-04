package engine

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func waitFor(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func completed(en *Engine) (n int) {
	for _, t := range en.List() {
		if t.State == StateCompleted {
			n++
		}
	}
	return
}

func autoEnv(t *testing.T, tweak func(*Config)) (*env, *Engine, string) {
	e := newEnv(t, nil, tweak)
	en := e.engine()
	dir := filepath.Join(e.root, "watch")
	os.MkdirAll(dir, 0o700)
	return e, en, dir
}

func TestWatchWaitsForFileToBeStable(t *testing.T) {
	_, en, dir := autoEnv(t, nil)
	defer en.Close()
	if _, err := en.AddAutomation(Automation{Name: "w", Dir: dir, StableFor: 500 * time.Millisecond, Interval: 50 * time.Millisecond, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "growing.mov")
	f, _ := os.Create(p)
	var wrote atomic.Int64
	stop := time.After(1200 * time.Millisecond)
	tk := time.NewTicker(100 * time.Millisecond)
	for done := false; !done; {
		select {
		case <-tk.C:
			f.Write(make([]byte, 100000))
			wrote.Add(100000)
			if n := len(en.List()); n != 0 {
				t.Fatalf("file uploaded while still growing (%d transfers, %d bytes written)", n, wrote.Load())
			}
		case <-stop:
			done = true
		}
	}
	f.Close()
	waitFor(t, 8*time.Second, "upload after stable", func() bool { return completed(en) == 1 })
	l := en.List()
	if len(l) != 1 || l[0].Size != wrote.Load() {
		t.Fatalf("want exactly one upload of the final %d bytes, got %+v", wrote.Load(), l)
	}
}

func TestWatchIgnoresTempHiddenSymlinkAndExcluded(t *testing.T) {
	e, en, dir := autoEnv(t, nil)
	defer en.Close()
	os.WriteFile(filepath.Join(dir, "a.mov.part"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(dir, "b.tmp"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(dir, ".hidden"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(dir, "skip.log"), []byte("x"), 0o600)
	outside := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(outside, []byte("secret"), 0o600)
	os.Symlink(outside, filepath.Join(dir, "link.mov"))
	os.Symlink(e.root, filepath.Join(dir, "dirlink"))
	os.WriteFile(filepath.Join(dir, "good.mov"), []byte("good"), 0o600)
	en.AddAutomation(Automation{Name: "w", Dir: dir, Exclude: []string{"*.log"}, StableFor: 100 * time.Millisecond, Interval: 30 * time.Millisecond, Enabled: true})
	waitFor(t, 5*time.Second, "good.mov", func() bool { return completed(en) >= 1 })
	time.Sleep(500 * time.Millisecond)
	l := en.List()
	if len(l) != 1 || l[0].Name != "good.mov" {
		var names []string
		for _, x := range l {
			names = append(names, x.Name)
		}
		t.Fatalf("unexpected uploads: %v", names)
	}
}

func TestWatchDoesNotReuploadAfterRestart(t *testing.T) {
	e, en, dir := autoEnv(t, nil)
	os.WriteFile(filepath.Join(dir, "once.bin"), []byte("hello"), 0o600)
	en.AddAutomation(Automation{Name: "w", Dir: dir, StableFor: 100 * time.Millisecond, Interval: 30 * time.Millisecond, Enabled: true})
	waitFor(t, 5*time.Second, "first upload", func() bool { return completed(en) == 1 })
	en.Close()
	en2 := e.engine()
	defer en2.Close()
	time.Sleep(600 * time.Millisecond)
	if n := len(en2.List()); n != 1 {
		t.Fatalf("restart re-uploaded: %d transfers", n)
	}
	if len(en2.ListAutomations()) != 1 {
		t.Fatal("automation definition not persisted")
	}
	// a modified file is a new version and does upload
	time.Sleep(10 * time.Millisecond)
	os.WriteFile(filepath.Join(dir, "once.bin"), []byte("hello again"), 0o600)
	waitFor(t, 5*time.Second, "second version", func() bool { return completed(en2) == 2 })
}

func TestAutomationValidation(t *testing.T) {
	e, en, dir := autoEnv(t, nil)
	defer en.Close()
	if _, err := en.AddAutomation(Automation{Name: "x", Dir: t.TempDir()}); err == nil {
		t.Fatal("dir outside allowed roots accepted")
	}
	if _, err := en.AddAutomation(Automation{Name: "x", Dir: dir, Post: "delete"}); err == nil {
		t.Fatal("post=delete accepted while policy forbids source deletion")
	}
	if _, err := en.AddAutomation(Automation{Name: "x", Dir: dir, Post: "rm -rf"}); err == nil {
		t.Fatal("unknown post action accepted")
	}
	if _, err := en.AddAutomation(Automation{Name: "x", Dir: filepath.Join(e.root, "nope")}); err == nil {
		t.Fatal("missing dir accepted")
	}
	if _, err := en.AddAutomation(Automation{Name: "x", Dir: dir, Interval: time.Nanosecond}); err == nil {
		t.Fatal("absurd poll interval accepted")
	}
}

func TestWatchPostDeleteAndMove(t *testing.T) {
	_, en, dir := autoEnv(t, func(c *Config) { c.AllowSourceDelete = true })
	defer en.Close()
	delDir := filepath.Join(dir, "del")
	movDir := filepath.Join(dir, "mov")
	os.MkdirAll(delDir, 0o700)
	os.MkdirAll(movDir, 0o700)
	os.WriteFile(filepath.Join(delDir, "d.bin"), []byte("delete me after upload"), 0o600)
	os.WriteFile(filepath.Join(movDir, "m.bin"), []byte("move me after upload"), 0o600)
	if _, err := en.AddAutomation(Automation{Name: "d", Dir: delDir, Post: "delete", StableFor: 100 * time.Millisecond, Interval: 30 * time.Millisecond, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := en.AddAutomation(Automation{Name: "m", Dir: movDir, Post: "move", StableFor: 100 * time.Millisecond, Interval: 30 * time.Millisecond, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 8*time.Second, "both done", func() bool { return completed(en) == 2 })
	waitFor(t, 3*time.Second, "source removed", func() bool { _, err := os.Stat(filepath.Join(delDir, "d.bin")); return err != nil })
	waitFor(t, 3*time.Second, "source moved", func() bool {
		_, err := os.Stat(filepath.Join(movDir, "m.bin"))
		ents, _ := os.ReadDir(filepath.Join(movDir, ".xfer-done"))
		return err != nil && len(ents) == 1
	})
	time.Sleep(300 * time.Millisecond)
	if n := len(en.List()); n != 2 {
		t.Fatalf("moved file was picked up again: %d transfers", n)
	}
}

func TestWatchRecursiveAndMany(t *testing.T) {
	_, en, dir := autoEnv(t, nil)
	defer en.Close()
	const N = 300
	for i := 0; i < N; i++ {
		sub := filepath.Join(dir, "a", string(rune('a'+i%5)))
		os.MkdirAll(sub, 0o700)
		os.WriteFile(filepath.Join(sub, "f"+string(rune('0'+i%10))+"-"+time.Now().Format("150405.000000000")+".bin"), []byte{byte(i)}, 0o600)
	}
	en.AddAutomation(Automation{Name: "r", Dir: dir, Recursive: true, StableFor: 100 * time.Millisecond, Interval: 50 * time.Millisecond, Enabled: true})
	waitFor(t, 60*time.Second, "all files", func() bool { return completed(en) == N })
}

func TestPanicInWorkerFailsTransferNotProcess(t *testing.T) {
	var s *spy
	e := newEnv(t, withSpy(&s), nil)
	s.putHook = func(n int, call int64) error { panic("boom") }
	en := e.engine()
	defer en.Close()
	src, _ := e.file("pp.bin", 1<<20)
	tr, _ := en.Upload(UploadReq{Path: src})
	tr = wait(t, en, tr.ID)
	if tr.State != StateFailed || tr.Error == "" {
		t.Fatalf("%+v", tr)
	}
	// the engine is still alive and usable
	s.putHook = nil
	tr2, _ := en.Upload(UploadReq{Path: src})
	if tr2 = wait(t, en, tr2.ID); tr2.State != StateCompleted {
		t.Fatalf("%+v", tr2)
	}
}

func TestJournalCompactionPreservesState(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	src, _ := e.file("c.bin", 2<<20)
	for i := 0; i < 5; i++ {
		tr, _ := en.Upload(UploadReq{Path: src})
		wait(t, en, tr.ID)
	}
	before := en.List()
	sz := en.Stats().JournalBytes
	if err := en.Compact(); err != nil {
		t.Fatal(err)
	}
	if after := en.Stats().JournalBytes; after >= sz {
		t.Fatalf("compaction did not shrink the journal: %d -> %d", sz, after)
	}
	en.Close()
	en2 := e.engine()
	defer en2.Close()
	after := en2.List()
	if len(after) != len(before) {
		t.Fatal("transfers lost across compaction")
	}
	for i := range after {
		if after[i].ID != before[i].ID || after[i].State != StateCompleted || after[i].PartsDone != before[i].PartsDone {
			t.Fatalf("%+v vs %+v", after[i], before[i])
		}
	}
}
