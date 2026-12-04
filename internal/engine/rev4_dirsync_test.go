package engine

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

// dirSyncs records directory syncs made through syncFile and fails those whose base name is in fail.
type dirSyncs struct {
	mu   sync.Mutex
	seen []string
	fail map[string]bool
}

func recordDirSyncs(t *testing.T, fail ...string) *dirSyncs {
	d := &dirSyncs{fail: map[string]bool{}}
	for _, f := range fail {
		d.fail[f] = true
	}
	old := syncFile
	syncFile = func(f *os.File) error {
		if fi, err := f.Stat(); err == nil && fi.IsDir() {
			d.mu.Lock()
			d.seen = append(d.seen, f.Name())
			bad := d.fail[fi.Name()]
			d.mu.Unlock()
			if bad {
				return errors.New("injected directory sync failure: input/output error")
			}
		}
		return old(f)
	}
	t.Cleanup(func() { syncFile = old })
	return d
}

func (d *dirSyncs) clear() { d.mu.Lock(); d.fail = map[string]bool{}; d.seen = nil; d.mu.Unlock() }

func (d *dirSyncs) synced(path string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, s := range d.seen {
		if filepath.Clean(s) == filepath.Clean(path) {
			return true
		}
	}
	return false
}

// a deleted source's directory entry must be durable before completion is recorded. A failing directory
// sync keeps the deletion pending; Resume re-establishes the barrier although the unlink already happened.
func TestDeleteSyncsSourceDirectoryBeforeCompletion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory sync is a no-op on Windows")
	}
	e := newEnv(t, nil, func(cf *Config) { cf.AllowSourceDelete = true })
	if err := os.Mkdir(filepath.Join(e.root, "srcdir"), 0o700); err != nil {
		t.Fatal(err)
	}
	src, _ := e.file("srcdir/d.bin", 300)
	ds := recordDirSyncs(t, "srcdir")
	en := e.engine()
	defer en.Close()
	u, err := en.Upload(UploadReq{Path: src, DeleteSource: true})
	if err != nil {
		t.Fatal(err)
	}
	u = wait(t, en, u.ID)
	if u.State == StateCompleted || !u.PostPending {
		t.Fatalf("completion recorded although the source directory did not sync: state %s pending %v", u.State, u.PostPending)
	}
	if _, err = os.Stat(src); !os.IsNotExist(err) {
		t.Fatal("setup: the unlink itself should have succeeded")
	}
	ds.clear()
	if err = en.Resume(u.ID); err != nil {
		t.Fatal(err)
	}
	if u = wait(t, en, u.ID); u.State != StateCompleted || u.PostPending {
		t.Fatalf("retry: %s (%s)", u.State, u.Error)
	}
	if !ds.synced(filepath.Dir(src)) {
		t.Fatal("retry recorded completion without syncing the source directory")
	}
}

// a move syncs the source directory, the destination directory and the parent of a destination
// directory it created, before completion is recorded; a failing sync keeps the move pending and a retry
// after the rename already happened re-establishes the barrier.
func TestMoveSyncsDirectoriesBeforeCompletion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory sync is a no-op on Windows")
	}
	for _, failing := range []string{"srcdir", "newdone", "outer"} {
		t.Run(failing, func(t *testing.T) {
			e := newEnv(t, nil, nil)
			if err := os.MkdirAll(filepath.Join(e.root, "srcdir"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(e.root, "outer"), 0o700); err != nil {
				t.Fatal(err)
			}
			src, want := e.file("srcdir/m.bin", 300)
			dest := filepath.Join(e.root, "outer", "newdone")
			ds := recordDirSyncs(t, failing)
			en := e.engine()
			defer en.Close()
			u, err := en.Upload(UploadReq{Path: src, moveTo: dest})
			if err != nil {
				t.Fatal(err)
			}
			u = wait(t, en, u.ID)
			if u.State == StateCompleted || !u.PostPending {
				t.Fatalf("completion recorded although %s did not sync: state %s pending %v", failing, u.State, u.PostPending)
			}
			if fileSum(t, filepath.Join(dest, "m.bin")) != want {
				t.Fatal("setup: the rename itself should have succeeded")
			}
			ds.clear()
			if err = en.Resume(u.ID); err != nil {
				t.Fatal(err)
			}
			if u = wait(t, en, u.ID); u.State != StateCompleted || u.PostPending {
				t.Fatalf("retry: %s (%s)", u.State, u.Error)
			}
			for _, d := range []string{filepath.Dir(src), dest, filepath.Dir(dest)} {
				if !ds.synced(d) {
					t.Errorf("retry recorded completion without syncing %s", d)
				}
			}
		})
	}
}
