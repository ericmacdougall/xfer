package engine

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func setHook(t *testing.T, fn func(point, arg string)) {
	testHookFn = fn
	t.Cleanup(func() { testHookFn = nil })
}

// an ancestor of the destination directory swapped for a symlink after the policy check
// must not redirect the download outside the allowed root.
func TestDownloadAncestorSwapCannotEscapeRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs privileges on windows")
	}
	e := newEnv(t, nil, nil)
	en := e.engine()
	defer en.Close()
	src, _ := e.file("s.bin", 3*256<<10)
	up, _ := en.Upload(UploadReq{Path: src})
	up = wait(t, en, up.ID)

	if err := os.MkdirAll(filepath.Join(e.root, "a", "b"), 0o700); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(outside, "b"), 0o700); err != nil {
		t.Fatal(err)
	}
	setHook(t, func(point, _ string) {
		if point != "before-dest-open" {
			return
		}
		if err := os.Rename(filepath.Join(e.root, "a"), filepath.Join(e.root, "a.orig")); err != nil {
			t.Error(err)
		}
		if err := os.Symlink(outside, filepath.Join(e.root, "a")); err != nil {
			t.Error(err)
		}
	})
	dl, err := en.Download(DownloadReq{ObjectID: up.ObjectID, DestDir: filepath.Join(e.root, "a", "b"), Name: "x.out"})
	if err != nil {
		t.Fatal(err)
	}
	dl = wait(t, en, dl.ID)
	ents, _ := os.ReadDir(filepath.Join(outside, "b"))
	if len(ents) != 0 || dl.State == StateCompleted {
		t.Fatalf("download escaped the allowed root through a swapped ancestor: state %s, outside entries %v", dl.State, ents)
	}
}

// The partial entry is swapped for another regular file after verification: the swapped-in file must not be
// published as the verified download.
func TestDownloadPublishRefusesSwappedPartial(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	defer en.Close()
	src, _ := e.file("s.bin", 3*256<<10)
	up, _ := en.Upload(UploadReq{Path: src})
	up = wait(t, en, up.ID)
	evil := bytes.Repeat([]byte("E"), 3*256<<10)
	setHook(t, func(point, dir string) {
		if point != "before-publish" {
			return
		}
		tmp := filepath.Join(dir, "evil.tmp")
		if err := os.WriteFile(tmp, evil, 0o600); err != nil {
			t.Error(err)
		}
		staged := stagingFiles(t, dir)
		if len(staged) != 1 {
			t.Errorf("staging files %v", staged)
			return
		}
		if err := os.Rename(tmp, staged[0]); err != nil {
			t.Error(err)
		}
	})
	dl, err := en.Download(DownloadReq{ObjectID: up.ObjectID, DestDir: e.root, Name: "p.out"})
	if err != nil {
		t.Fatal(err)
	}
	dl = wait(t, en, dl.ID)
	got, _ := os.ReadFile(filepath.Join(e.root, "p.out"))
	if dl.State == StateCompleted || bytes.Equal(got, evil) {
		t.Fatalf("unverified swapped-in file published: state %s, published evil bytes %v", dl.State, bytes.Equal(got, evil))
	}
}

// A destination created just before the publish step must never be replaced when overwrite is off.
func TestDownloadPublishNeverOverwritesConcurrentDestination(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	defer en.Close()
	src, _ := e.file("s.bin", 1000)
	up, _ := en.Upload(UploadReq{Path: src})
	up = wait(t, en, up.ID)
	mine := []byte("a file the user created meanwhile")
	setHook(t, func(point, dir string) {
		if point == "before-publish" {
			if err := os.WriteFile(filepath.Join(dir, "n.out"), mine, 0o600); err != nil {
				t.Error(err)
			}
		}
	})
	dl, err := en.Download(DownloadReq{ObjectID: up.ObjectID, DestDir: e.root, Name: "n.out"})
	if err != nil {
		t.Fatal(err)
	}
	dl = wait(t, en, dl.ID)
	got, _ := os.ReadFile(filepath.Join(e.root, "n.out"))
	if dl.State == StateCompleted || !bytes.Equal(got, mine) {
		t.Fatalf("concurrently created destination replaced: state %s, preserved %v", dl.State, bytes.Equal(got, mine))
	}
}
