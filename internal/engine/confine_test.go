package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// A symlink planted at the sibling partial path must not redirect the download's truncate and writes.
func TestDownloadRefusesSymlinkedPartial(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs privileges on windows")
	}
	for _, target := range []string{"outside", "inside", "hardlink"} {
		t.Run(target, func(t *testing.T) {
			e := newEnv(t, nil, nil)
			en := e.engine()
			defer en.Close()
			src, _ := e.file("s.bin", 3*256<<10)
			tr, _ := en.Upload(UploadReq{Path: src})
			tr = wait(t, en, tr.ID)

			victimDir := t.TempDir() // outside the allowed root
			if target == "inside" {
				victimDir = e.root // even an in-root target is refused: the partial must be our own regular file
			}
			victim := filepath.Join(victimDir, "victim.txt")
			orig := []byte("precious data that must not change")
			if err := os.WriteFile(victim, orig, 0o600); err != nil {
				t.Fatal(err)
			}
			plant := os.Symlink
			if target == "hardlink" {
				plant = os.Link // a second name for an outside file: writes through it would escape the root too
			}
			// Planted at this transfer's own staging name, after admission and before the partial is opened.
			var plantErr error
			setHook(t, func(point, id string) {
				if point == "before-dest-open" {
					plantErr = plant(victim, filepath.Join(e.root, stagingName(id)))
				}
			})
			dl, err := en.Download(DownloadReq{ObjectID: tr.ObjectID, DestDir: e.root, Name: "d.out"})
			if err == nil {
				dl = wait(t, en, dl.ID)
				if plantErr != nil {
					t.Skipf("cannot plant %s: %v", target, plantErr)
				}
				if dl.State == StateCompleted {
					t.Fatalf("download completed through a symlinked partial: %+v", dl)
				}
			}
			got, err := os.ReadFile(victim)
			if err != nil || string(got) != string(orig) {
				t.Fatalf("file behind the planted symlink was modified (%d bytes, err %v)", len(got), err)
			}
			if fi, err := os.Lstat(filepath.Join(e.root, "d.out")); err == nil {
				t.Fatalf("destination published (mode %v)", fi.Mode())
			}
		})
	}
}
