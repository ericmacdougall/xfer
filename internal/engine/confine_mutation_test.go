package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"xfer/internal/backend"
)

// openEntry itself must refuse a symlink at the name (kills "no-follow flag zeroed").
// openPartial's lstat would catch a pre-planted link first, so the helper is tested directly.
func TestOpenEntryDoesNotFollowSymlink(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("no-follow open is implemented with syscall.Openat, which the standard library has only on Linux")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("target", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, flag := range []int{os.O_RDWR, os.O_RDONLY, os.O_RDWR | os.O_TRUNC} {
		if f, err := openEntry(r, "link", flag, 0); err == nil {
			f.Close()
			t.Fatalf("openEntry(flag %#x) followed a symlink", flag)
		}
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Fatalf("symlink target modified: %q", b)
	}
}

// a regular file swapped in between the open and the identity check must be refused
// (kills "descriptor/entry os.SameFile check skipped": both observations are regular files with one link).
func TestOpenPartialDetectsSwapBetweenOpenAndCheck(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x.xfer-part"), []byte("ours"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "other"), []byte("theirs"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	swapped := false
	setHook(t, func(point, name string) {
		if point == "after-partial-open" && name == "x.xfer-part" {
			if err := r.Rename("other", "x.xfer-part"); err != nil {
				t.Error(err)
			}
			swapped = true
		}
	})
	f, err := openPartial(r, "x.xfer-part")
	if f != nil {
		f.Close()
	}
	if !swapped {
		t.Fatal("seam not reached")
	}
	if err == nil || !strings.Contains(err.Error(), "replaced") {
		t.Fatalf("swap between open and check not detected: %v", err)
	}
}

func testManifest(b []byte, chunk int64) *backend.Manifest {
	m := &backend.Manifest{Size: int64(len(b)), ChunkSize: chunk}
	for off := int64(0); off < int64(len(b)) || off == 0; off += chunk {
		end := min(off+chunk, int64(len(b)))
		h := sha256.Sum256(b[off:end])
		m.Parts = append(m.Parts, hex.EncodeToString(h[:]))
		if end == int64(len(b)) {
			break
		}
	}
	return m
}

// A publish interrupted between link(2) and removing the staging name is finished only if the file
// re-hashes to the manifest; otherwise it is refused and nothing is removed.
func TestFinishInterruptedPublish(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("hard links may need privileges on windows")
	}
	data := []byte(strings.Repeat("0123456789", 100))
	for _, tc := range []struct {
		name    string
		content []byte
		done    bool
	}{{"verified", data, true}, {"corrupt", append([]byte("X"), data[1:]...), false}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			os.WriteFile(filepath.Join(dir, "f.xfer-part"), tc.content, 0o600)
			if err := os.Link(filepath.Join(dir, "f.xfer-part"), filepath.Join(dir, "f")); err != nil {
				t.Skip(err)
			}
			r, _ := os.OpenRoot(dir)
			defer r.Close()
			done, err := finishInterruptedPublish(r, "f.xfer-part", "f", testManifest(data, 256))
			if done != tc.done || (err == nil) != tc.done {
				t.Fatalf("done %v err %v", done, err)
			}
			_, perr := os.Lstat(filepath.Join(dir, "f.xfer-part"))
			if tc.done == !os.IsNotExist(perr) {
				t.Fatalf("staging name state wrong after finish (done %v): %v", tc.done, perr)
			}
			if b, _ := os.ReadFile(filepath.Join(dir, "f")); string(b) != string(tc.content) {
				t.Fatal("destination modified")
			}
		})
	}
}
