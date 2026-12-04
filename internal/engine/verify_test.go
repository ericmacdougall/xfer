package engine

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// The chunk check must compare the whole digest. The served corruption is chosen so that its SHA-256
// shares the first byte with the genuine chunk's, which a prefix-only comparison would accept.
func TestDownloadRejectsCorruptionWithSameDigestPrefix(t *testing.T) {
	var s *spy
	e := newEnv(t, withSpy(&s), nil)
	en := e.engine()
	defer en.Close()
	orig := bytes.Repeat([]byte("xfer-verify!"), 1000) // one part, fixed content
	src := filepath.Join(e.root, "v.bin")
	if err := os.WriteFile(src, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	tr, _ := en.Upload(UploadReq{Path: src})
	tr = wait(t, en, tr.ID)

	want := sha256.Sum256(orig)
	bad := append([]byte(nil), orig...)
	found := false
	for i := uint64(1); i < 1<<20; i++ {
		binary.BigEndian.PutUint64(bad[:8], i)
		if h := sha256.Sum256(bad); h[0] == want[0] && h != want {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("no same-prefix corruption found")
	}
	s.getHook = func(_ int64, rc io.ReadCloser) (io.ReadCloser, error) {
		rc.Close()
		return io.NopCloser(bytes.NewReader(bad)), nil
	}
	dl, err := en.Download(DownloadReq{ObjectID: tr.ObjectID, DestDir: e.root, Name: "v.out"})
	if err != nil {
		t.Fatal(err)
	}
	if dl = wait(t, en, dl.ID); dl.State == StateCompleted {
		t.Fatalf("corrupted chunk with matching digest prefix accepted: %+v", dl)
	}
	if _, err := os.Stat(filepath.Join(e.root, "v.out")); err == nil {
		t.Fatal("corrupt download published")
	}
}
