package engine

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"xfer/internal/backend"
)

type sourceRecheckBackend struct {
	backend.Backend
	afterStat func() error
	once      sync.Once
	hookErr   error
}

func (b *sourceRecheckBackend) Stat(ctx context.Context, id string) (*backend.Object, error) {
	object, err := b.Backend.Stat(ctx, id)
	if err != nil {
		return nil, err
	}
	b.once.Do(func() { b.hookErr = b.afterStat() })
	return object, b.hookErr
}

func sourceRecheckWrite(path string, b []byte, mod time.Time) error {
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return err
	}
	return os.Chtimes(path, mod, mod)
}

func TestSourceRecheckBeforeDeleteAfterRemoteStat(t *testing.T) {
	for _, variant := range []string{"unchanged", "new-inode", "rewritten-in-place"} {
		t.Run(variant, func(t *testing.T) {
			mod := time.Unix(1700000000, 0)
			source := bytes.Repeat([]byte{0x48}, 2*(256<<10)+17)
			other := bytes.Repeat([]byte{0x65}, len(source))
			var path string
			fix := newEnv(t, func(b backend.Backend) backend.Backend {
				return &sourceRecheckBackend{Backend: b, afterStat: func() error {
					switch variant {
					case "unchanged":
						return nil
					case "new-inode":
						if err := os.Rename(path, path+".original"); err != nil {
							return err
						}
					}
					return sourceRecheckWrite(path, other, mod)
				}}
			}, func(c *Config) { c.AllowSourceDelete = true })
			path = filepath.Join(fix.root, "source.bin")
			if err := sourceRecheckWrite(path, source, mod); err != nil {
				t.Fatal(err)
			}
			en := fix.engine()
			defer en.Close()
			tr, err := en.Upload(UploadReq{Path: path, DeleteSource: true})
			if err != nil {
				t.Fatal(err)
			}
			tr = wait(t, en, tr.ID)
			got, err := os.ReadFile(path)
			if variant == "unchanged" {
				if tr.State != StateCompleted || tr.PostPending || !os.IsNotExist(err) {
					t.Fatalf("unchanged file should be deleted after genuine confirmation: %s pending=%v read=%v (%s)", tr.State, tr.PostPending, err, tr.Error)
				}
				return
			}
			if err != nil || !bytes.Equal(got, other) {
				t.Fatalf("same-size and mtime replacement was lost: state=%s pending=%v read=%v (%s)", tr.State, tr.PostPending, err, tr.Error)
			}
			if tr.State != StateFailed || !tr.PostPending || tr.Checksum == "" {
				t.Fatalf("the verified upload should remain pending after a same-metadata change: %s pending=%v (%s)", tr.State, tr.PostPending, tr.Error)
			}
		})
	}
}

func TestSourceRecheckBeforeResumedMove(t *testing.T) {
	for _, variant := range []string{"unchanged", "different-mtime", "same-mtime", "symlink"} {
		t.Run(variant, func(t *testing.T) {
			mod := time.Unix(1700000100, 0)
			source := bytes.Repeat([]byte{0x52}, 2*(256<<10)+53)
			other := bytes.Repeat([]byte{0x75}, len(source))
			fix := newEnv(t, nil, nil)
			path, dest := filepath.Join(fix.root, "input.bin"), filepath.Join(fix.root, "done")
			if err := sourceRecheckWrite(path, source, mod); err != nil {
				t.Fatal(err)
			}
			// A regular file in place of the destination directory leaves the
			// verified upload pending without touching the source path.
			if err := os.WriteFile(dest, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			en := fix.engine()
			defer en.Close()
			tr, err := en.Upload(UploadReq{Path: path, moveTo: dest})
			if err != nil {
				t.Fatal(err)
			}
			tr = wait(t, en, tr.ID)
			if tr.State != StateFailed || !tr.PostPending || tr.Checksum == "" {
				t.Fatalf("expected a finalized upload with a pending move: %s pending=%v (%s)", tr.State, tr.PostPending, tr.Error)
			}
			if err := en.Close(); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(dest); err != nil {
				t.Fatal(err)
			}
			switch variant {
			case "different-mtime":
				if err := sourceRecheckWrite(path, other, mod.Add(time.Second)); err != nil {
					t.Fatal(err)
				}
			case "same-mtime":
				if err := os.Rename(path, path+".original"); err != nil {
					t.Fatal(err)
				}
				if err := sourceRecheckWrite(path, other, mod); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Rename(path, path+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Base(path)+".original", path); err != nil {
					t.Skipf("symlink unavailable: %v", err)
				}
			}
			reopened := fix.engine()
			defer reopened.Close()
			if err := reopened.Resume(tr.ID); err != nil {
				t.Fatal(err)
			}
			tr = wait(t, reopened, tr.ID)
			target := filepath.Join(dest, filepath.Base(path))
			if variant == "unchanged" {
				got, err := os.ReadFile(target)
				if tr.State != StateCompleted || tr.PostPending || err != nil || !bytes.Equal(got, source) {
					t.Fatalf("unchanged verified bytes should move once on restart: %s pending=%v read=%v (%s)", tr.State, tr.PostPending, err, tr.Error)
				}
				return
			}
			info, err := os.Lstat(path)
			if err != nil || (variant == "symlink" && info.Mode()&fs.ModeSymlink == 0) {
				t.Fatalf("the replacement should remain at its original name: %s pending=%v stat=%v (%s)", tr.State, tr.PostPending, err, tr.Error)
			}
			if _, err := os.Lstat(target); !os.IsNotExist(err) {
				t.Fatalf("the replacement was moved: %v", err)
			}
			if variant == "symlink" {
				got, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(got, source) {
					t.Fatalf("resume followed the replacement symlink and moved its target: %s pending=%v read=%v (%s)", tr.State, tr.PostPending, err, tr.Error)
				}
			}
			if variant == "same-mtime" && (tr.State != StateFailed || !tr.PostPending || tr.Checksum == "") {
				t.Fatalf("the wrong bytes should leave verified cleanup pending: %s pending=%v (%s)", tr.State, tr.PostPending, tr.Error)
			}
			if variant == "different-mtime" && (tr.State != StateCompleted || tr.PostPending) {
				t.Fatalf("a source with changed metadata should retain the ordinary skip behavior: %s pending=%v (%s)", tr.State, tr.PostPending, tr.Error)
			}
		})
	}
}
