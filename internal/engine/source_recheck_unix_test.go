//go:build darwin || linux

package engine

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestSourceRecheckDoesNotWaitForFIFOPeer(t *testing.T) {
	dir := t.TempDir()
	name := "source"
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	expected, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("FIFO unavailable: %v", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	sd := &sourceDir{root: root}
	done := make(chan error, 1)
	go func() {
		f, err := sd.openCandidate(name, expected)
		if f != nil {
			f.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO accepted as a previously observed regular file")
		}
	case <-time.After(2 * time.Second):
		// Release a potentially blocked reader before the test returns.
		fd, err := syscall.Open(path, syscall.O_WRONLY|syscall.O_NONBLOCK, 0)
		if err == nil {
			syscall.Close(fd)
			<-done
		}
		t.Fatal("opening a source replaced by a FIFO waited for a writer")
	}
}
