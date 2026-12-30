// SPDX-License-Identifier: Apache-2.0 OR MIT

//go:build darwin || linux

package service

import (
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func TestSocketMode(t *testing.T) {
	// A mask that takes nothing away shows whether the code relies on it.
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	path := filepath.Join(shortFolder(t), "s")
	listener := ok[net.Listener](t)(Listen(path))
	info := ok[fs.FileInfo](t)(os.Lstat(path))
	if info.Mode() != fs.ModeSocket|0o600 {
		t.Errorf("the mode is %v", info.Mode())
	}
	if now := syscall.Umask(0); now != 0 {
		t.Errorf("the mask of the process is now %o", now)
	}
	if err := listener.Close(); err != nil {
		t.Error(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("the socket is still there: %v", err)
	}
}

func TestFolderThatOthersCanWrite(t *testing.T) {
	dir := shortFolder(t)
	inner := filepath.Join(dir, "in")
	if err := os.Mkdir(inner, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		folder string
		mode   fs.FileMode
	}{
		{inner, 0o770}, {inner, 0o702}, {inner, 0o777 | fs.ModeSticky}, {dir, 0o777}, {dir, 0o720},
	} {
		if err := os.Chmod(c.folder, c.mode); err != nil {
			t.Fatal(err)
		}
		if l, err := Listen(filepath.Join(inner, "s")); err == nil {
			l.Close()
			t.Errorf("%s with mode %v was accepted", c.folder, c.mode)
		}
		if err := os.Chmod(c.folder, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// A link to a bad folder does not hide it.
	open := filepath.Join(dir, "open")
	link := filepath.Join(dir, "link")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(open, link); err != nil {
		t.Fatal(err)
	}
	if l, err := Listen(filepath.Join(link, "s")); err == nil {
		l.Close()
		t.Error("a link to an open folder was accepted")
	}
	if l, err := Listen("/tmp/hfc-test-socket"); err == nil {
		l.Close()
		t.Error("/tmp was accepted")
	}
}

func TestExistingPathIsKept(t *testing.T) {
	dir := shortFolder(t)
	file, link, folder := filepath.Join(dir, "file"), filepath.Join(dir, "link"), filepath.Join(dir, "folder")
	if err := os.WriteFile(file, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "nothing"), link); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{file, link, folder} {
		before := ok[fs.FileInfo](t)(os.Lstat(path))
		// The reason matters: on Linux, a plain file refuses a connection in the
		// same way as a dead socket.
		if l, err := Listen(path); err == nil || !strings.Contains(err.Error(), "is not a socket") {
			t.Errorf("%s: got %v, %v", path, l, err)
		}
		if after, err := os.Lstat(path); err != nil || !os.SameFile(before, after) {
			t.Errorf("%s changed: %v", path, err)
		}
	}
}

func TestLiveSocketIsKeptAndDeadOneReplaced(t *testing.T) {
	path := filepath.Join(shortFolder(t), "s")
	first := ok[net.Listener](t)(Listen(path))
	if l, err := Listen(path); err == nil || !strings.Contains(err.Error(), "already listens") {
		t.Fatalf("got %v, %v", l, err)
	}
	c := ok[net.Conn](t)(net.Dial("unix", path))
	c.Close()

	// A crash leaves the path behind, because nobody removes it.
	first.(*net.UnixListener).SetUnlinkOnClose(false)
	first.Close()
	if _, err := os.Lstat(path); err != nil {
		t.Fatal(err)
	}
	second := ok[net.Listener](t)(Listen(path))
	c = ok[net.Conn](t)(net.Dial("unix", path))
	c.Close()
	second.Close()
}

// TestManyStartAtOnce begins with a dead socket. Exactly one may win.
func TestManyStartAtOnce(t *testing.T) {
	path := filepath.Join(shortFolder(t), "s")
	dead := ok[net.Listener](t)(Listen(path))
	dead.(*net.UnixListener).SetUnlinkOnClose(false)
	dead.Close()

	var mu sync.Mutex
	var won []net.Listener
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if l, err := Listen(path); err == nil {
				mu.Lock()
				defer mu.Unlock()
				won = append(won, l)
			}
		})
	}
	wg.Wait()
	if len(won) != 1 {
		t.Fatalf("%d services listen on one path", len(won))
	}
	c := ok[net.Conn](t)(net.Dial("unix", path))
	c.Close()
	won[0].Close()
}

func TestStartsOneAfterTheOther(t *testing.T) {
	dir := shortFolder(t)
	unlock := ok[func()](t)(lock(dir))
	if l, err := Listen(filepath.Join(dir, "s")); err == nil {
		l.Close()
		t.Error("a second start went on during the first")
	}
	unlock()
	ok[net.Listener](t)(Listen(filepath.Join(dir, "s"))).Close()
}

func TestLongPath(t *testing.T) {
	path := filepath.Join(shortFolder(t), strings.Repeat("x", 100))
	if l, err := Listen(path); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Errorf("got %v, %v", l, err)
	}
}
