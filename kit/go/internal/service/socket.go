// SPDX-License-Identifier: Apache-2.0 OR MIT

//go:build darwin || linux

package service

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Listen makes a socket that only this user can open.
func Listen(path string) (net.Listener, error) {
	folder, err := checkFolder(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	// From here on the path has no symbolic link that somebody could change.
	path = filepath.Join(folder, filepath.Base(path))
	if len(path) >= len(syscall.RawSockaddrUnix{}.Path) {
		return nil, fmt.Errorf("the path of the socket is too long for this system: %s", path)
	}

	// Without the lock, two services that start together could both find a dead
	// socket, and the slower one would remove the live socket of the other.
	unlock, err := lock(folder)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := clearDeadSocket(path); err != nil {
		return nil, err
	}

	// The mode is set through the mask and not with chmod afterwards, so there
	// is no moment in which another user could connect.
	old := syscall.Umask(0o177)
	listener, err := net.Listen("unix", path)
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err == nil && info.Mode() != fs.ModeSocket|0o600 {
		err = fmt.Errorf("the file system does not keep the permissions of %s", path)
	}
	if err != nil {
		return nil, errors.Join(err, listener.Close())
	}
	return listener, nil
}

// checkFolder resolves the folder and refuses it if another user could replace
// the socket. It looks at every folder above too, because whoever can rename one
// of those can put another in its place.
func checkFolder(folder string) (string, error) {
	folder, err := filepath.Abs(folder)
	if err != nil {
		return "", err
	}
	folder, err = filepath.EvalSymlinks(folder)
	if err != nil {
		return "", err
	}
	for dir := folder; ; dir = filepath.Dir(dir) {
		info, err := os.Stat(dir)
		if err != nil {
			return "", err
		}
		if !info.IsDir() {
			return "", fmt.Errorf("%s is not a folder", dir)
		}
		if owner := ownerOf(info); owner != os.Getuid() && owner != 0 {
			return "", fmt.Errorf("%s belongs to another user. Choose a folder of your own for the socket", dir)
		}
		// In a sticky folder such as /tmp, only the owner can rename an entry.
		sticky := dir != folder && info.Mode()&fs.ModeSticky != 0
		if info.Mode().Perm()&0o022 != 0 && !sticky {
			return "", fmt.Errorf("other users can write to %s. Choose a folder that only you can write to", dir)
		}
		if dir == filepath.Dir(dir) {
			return folder, nil
		}
	}
}

func ownerOf(info fs.FileInfo) int {
	if s, ok := info.Sys().(*syscall.Stat_t); ok {
		return int(s.Uid)
	}
	return -1
}

func lock(folder string) (unlock func(), err error) {
	f, err := os.Open(folder)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, errors.Join(errors.New("another program holds the folder of the socket. Try again"), f.Close())
	}
	return func() { _ = f.Close() }, nil // closing releases the lock
}

// clearDeadSocket removes what a crashed service left behind, and nothing else.
func clearDeadSocket(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode().Type() != fs.ModeSocket || ownerOf(info) != os.Getuid() {
		return fmt.Errorf("%s exists and is not a socket of this user. It was left as it is", path)
	}
	// A busy service can refuse a connection too, so ask more than once.
	for range 3 {
		c, err := net.DialTimeout("unix", path, time.Second)
		if err == nil {
			return errors.Join(fmt.Errorf("a service already listens on %s", path), c.Close())
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return err
		}
		time.Sleep(20 * time.Millisecond)
	}
	return os.Remove(path)
}
