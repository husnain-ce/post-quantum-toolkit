// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
)

type output struct {
	path string
	data []byte
}

func writeNew(path string, data []byte) error {
	return writeOutputs(os.Link, output{path, data})
}

// Keep both halves of a key pair under the same signal handler. Only the
// writer owns the cleanup list, including while a system call is in flight.
func writeOutputs(link func(string, string) error, outputs ...output) error {
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stop)
	return disk(link).write(stop, outputs...)
}

// An output name can change hands while we write the other half of a pair.
// Save the identity from the open handle. Rollback takes one check per name
// and keeps one entry per output, regardless of the amount of data.
type placedFile struct {
	path string
	info fs.FileInfo
}

type outputFile interface {
	Name() string
	Stat() (fs.FileInfo, error)
	Write([]byte) (int, error)
	Sync() error
	Close() error
}

type outputDisk struct {
	create func(path string, temporary bool) (outputFile, error)
	link   func(string, string) error
	stat   func(string) (fs.FileInfo, error)
	remove func(string) error
}

func disk(link func(string, string) error) outputDisk {
	return outputDisk{
		create: func(path string, temporary bool) (outputFile, error) {
			if temporary {
				return os.CreateTemp(filepath.Dir(path), ".hfc-*")
			}
			return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		},
		link: link, stat: os.Lstat, remove: os.Remove,
	}
}

func (d outputDisk) check(file placedFile) error {
	info, err := d.stat(file.path)
	if err != nil {
		return err
	}
	if file.info == nil || !os.SameFile(info, file.info) {
		return errors.New("The output changed while it was being written. Check the folder.")
	}
	return nil
}

func (d outputDisk) discard(file placedFile) error {
	if err := d.check(file); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	return d.remove(file.path)
}

func (d outputDisk) write(stop <-chan os.Signal, outputs ...output) (err error) {
	var placed []placedFile
	defer func() {
		if err != nil {
			for _, file := range placed {
				err = errors.Join(err, d.discard(file))
			}
		}
	}()
	for _, file := range outputs {
		if err := interrupted(stop); err != nil {
			return err
		}
		created, err := d.publish(file, stop)
		if created.path != "" {
			placed = append(placed, created)
		}
		if err != nil {
			return err
		}
	}
	for _, file := range placed {
		if err := d.check(file); err != nil {
			return err
		}
	}
	return interrupted(stop)
}

func interrupted(stop <-chan os.Signal) error {
	select {
	case <-stop:
		return errors.New("Writing was interrupted.")
	default:
		return nil
	}
}

func (d outputDisk) publish(o output, stop <-chan os.Signal) (created placedFile, err error) {
	if err := checkNew(o.path); err != nil {
		return created, err
	}
	temp, err := d.create(o.path, true)
	if err != nil {
		return created, err
	}
	staged, err := o.fill(temp, stop)
	defer func() { err = errors.Join(err, d.discard(staged)) }()
	if err != nil {
		return created, err
	}
	if err := d.check(staged); err != nil {
		return created, err
	}
	if err := interrupted(stop); err != nil {
		return created, err
	}
	err = linkNew(d.link, staged.path, o.path)
	if err == nil {
		return placedFile{o.path, staged.info}, nil
	}
	if !noLinks(err) {
		return created, err
	}
	// A plain rename could replace a competing file. On a volume without
	// links the final name must be visible while this copy is in progress.
	if err := interrupted(stop); err != nil {
		return created, err
	}
	f, err := d.create(o.path, false)
	if err != nil {
		return created, err
	}
	return o.fill(f, stop)
}

func noLinks(err error) bool {
	// Windows reports ERROR_INVALID_FUNCTION or ERROR_NOT_SUPPORTED on FAT.
	return errors.Is(err, fs.ErrPermission) || errors.Is(err, errors.ErrUnsupported) ||
		errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EOPNOTSUPP) ||
		runtime.GOOS == "windows" && (errors.Is(err, syscall.Errno(1)) || errors.Is(err, syscall.Errno(50)))
}

func (o output) fill(f outputFile, stop <-chan os.Signal) (file placedFile, err error) {
	defer func() { err = errors.Join(err, f.Close()) }()
	file.path = f.Name()
	file.info, err = f.Stat()
	if err != nil {
		// One more try for cleanup only. Never write without the mode check.
		file.info, _ = f.Stat()
		return file, err
	}
	if runtime.GOOS != "windows" && file.info.Mode().Perm() != 0o600 {
		return file, errors.New("Choose a folder where files can be created with mode 0600.")
	}
	for data := o.data; len(data) > 0; {
		if err := interrupted(stop); err != nil {
			return file, err
		}
		n := min(len(data), 1<<20)
		written, err := f.Write(data[:n])
		if err != nil {
			return file, err
		}
		if written != n {
			return file, io.ErrShortWrite
		}
		data = data[n:]
	}
	return file, f.Sync()
}

// A hard link publishes complete content in one step and fails if the
// name is already taken.
func linkNew(link func(string, string) error, temp, path string) error {
	err := link(temp, path)
	if err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("Cannot create a hard link for the output: %w", err)
	}
	return err
}
