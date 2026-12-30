// SPDX-License-Identifier: Apache-2.0 OR MIT

package census

import (
	"cmp"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"unicode/utf8"
)

type folder struct {
	path string
	abs  string
	info os.FileInfo
}

// Only input failures can be skipped. A visitor, output or resource
// limit error must reach the caller before any further entries are used.
type walker struct {
	buffer
	visit func(File) error
	skip  func(string, error) error
}

func walk(dirs []string, visit func(File) error, skip func(string, error) error) error {
	b := walker{headerBuffer(), visit, skip}
	roots, err := folders(dirs, skip)
	if err != nil {
		return err
	}
	for _, dir := range roots {
		root, err := os.OpenRoot(dir.path)
		if err != nil {
			if err := skip(dir.path, err); err != nil {
				return err
			}
			continue
		}
		err = b.walk(root, ".", dir.info, 0)
		root.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// Process containing folders first. This takes space proportional only to
// the argument list, even if two roots contain a million identical names.
func folders(dirs []string, skip func(string, error) error) ([]folder, error) {
	var all []folder
	for _, name := range dirs {
		path := filepath.Clean(name)
		info, err := os.Lstat(path)
		if err == nil && (name == "" || !info.IsDir()) {
			err = errors.New("give a directory")
		}
		var abs string
		if err == nil {
			// Two names can reach one folder through a link above it.
			abs, err = filepath.EvalSymlinks(path)
		}
		if err == nil {
			abs, err = filepath.Abs(abs)
		}
		if err != nil {
			if err := skip(name, err); err != nil {
				return nil, err
			}
			continue
		}
		all = append(all, folder{path, abs, info})
	}
	slices.SortStableFunc(all, func(a, b folder) int { return cmp.Compare(len(a.abs), len(b.abs)) })
	roots := all[:0]
	for _, d := range all {
		covered := slices.ContainsFunc(roots, func(parent folder) bool {
			rel, err := filepath.Rel(parent.abs, d.abs)
			return os.SameFile(parent.info, d.info) || err == nil && filepath.IsLocal(rel)
		})
		if !covered {
			roots = append(roots, d)
		}
	}
	return roots, nil
}

// Root confines lookups even if a name changes during the walk. Check the
// opened object against the directory entry before reading. ReadDir in small
// batches avoids holding a wide directory in memory as WalkDir would.
func (b walker) walk(root *os.Root, name string, info os.FileInfo, depth int) error {
	path := filepath.Join(root.Name(), name)
	if depth > 128 && info.IsDir() {
		return b.skip(path, errors.New("directory depth limit exceeded"))
	}
	// The entry may have become a pipe by now. A plain open would wait for a
	// writer that never comes.
	f, err := root.OpenFile(name, os.O_RDONLY|noWait, 0)
	if err != nil {
		return b.skip(path, err)
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil {
		return b.skip(path, err)
	}
	if !os.SameFile(actual, info) || actual.Mode().Type() != info.Mode().Type() {
		return changed()
	}
	if actual.Mode().IsRegular() {
		row, err := b.read(f, actual.Size())
		if err != nil {
			return b.skip(path, err)
		}
		if row == nil {
			return nil
		}
		if !utf8.ValidString(path) {
			return b.skip(path, errors.New("the path cannot be represented in UTF-8"))
		}
		row.Path = path
		return b.visit(*row)
	}
	for {
		entries, readErr := f.ReadDir(64)
		for _, entry := range entries {
			child := filepath.Join(name, entry.Name())
			info, err := entry.Info()
			if err != nil {
				if err := b.skip(filepath.Join(root.Name(), child), err); err != nil {
					return err
				}
				continue
			}
			if info.IsDir() || info.Mode().IsRegular() {
				if err := b.walk(root, child, info, depth+1); err != nil {
					return err
				}
			}
		}
		if readErr == io.EOF {
			return nil
		}
		if readErr != nil {
			return b.skip(path, readErr)
		}
	}
}
