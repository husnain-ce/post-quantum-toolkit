// SPDX-License-Identifier: Apache-2.0 OR MIT

//go:build unix

package main

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

// A reader that already has the report open should see the old contents
// to the end. A later open should see the whole replacement.
func TestSaveWithOpenReader(t *testing.T) {
	for _, name := range []string{"file", "symlink"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			original := filepath.Join(dir, "original")
			if err := os.WriteFile(original, []byte("first"), 0o600); err != nil {
				t.Fatal(err)
			}
			path := original
			if name == "symlink" {
				path = filepath.Join(dir, "report")
				if err := os.Symlink(original, path); err != nil {
					t.Fatal(err)
				}
			}
			old, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer old.Close()
			err = save(path, func(w io.Writer) error {
				_, err := io.WriteString(w, "second")
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
			if b, err := io.ReadAll(old); err != nil || string(b) != "first" {
				t.Fatalf("open reader got %q, %v", b, err)
			}
			if b, err := os.ReadFile(path); err != nil || string(b) != "second" {
				t.Fatalf("later reader got %q, %v", b, err)
			}
			if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
				t.Fatalf("expected a private regular file, got %v, %v", info, err)
			}
		})
	}
}
