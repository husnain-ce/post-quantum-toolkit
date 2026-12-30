// SPDX-License-Identifier: Apache-2.0 OR MIT

// Each archive name always holds either its original or a checked replacement.
// Outside hfc, n names and B bytes cost O(n log n + B) time including
// directory sorting and O(n + limit) space for paths and file buffers.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
)

const limit = 1 << 20

func main() {
	fmt.Fprintln(os.Stderr, "Keep both keys until every archive file passes the replacement key check.")
	if err := rotate(func(string) {}); err != nil {
		fmt.Fprintln(os.Stderr, "Rotation stopped. Keep both keys.", err)
		os.Exit(1)
	}
	fmt.Println("All archive files checked with the replacement key.")
}

func load[T any](name string, parse func(string) (T, error)) (T, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		var zero T
		return zero, err
	}
	return parse(string(data))
}

// step lets the test kill the process at each boundary, including mid-write.
func rotate(step func(string)) error {
	policy, err := load("policy", hfc.ParsePolicy)
	if err != nil {
		return err
	}
	step("policy")
	old, err := load("old", hfc.ParseDecryptionKey)
	if err != nil {
		return err
	}
	step("old key")
	next, err := load("next", hfc.ParseDecryptionKey)
	if err != nil {
		return err
	}
	step("next key")
	if old.Public().ID() == next.Public().ID() {
		return errors.New("give two different keys")
	}
	info, err := os.Lstat("archive")
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("give a real archive directory")
	}
	step("archive stat")
	dir, err := os.Open("archive")
	if err != nil {
		return err
	}
	defer dir.Close()
	step("archive open")
	// Only one writer may plan and replace at a time. A killed process drops this lock.
	if err := lockArchive(dir); err != nil {
		return err
	}
	step("lock")
	// Also covers death between a previous rename and its directory sync.
	if err := dir.Sync(); err != nil {
		return err
	}
	step("recovery sync")
	read := hfc.OpenOptions{Policy: policy, Purpose: "archive", Key: next, MaxPlaintext: limit}
	paths, err := schedule(old.Public().ID().String(), read, step)
	if err != nil {
		return err
	}
	for _, path := range paths {
		if err := replace(dir, path, old, read, step); err != nil {
			return fmt.Errorf("%q: %w", path, err)
		}
	}
	return nil
}

func report(out any, args ...string) error {
	cmd := exec.Command("hfc", args...)
	cmd.Stderr = os.Stderr
	data, err := cmd.Output()
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}

func schedule(retiring string, read hfc.OpenOptions, step func(string)) ([]string, error) {
	// Census skips non-HFC files, including a file whose magic was damaged.
	entries, err := os.ReadDir("archive")
	if err != nil {
		return nil, err
	}
	unseen := make(map[string]bool)
	for _, entry := range entries {
		if !entry.Type().IsRegular() || filepath.Ext(entry.Name()) != ".hfc" {
			return nil, fmt.Errorf("unexpected archive entry %q", entry.Name())
		}
		unseen[filepath.Join("archive", entry.Name())] = true
	}
	step("list")
	var census struct {
		Files []struct {
			Path string
			Sole string `json:"lost_if"`
		}
	}
	if err := report(&census, "census", "archive", "--json"); err != nil {
		return nil, err
	}
	step("census")
	waiting := make(map[string]bool)
	for _, f := range census.Files {
		if !unseen[f.Path] {
			return nil, errors.New("census disagrees with the directory")
		}
		delete(unseen, f.Path)
		switch f.Sole {
		case retiring:
			waiting[f.Path] = true
		case read.Key.Public().ID().String():
			// A header alone cannot prove that an earlier run finished.
			if _, err := openFile(f.Path, read); err != nil {
				return nil, err
			}
			step("check completed")
		default:
			return nil, fmt.Errorf("unexpected recipient list in %q", f.Path)
		}
	}
	if len(unseen) != 0 {
		return nil, errors.New("census missed an archive file")
	}
	var plan struct {
		Oversized []struct{}
		Nights    []struct{ Files []struct{ Path string } }
	}
	if err := report(&plan, "plan", "archive", "--retire", retiring, "--per-night", "1MiB", "--goal", "nights", "--json"); err != nil {
		return nil, err
	}
	if len(plan.Oversized) != 0 {
		return nil, errors.New("a file exceeds the batch budget")
	}
	var paths []string
	for _, night := range plan.Nights {
		for _, file := range night.Files {
			if !waiting[file.Path] {
				return nil, errors.New("unexpected file in plan")
			}
			delete(waiting, file.Path)
			paths = append(paths, file.Path)
		}
	}
	if len(waiting) != 0 {
		return nil, errors.New("plan omitted a file")
	}
	step("plan")
	return paths, nil
}

func openFile(path string, read hfc.OpenOptions) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, hfc.MaxFile(limit)+1))
	if err != nil {
		return nil, err
	}
	opened, err := hfc.Open(data, read)
	if err != nil {
		return nil, err
	}
	if len(opened.Header.Recipients) != 1 || opened.Header.Signed {
		return nil, errors.New("only unsigned files with one recipient can rotate here")
	}
	return opened.Plaintext, nil
}

func replace(dir *os.File, path string, old *hfc.DecryptionKey, read hfc.OpenOptions, step func(string)) error {
	source := read
	source.Key = old
	plain, err := openFile(path, source)
	if err != nil {
		return err
	}
	step("open original")
	sealed, err := hfc.Seal(plain, hfc.SealOptions{
		Policy: read.Policy, Purpose: read.Purpose, MaxPlaintext: limit,
		To: []*hfc.EncryptionKey{read.Key.Public()},
	})
	if err != nil {
		return err
	}
	step("seal")
	// Never unlink a name found in the archive. A killed writer may leave
	// ciphertext beside the archive, outside the next census.
	f, err := os.CreateTemp(".", ".rotate-*")
	if err != nil {
		return err
	}
	pending := f.Name()
	defer os.Remove(pending)
	if err := stage(f, sealed, step); err != nil {
		return err
	}
	// Check the bytes on disk, including the plaintext, before removing any name.
	check, err := openFile(pending, read)
	if err != nil {
		return err
	}
	if !bytes.Equal(check, plain) {
		return errors.New("candidate has different content")
	}
	step("verify")
	// One change of name also removes the old entry. There is no gap.
	if err := os.Rename(pending, path); err != nil {
		return err
	}
	step("rename")
	if err := dir.Sync(); err != nil {
		return err
	}
	step("directory sync")
	return nil
}

func stage(f *os.File, data []byte, step func(string)) error {
	step("create")
	for _, part := range [][]byte{data[:len(data)/2], data[len(data)/2:]} {
		if _, err := f.Write(part); err != nil {
			f.Close()
			return err
		}
		step("write")
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	step("file sync")
	if err := f.Close(); err != nil {
		return err
	}
	step("close")
	return nil
}
