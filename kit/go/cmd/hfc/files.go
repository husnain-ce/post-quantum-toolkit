// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime"
	"strings"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
)

// maxText is more than any key file or policy needs.
const maxText = 1 << 20

// Windows can open a console or printer even when the caller gave a
// directory and an extension. Check the stem before calling the OS.
func checkName(path string) error {
	if runtime.GOOS == "windows" {
		return checkWindowsName(path)
	}
	return nil
}

func checkWindowsName(path string) error {
	const message = "Choose an ordinary file name instead of a Windows device name."
	path = strings.ReplaceAll(path, `\`, "/")
	if strings.HasPrefix(path, "//./") {
		return errors.New(message)
	}
	path = strings.TrimPrefix(path, "//?/")
	if len(path) >= 2 && path[1] == ':' && ('A' <= path[0] && path[0] <= 'Z' || 'a' <= path[0] && path[0] <= 'z') {
		path = path[2:]
	}
	for part := range strings.SplitSeq(path, "/") {
		stem, _, _ := strings.Cut(part, ".")
		stem = strings.ToUpper(strings.TrimRight(stem, " "))
		switch stem {
		case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
			return errors.New(message)
		}
		if strings.Contains(part, ":") {
			return errors.New(message)
		}
		if strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT") {
			if number := stem[3:]; len([]rune(number)) == 1 && strings.Contains("123456789¹²³", number) {
				return errors.New(message)
			}
		}
	}
	return nil
}

// readFile stops at the limit, so that a wrong path to a huge file does not fill
// the memory.
func readFile(path string, limit int64) ([]byte, error) {
	if err := checkName(path); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, &hfc.Error{Kind: hfc.TooLarge, Message: fmt.Sprintf("%s is larger than %d bytes.", path, limit)}
	}
	return data, nil
}

// load reads a text file and parses it, and names the file in an error.
func load[T any](path string, parse func(string) (T, error)) (T, error) {
	var none T
	text, err := readFile(path, maxText)
	if hfc.KindOf(err) == hfc.TooLarge {
		return none, errors.New("The input is over the limit of 1 MiB. Choose a smaller key or policy file.")
	}
	if err != nil {
		return none, err
	}
	value, err := parse(string(text))
	if e, ok := errors.AsType[*hfc.Error](err); ok {
		return none, &hfc.Error{Kind: e.Kind, Message: path + ": " + e.Message}
	}
	return value, err
}

func loadAll[T any](paths []string, parse func(string) (T, error)) ([]T, error) {
	var out []T
	for _, path := range paths {
		value, err := load(path, parse)
		if err != nil {
			return nil, err
		}
		out = append(out, value)
	}
	return out, nil
}

// loadOptional returns nothing for an empty path.
func loadOptional[T any](path string, parse func(string) (T, error)) (T, error) {
	if path == "" {
		var none T
		return none, nil
	}
	return load(path, parse)
}

// warnReadable tells the user when others can read or change a secret key. The key still
// works, because on some systems the mode says little about who has access.
func warnReadable(stderr io.Writer, option, path string) {
	if runtime.GOOS == "windows" || path == "" {
		return
	}
	info, err := os.Stat(path)
	if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o066 != 0 {
		fmt.Fprintf(stderr, "hfc: Other users can read or change the secret key given with %s. Make the file private with chmod 600.\n", option)
	}
}

// checkNew fails early if the output exists, before any long work.
func checkNew(path string) error {
	if err := checkName(path); err != nil {
		return err
	}
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%s exists already. Choose another name", path)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
