// SPDX-License-Identifier: Apache-2.0 OR MIT

package hfc

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const module = "github.com/husnain-ce/post-quantum-toolkit/kit/go"

// mayImport is the picture in docs/architecture.md. "." is the public package.
// internal/rules holds only names and limits, so every module may use it.
var mayImport = map[string][]string{
	".":                 {"internal/envelope", "internal/keys", "internal/policy", "internal/rules", "internal/suites"},
	"internal/envelope": {"internal/format", "internal/keys", "internal/policy", "internal/rules", "internal/suites"},
	"internal/keys":     {"internal/rules", "internal/suites"},
	"internal/policy":   {"internal/rules", "internal/suites"},
	"internal/format":   {"internal/rules"},
	"internal/suites":   {"internal/rules"},
	"internal/rules":    {},
	"internal/service":  {"."},
	"internal/census":   {"internal/format", "internal/suites"},
	"internal/planner":  {"internal/census"},
	"cmd/hfc":           {".", "internal/census", "internal/planner", "internal/service"},
}

// TestModuleBorders reads the imports of every source file. It also makes sure
// that only suites calls cryptography, and that nothing comes from outside the
// standard library.
func TestModuleBorders(t *testing.T) {
	seen := map[string]bool{}
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		folder := filepath.ToSlash(filepath.Dir(path))
		if folder == "internal/vectorgen" {
			return nil // a tool for tests, which makes wrong files on purpose
		}
		allowed, known := mayImport[folder]
		if !known {
			t.Errorf("%s is in a folder without a rule", path)
			return nil
		}
		seen[folder] = true
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range file.Imports {
			name, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			checkImport(t, path, folder, name, allowed)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) != len(mayImport) {
		t.Errorf("found only the folders %v", seen)
	}
}

// TestPicture holds the arrows of docs/boards/architecture.png, by its source, to the rules above.
func TestPicture(t *testing.T) {
	board, err := os.ReadFile("../docs/boards/architecture.excalidraw")
	if os.IsNotExist(err) {
		t.Skip("the picture is not part of the Go module")
	}
	if err != nil {
		t.Fatal(err)
	}
	var drawn, want []string
	for _, m := range regexp.MustCompile(`"uses": "([^"]+)"`).FindAllSubmatch(board, -1) {
		drawn = append(drawn, string(m[1]))
	}
	for _, from := range []string{".", "internal/envelope", "internal/keys", "internal/policy", "internal/format", "internal/suites"} {
		for _, to := range mayImport[from] {
			if to != "internal/rules" {
				name := strings.TrimPrefix(from, "internal/")
				if from == "." {
					name = "api"
				}
				want = append(want, name+" "+strings.TrimPrefix(to, "internal/"))
			}
		}
	}
	slices.Sort(drawn)
	slices.Sort(want)
	if !slices.Equal(drawn, want) {
		t.Errorf("the picture shows %q, the rules allow %q", drawn, want)
	}
}

func checkImport(t *testing.T, path, folder, name string, allowed []string) {
	inner, ours := strings.CutPrefix(name, module)
	switch {
	case ours:
		inner = strings.TrimPrefix(inner, "/")
		if inner == "" {
			inner = "."
		}
		if !slices.Contains(allowed, inner) {
			t.Errorf("%s may not import %s", path, inner)
		}
	case strings.Contains(strings.Split(name, "/")[0], "."):
		t.Errorf("%s imports %s from outside the standard library", path, name)
	case folder != "internal/suites" && (name == "hash" || name == "crypto" || strings.HasPrefix(name, "crypto/")):
		t.Errorf("%s calls cryptography: %s", path, name)
	case strings.HasPrefix(name, "math/rand"):
		t.Errorf("%s uses a random generator that is not for secrets", path)
	}
}
