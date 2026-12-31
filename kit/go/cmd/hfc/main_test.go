// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
)

// hfcIn runs a command. Arguments that start with "@" are files in the folder.
func hfcIn(dir string, args ...string) (code int, stdout, stderr string) {
	for i, a := range args {
		if name, isFile := strings.CutPrefix(a, "@"); isFile {
			args[i] = filepath.Join(dir, name)
		}
	}
	var out, errs bytes.Buffer
	code = run(args, &out, &errs)
	return code, out.String(), errs.String()
}

func must(t *testing.T, dir string, args ...string) string {
	t.Helper()
	code, stdout, stderr := hfcIn(dir, args...)
	if code != 0 || stderr != "" {
		t.Fatalf("%v: exit %d, %s", args, code, stderr)
	}
	return stdout
}

func read(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// prepare makes a signed policy, a recipient, a signer and a file to seal.
func prepare(t *testing.T, suite string) string {
	t.Helper()
	dir := t.TempDir()
	must(t, dir, "keygen", "encryption", "--suite", suite, "--out", "@me")
	must(t, dir, "keygen", "signing", "--suite", suite, "--out", "@signer")
	must(t, dir, "policy", "--purpose", "archive", "--suite", suite, "--signed", "--out", "@policy")
	write(t, dir, "in", "hello")
	return dir
}

func sealArgs(out string) []string {
	return []string{"seal", "--policy", "@policy", "--purpose", "archive", "--to", "@me.pub", "--sign", "@signer", "--in", "@in", "--out", out}
}

func openArgs(in, out string) []string {
	return []string{"open", "--policy", "@policy", "--purpose", "archive", "--key", "@me", "--trust", "@signer.pub", "--in", in, "--out", out}
}

func TestExplicitSignedFlag(t *testing.T) {
	for flag, want := range map[string]string{"--signed=true": "yes", "--signed=false": "no"} {
		dir := t.TempDir()
		must(t, dir, "policy", "--purpose", "archive", "--suite", hfc.HybridX25519, flag, "--out", "@policy")
		if !strings.Contains(read(t, dir, "policy"), " signed="+want+" ") {
			t.Errorf("%s did not set signed=%s", flag, want)
		}
	}
}

func TestWholeWay(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Log("SKIP POSIX file modes on Windows")
	}
	for _, suite := range []string{hfc.HybridX25519, hfc.HybridP384, hfc.Pure1024} {
		dir := prepare(t, suite)
		must(t, dir, sealArgs("@sealed")...)
		must(t, dir, openArgs("@sealed", "@out")...)
		if got := read(t, dir, "out"); got != "hello" {
			t.Errorf("%s: got %q", suite, got)
		}
		shown := must(t, dir, "inspect", "@sealed")
		if !strings.HasPrefix(shown, "Not verified.") || !strings.Contains(shown, "suite "+suite+"\npurpose archive\n") {
			t.Errorf("inspect shows %q", shown)
		}
		for _, name := range names(t, dir) {
			info, err := os.Stat(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
				t.Errorf("%s has mode %v", name, info.Mode())
			}
		}
		if want := []string{"in", "me", "me.pub", "out", "policy", "sealed", "signer", "signer.pub"}; !slices.Equal(names(t, dir), want) {
			t.Errorf("the folder holds %v", names(t, dir))
		}
	}
}

func TestKeygenPrintsNoSecret(t *testing.T) {
	dir := t.TempDir()
	out := must(t, dir, "keygen", "signing", "--suite", hfc.HybridX25519, "--out", "@k")
	secret := strings.TrimSpace(read(t, dir, "k"))
	if strings.Contains(out, secret[strings.LastIndex(secret, ".")+1:][:12]) {
		t.Error("the secret is in the output")
	}
	k, err := hfc.ParseSigningKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, k.Public().ID().String()) || strings.TrimSpace(read(t, dir, "k.pub")) != k.Public().String() {
		t.Error("the public half does not fit")
	}
}

func TestID(t *testing.T) {
	for _, suite := range []string{hfc.HybridX25519, hfc.HybridP384, hfc.Pure1024} {
		dir := prepare(t, suite)
		seen := map[string]string{}
		for _, name := range []string{"me", "me.pub", "signer", "signer.pub"} {
			seen[name] = must(t, dir, "id", "@"+name)
			write(t, dir, "noted-"+name, "# mine\n\n"+read(t, dir, name))
			if again := must(t, dir, "id", "@noted-"+name); again != seen[name] {
				t.Errorf("%s with a comment: %q", name, again)
			}
			if len(seen[name]) != 65 {
				t.Errorf("%s: %q", name, seen[name])
			}
		}
		if seen["me"] != seen["me.pub"] || seen["signer"] != seen["signer.pub"] || seen["me"] == seen["signer"] {
			t.Errorf("%s: %v", suite, seen)
		}
		if out := must(t, dir, sealArgs("@sealed")...) + must(t, dir, "inspect", "@sealed"); !strings.Contains(out, "recipient "+seen["me"]) {
			t.Errorf("the file names another recipient than %s", seen["me"])
		}
		if out := must(t, dir, openArgs("@sealed", "@out")...); out != "Signed by "+seen["signer"] {
			t.Errorf("open says %q", out)
		}
	}
}

func TestIDRefusals(t *testing.T) {
	dir := prepare(t, hfc.HybridX25519)
	for name, text := range map[string]string{
		"cut": read(t, dir, "me")[:60], "public": read(t, dir, "me.pub")[:90], "signer-cut": read(t, dir, "signer")[:60], "check-cut": read(t, dir, "signer.pub")[:90],
	} {
		write(t, dir, name, text)
		if code, out, stderr := hfcIn(dir, "id", "@"+name); code != 1 || out != "" || strings.Contains(stderr, text[40:]) {
			t.Errorf("%s: exit %d, %q, %q", name, code, out, stderr)
		}
	}
	if code, out, _ := hfcIn(dir, "id", "@policy"); code != 1 || out != "" {
		t.Errorf("a policy has the ID %q", out)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(filepath.Join(dir, "me"), 0o644); err != nil {
			t.Fatal(err)
		}
		if code, _, stderr := hfcIn(dir, "id", "@me"); code != 0 || !strings.Contains(stderr, "Other users can read") {
			t.Errorf("exit %d, %q", code, stderr)
		}
	}
}

func TestUnsignedIsSaid(t *testing.T) {
	dir := prepare(t, hfc.HybridX25519)
	must(t, dir, "policy", "--purpose", "archive", "--suite", hfc.HybridX25519, "--out", "@plain")
	must(t, dir, "seal", "--policy", "@plain", "--purpose", "archive", "--to", "@me.pub", "--in", "@in", "--out", "@sealed")
	if out := must(t, dir, "open", "--policy", "@plain", "--purpose", "archive", "--key", "@me", "--in", "@sealed", "--out", "@out"); !strings.HasPrefix(out, "Not signed") {
		t.Errorf("open says %q", out)
	}
}

func TestReadableSecretKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no such permission bits")
	}
	dir := prepare(t, hfc.HybridX25519)
	must(t, dir, sealArgs("@sealed")...) // also checks that nothing is printed
	for name, args := range map[string][]string{"signer": sealArgs("@again"), "me": openArgs("@sealed", "@out")} {
		mode := map[string]os.FileMode{"signer": 0o644, "me": 0o622}[name] // read, then change
		if err := os.Chmod(filepath.Join(dir, name), mode); err != nil {
			t.Fatal(err)
		}
		if code, _, stderr := hfcIn(dir, args...); code != 0 || !strings.Contains(stderr, "Other users can read or change the secret key") {
			t.Errorf("%s: exit %d, %q", name, code, stderr)
		}
	}
}

// The three packages are released together.
func TestVersion(t *testing.T) {
	for file, line := range map[string]string{
		"../../../python/pyproject.toml":   `version = "` + version + `"`,
		"../../../typescript/package.json": `"version": "` + version + `"`,
	} {
		text, err := os.ReadFile(file)
		if errors.Is(err, os.ErrNotExist) {
			t.Skip("the other packages are not here")
		}
		if err != nil || !strings.Contains(string(text), line) {
			t.Errorf("%s has another version: %v", file, err)
		}
	}
	if code, stdout, _ := hfcIn(t.TempDir(), "--version"); code != 0 || stdout != version+"\n" {
		t.Errorf("exit %d, %q", code, stdout)
	}
}

func TestNothingIsOverwritten(t *testing.T) {
	dir := prepare(t, hfc.HybridX25519)
	must(t, dir, sealArgs("@sealed")...)
	write(t, dir, "there", "mine")
	write(t, dir, "k.pub", "mine")
	link := filepath.Join(dir, "link")
	if err := os.Symlink(filepath.Join(dir, "nothing"), link); err != nil {
		// ERROR_PRIVILEGE_NOT_HELD on Windows without symlink rights.
		if runtime.GOOS != "windows" || !errors.Is(err, syscall.Errno(1314)) {
			t.Fatal(err)
		}
		t.Logf("SKIP dangling symbolic link: %v", err)
	}
	before := names(t, dir)
	cases := [][]string{
		sealArgs("@there"), openArgs("@sealed", "@there"),
		{"policy", "--purpose", "archive", "--suite", "pure-1024", "--out", "@there"},
		{"keygen", "encryption", "--suite", "pure-1024", "--out", "@there"},
		{"keygen", "encryption", "--suite", "pure-1024", "--out", "@k"},
	}
	if slices.Contains(before, "link") {
		cases = append(cases, sealArgs("@link"))
	}
	for _, args := range cases {
		if code, _, stderr := hfcIn(dir, args...); code != 1 || !strings.Contains(stderr, "exists already") {
			t.Errorf("%v: exit %d, %q", args, code, stderr)
		}
	}
	if read(t, dir, "there") != "mine" || read(t, dir, "k.pub") != "mine" {
		t.Error("a file was overwritten")
	}
	if after := names(t, dir); !slices.Equal(before, after) {
		t.Errorf("the folder changed from %v to %v", before, after)
	}
}

func TestFailuresLeaveNothing(t *testing.T) {
	dir := prepare(t, hfc.HybridX25519)
	must(t, dir, sealArgs("@sealed")...)
	changed := []byte(read(t, dir, "sealed"))
	changed[len(changed)-1] ^= 1
	write(t, dir, "changed", string(changed))
	write(t, dir, "bad-policy", "hfc0 policy\n")
	before := names(t, dir)
	for _, c := range []struct {
		args []string
		code int
		says string
	}{
		{openArgs("@changed", "@out"), 1, "could not be verified"},
		{openArgs("@in", "@out"), 1, "not an HFC file"},
		{openArgs("@missing", "@out"), 1, "missing"},
		{slices.Replace(openArgs("@sealed", "@out"), 2, 3, "@bad-policy"), 1, "bad-policy: The policy cannot be used"},
		{slices.Replace(openArgs("@sealed", "@out"), 6, 7, "@me.pub"), 1, "The key is of another kind"},
		{slices.Replace(openArgs("@sealed", "@out"), 4, 5, "other"), 1, "does not know this purpose"},
		{sealArgs("@no-folder/out"), 1, "no-folder"},
	} {
		code, stdout, stderr := hfcIn(dir, c.args...)
		if code != c.code || !strings.Contains(stderr, c.says) || stdout != "" {
			t.Errorf("%v: exit %d, %q", c.args, code, stderr)
		}
	}
	if after := names(t, dir); !slices.Equal(before, after) {
		t.Errorf("the folder changed from %v to %v", before, after)
	}
}

func TestWrongUse(t *testing.T) {
	dir := prepare(t, hfc.HybridX25519)
	must(t, dir, "policy", "--purpose", "archive", "--suite", hfc.HybridX25519, "--out", "@unsigned")
	for _, args := range [][]string{
		{}, {"seel"}, {"keygen"}, {"keygen", "both", "--suite", "pure-1024", "--out", "@x"},
		{"keygen", "signing", "--suite", "rsa", "--out", "@x"},
		{"keygen", "signing", "--suite", "pure-1024"},
		{"policy", "--purpose", "Not A Name", "--suite", "pure-1024", "--out", "@x"},
		{"seal", "--policy", "@policy", "--purpose", "archive", "--sign", "@signer", "--in", "@in", "--out", "@x"},
		{"seal", "--policy", "@policy", "--purpose", "archive", "--to", "@me.pub", "--in", "@in", "--out", "@x"},
		append(sealArgs("@x"), "extra"), append(sealArgs("@x"), "--unknown"),
		{"inspect"}, {"inspect", "a", "b"},
		{"serve", "--socket", "@s", "--policy", "@policy"},
		{"serve", "--socket", "@s", "--policy", "@unsigned", "--key", "@me", "--trust", "@signer.pub"},
		{"serve", "--socket", "@s", "--policy", "@unsigned", "--to", "@me.pub", "--sign", "@signer"},
		{"open", "--policy", "@unsigned", "--purpose", "archive", "--key", "@me", "--trust", "@signer.pub", "--in", "@in", "--out", "@x"},
	} {
		code, stdout, stderr := hfcIn(dir, args...)
		if code != 2 || stderr == "" || stdout != "" {
			t.Errorf("%v: exit %d, %q", args, code, stderr)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "x")); !os.IsNotExist(err) {
		t.Error("wrong use left a file")
	}
	for _, args := range [][]string{{"help"}, {"--help"}, {"seal", "-h"}} {
		if code, stdout, _ := hfcIn(dir, args...); code != 0 || stdout != usage {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}

func TestReadFileStopsAtTheLimit(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "f", "12345")
	if b, err := readFile(filepath.Join(dir, "f"), 5); err != nil || len(b) != 5 {
		t.Errorf("%d bytes, %v", len(b), err)
	}
	if _, err := readFile(filepath.Join(dir, "f"), 4); hfc.KindOf(err) != hfc.TooLarge {
		t.Errorf("got %v", err)
	}
	if _, err := readFile(filepath.Join(dir, "none"), 4); !os.IsNotExist(err) {
		t.Errorf("got %v", err)
	}
}

// TestLinkKeepsANewcomer is the case that the early check cannot see: another
// program made the file while this one was working.
func TestLinkKeepsANewcomer(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "temp", "ours")
	write(t, dir, "out", "theirs")
	if err := linkNew(os.Link, filepath.Join(dir, "temp"), filepath.Join(dir, "out")); !os.IsExist(err) {
		t.Errorf("got %v", err)
	}
	if got := read(t, dir, "out"); got != "theirs" {
		t.Errorf("the file now holds %q", got)
	}
	if err := linkNew(os.Link, filepath.Join(dir, "missing"), filepath.Join(dir, "new")); err == nil || !strings.Contains(err.Error(), "hard link") {
		t.Errorf("missing reason for a failed link: %v", err)
	}
	if want := []string{"out", "temp"}; !slices.Equal(names(t, dir), want) {
		t.Errorf("the folder holds %v", names(t, dir))
	}
}

func TestLinkPublishesTheCompleteFile(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "temp", "complete")
	temp, out := filepath.Join(dir, "temp"), filepath.Join(dir, "a file")
	if err := linkNew(os.Link, temp, out); err != nil {
		t.Fatal(err)
	}
	a, err := os.Stat(temp)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.Stat(out)
	if err != nil || !os.SameFile(a, b) || read(t, dir, "a file") != "complete" {
		t.Fatalf("the final name did not refer to the complete file: %v", err)
	}
}

func TestPrivateMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows inherits the folder's access rules")
	}
	f, err := os.CreateTemp(t.TempDir(), "file")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Chmod(0o644); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if _, err := (output{}).fill(f, nil); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("readable by others: %v", err)
	}
}
