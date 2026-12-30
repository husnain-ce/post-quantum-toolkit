// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
)

func TestPastedKey(t *testing.T) {
	dir := prepare(t, "pure-1024")
	for _, key := range []string{"me", "signer"} {
		secret := strings.TrimSpace(read(t, dir, key))
		for _, arg := range []string{secret, strings.TrimPrefix(secret, "hfc0.")} {
			open := openArgs("@in", "@out")
			open[6] = arg
			seal := sealArgs("@out")
			seal[8] = arg
			for _, args := range [][]string{
				open, seal, slices.Concat(open[:5], []string{"--key=" + arg}, open[7:]),
				{"inspect", arg}, {"serve", "--policy", "@policy", "--key", arg, "--socket", "@socket"},
				{"census", arg}, {"plan", arg, "--retire", "pure-1024", "--per-night", "1"},
				{"open", "--bad-" + arg}, {"--help", arg},
			} {
				code, out, err := hfcIn(dir, args...)
				if strings.Contains(out+err, secret[len(secret)-16:]) {
					t.Errorf("%s repeated a pasted key", args[0])
				} else if code != 2 || !strings.Contains(err, "shell history") {
					t.Errorf("%s: missing usage warning, exit %d", args[0], code)
				}
			}
		}
	}
}

func TestSizeAdvice(t *testing.T) {
	policy, err := hfc.NewPolicy("p", hfc.Pure1024, false)
	if err != nil {
		t.Fatal(err)
	}
	key, err := hfc.GenerateDecryptionKey(hfc.Pure1024)
	if err != nil {
		t.Fatal(err)
	}
	_, err = hfc.Seal([]byte("ab"), hfc.SealOptions{Policy: policy, Purpose: "p", To: []*hfc.EncryptionKey{key.Public()}, MaxPlaintext: 1})
	if hfc.KindOf(err) != hfc.TooLarge || !strings.Contains(explain(err), "library") || !strings.Contains(explain(err), "256 MiB") {
		t.Errorf("size advice: %s", explain(err))
	}
	dir := t.TempDir()
	write(t, dir, "big", strings.Repeat("x", maxText+1))
	_, _, message := hfcIn(dir, "open", "--policy", "@big", "--purpose", "p", "--key", "@key", "--in", "@in", "--out", "@out")
	if !strings.Contains(message, "1 MiB") || strings.Contains(message, "256 MiB") {
		t.Errorf("text advice: %s", message)
	}
}

func TestSharedCommands(t *testing.T) {
	data, err := os.ReadFile("../../../vectors/command-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Args []string
		Exit int
	}
	if err := json.Unmarshal(data, &cases); err != nil || len(cases) == 0 {
		t.Fatal("invalid command table", err)
	}
	for _, c := range cases {
		t.Run(strings.Join(c.Args, " "), func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir)
			code, out, err := hfcIn(dir, c.Args...)
			if code != c.Exit || (out != "") != (code == 0) || (err != "") != (code != 0) || len(names(t, dir)) != 0 {
				t.Errorf("exit %d, want %d", code, c.Exit)
			}
		})
	}
}
