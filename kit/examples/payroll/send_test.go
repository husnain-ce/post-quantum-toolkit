// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"os/exec"
	"strings"
	"testing"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
)

func TestPublishStop(t *testing.T) {
	data := bytes.Repeat([]byte("sealed bytes"), 80)
	const name = "batch.hfc"
	if flag.NArg() == 2 && flag.Arg(0) == "stop" {
		err := publish(name, data, func(step string) {
			if step == flag.Arg(1) {
				os.Exit(23) // Leave temporary files exactly where they were.
			}
		})
		t.Fatalf("missed checkpoint: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []string{"create", "partial", "written", "close", "link"} {
		t.Run(step, func(t *testing.T) {
			t.Chdir(t.TempDir())
			cmd := exec.Command(exe, "-test.run=^TestPublishStop$", "--", "stop", step)
			if err := cmd.Run(); err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 23 {
				t.Fatalf("missed checkpoint: %v", err)
			}
			if step != "link" {
				if _, err := os.Stat(name); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("published before link", err)
				}
				if err := publish(name, data, func(string) {}); err != nil {
					t.Fatal(err)
				}
			}
			if err := publish(name, nil, func(string) {}); !errors.Is(err, os.ErrExist) {
				t.Fatal("overwrote delivery", err)
			}
			if got, err := os.ReadFile(name); err != nil || !bytes.Equal(got, data) {
				t.Fatal("lost delivery", err)
			}
		})
	}
}

func TestReport(t *testing.T) {
	// BadFile and NoKey normally only come from Open.
	for _, kind := range []hfc.Kind{hfc.BadFile, hfc.NoKey, hfc.BadKey, hfc.BadPolicy, hfc.BadArgument, hfc.Failed, hfc.NotAllowed, hfc.TooLarge} {
		message := report(&hfc.Error{Kind: kind, Message: "private"})
		if !strings.HasPrefix(message, string(kind)+" ") || strings.Contains(message, "private") {
			t.Fatalf("missing or unsafe action for %q", kind)
		}
	}
	if strings.Contains(report(errors.New("private")), "private") {
		t.Fatal("leaked an I/O error")
	}
}
