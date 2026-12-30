// SPDX-License-Identifier: Apache-2.0 OR MIT

package census

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/suites"
)

type failedOutput struct{}

func (failedOutput) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestReport(t *testing.T) {
	d := t.TempDir()
	name, printed := "one\nfile", `one\nfile`
	if runtime.GOOS == "windows" {
		// Control characters are illegal in Windows file names.
		name, printed = "one file", "one file"
	}
	var total int64
	for i, n := range []int{1, 2} {
		header, tail := fixture(suites.All()[0], i == 0, n)
		file := append(header, make([]byte, tail+28)...)
		put(t, filepath.Join(d, []string{name, "two"}[i]), file)
		total += int64(len(file))
	}
	for _, jsonMode := range []bool{false, true} {
		var out bytes.Buffer
		if err := Report(&out, []string{d}, jsonMode); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "unverified") || !strings.Contains(out.String(), printed) {
			t.Error(out.String())
		}
		if !jsonMode {
			for _, s := range []string{"recipient K1", "signer K1", "group K1", "exposed_by K1, K2", "lost_if K1", "policy P1 version 7", "hybrid-x25519", "recipient K2 1 file  2,525 bytes"} {
				if !strings.Contains(out.String(), s) {
					t.Error("missing", s)
				}
			}
			// The same ID is claimed in both roles, and the second ID has
			// the same last 62 digits. Neither needs a second table entry.
			for _, id := range []string{strings.Repeat("0", 64), "01" + strings.Repeat("0", 62), "1f" + strings.Repeat("0", 62)} {
				if strings.Count(out.String(), id) != 1 {
					t.Errorf("expected %s once: %s", id, out.String())
				}
			}
			continue
		}
		var report struct {
			Total Totals
			Keys  []struct {
				Key
				Totals
				Group string
			}
			Suites   map[string]Totals
			Policies []struct {
				Policy
				Totals
			}
			Files []impact
		}
		if err := json.Unmarshal(out.Bytes(), &report); err != nil {
			t.Fatal(err, out.String())
		}
		want := Totals{2, total}
		if report.Total != want || len(report.Keys) != 3 || report.Keys[0].Totals != want || report.Suites["hybrid-x25519"] != want ||
			len(report.Policies) != 1 || report.Policies[0].Totals != want || report.Policies[0].Version != 7 || len(report.Files) != 2 {
			t.Error(out.String())
		}
		zero := strings.Repeat("0", 64)
		for _, k := range report.Keys {
			if k.Group != zero {
				t.Error("group", k.Group)
			}
		}
		for _, f := range report.Files {
			if f.Group != zero || f.Recipients[0] != zero || (f.LostIf == zero) != (len(f.Recipients) == 1) {
				t.Error(f)
			}
		}
	}
	if err := Report(failedOutput{}, []string{d}, false); !errors.Is(err, io.ErrClosedPipe) {
		t.Error("missing text write error", err)
	}
	if err := Report(failedOutput{}, []string{d}, true); !errors.Is(err, io.ErrClosedPipe) {
		t.Error("missing write error", err)
	}
}

func TestByteSizes(t *testing.T) {
	for n, want := range map[int64]string{0: "0 bytes", 1: "1 byte", 999: "999 bytes", 1000: "1,000 bytes", 9223372036854775807: "9,223,372,036,854,775,807 bytes"} {
		if got := Bytes(n); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
