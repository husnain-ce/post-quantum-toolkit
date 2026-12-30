// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/answers"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// A name on an offer list can earn a mark on an offer question. The
// same run must leave a client default silent all the way to the score.
func TestMadeUpReportsThroughScore(t *testing.T) {
	for _, tc := range []struct {
		name, flag, banner, version, file string
		code                              int
		protocol                          play.Protocol
		explicit, unobserved              play.Question
	}{
		{"sslscan", "--version", "2.2.5\nOpenSSL 3.5.4 30 Sep 2025\n", "2.2.5; OpenSSL 3.5.4 30 Sep 2025", "sslscan-made-up.xml", 0, play.SMTP, play.QTLS13, play.QPQDefault},
		{"ssh-audit", "-h", "usage: ssh-audit [-h]\n\n# ssh-audit v4.0.0, https://github.com/jtesta/ssh-audit\n\noptions:\n", "# ssh-audit v4.0.0, https://github.com/jtesta/ssh-audit", "ssh-audit-made-up.json", 3, play.SSH, play.QSSHHostEd25519, play.QSSHPQFirst},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report, err := os.ReadFile(filepath.Join("../../adapters/testdata", tc.file))
			if err != nil {
				t.Fatal(err)
			}
			c := cli{services: linked, list: []play.Scenario{{
				ID: "sample-server", Protocol: tc.protocol, Facts: []play.Fact{
					{Question: tc.explicit, Answer: play.Yes},
					{Question: tc.unobserved, Answer: play.No},
				},
			}}}
			c.start = func(_ context.Context, _ *play.Lab, items []play.Scenario, _ int) ([]play.Target, func(), error) {
				return []play.Target{{Scenario: items[0], Host: play.Host, Port: 20443}}, func() {}, nil
			}
			c.exec = func(_ context.Context, program string, args []string) (processOutput, error) {
				if program != tc.name {
					t.Fatal(program)
				}
				if slices.Equal(args, []string{tc.flag}) {
					return processOutput{stdout: []byte(tc.banner)}, nil
				}
				return processOutput{stdout: report, exitCode: tc.code}, nil
			}
			path := filepath.Join(t.TempDir(), "answers.json")
			invoke(t, t.Context(), c, 0, "run", "--tool", tc.name, "-o", path)
			file := readOutput(t, path)
			if file.Tool != tc.name || file.Version != tc.version || len(file.Runs) != 1 {
				t.Fatal(file)
			}
			score, err := answers.Score(c.list, file)
			if err != nil || score.Counts[answers.Right] != 1 || score.Counts[answers.Silent] != 1 {
				t.Fatal(score.Counts, err)
			}
		})
	}
}
