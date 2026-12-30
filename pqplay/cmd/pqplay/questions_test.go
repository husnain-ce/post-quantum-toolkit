// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios"
)

func TestQuestionsCountsTheTruths(t *testing.T) {
	c := cli{list: []play.Scenario{
		{Facts: []play.Fact{{Question: play.QTLS13, Answer: play.Yes}}},
		{Facts: []play.Fact{{Question: play.QTLS13, Answer: play.No}}},
		{Facts: []play.Fact{{Question: play.QTLS13, Answer: play.No}}},
		{Facts: []play.Fact{{Question: play.QTLS13, Answer: play.Unknown}}},
	}}
	out, _ := invoke(t, t.Context(), c, 0, "questions")
	lines := strings.Join(strings.Fields(out), " ")
	contains(t, lines, "ID PROTOCOLS YES NO UNKNOWN QUESTION", "tls.1.3 [tls smtp] 1 2 1")
}

func TestListQuestionShowsOnlyExplicitTruths(t *testing.T) {
	c := cli{list: scenarios.All()}
	out, _ := invoke(t, t.Context(), c, 0, "list", "--question", "dns.caa")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	want := []string{"TRUTH", "yes", "yes", "no", "unknown", "unknown"}
	if len(lines) != len(want) {
		t.Fatal(out)
	}
	for i, line := range lines {
		if fields := strings.Fields(line); len(fields) < 6 || fields[4] != want[i] {
			t.Errorf("want truth %s in %q", want[i], line)
		}
	}
	out, _ = invoke(t, t.Context(), c, 0, "list", "--question", "pq.supported", "--family", "two", "--protocol", "smtp")
	contains(t, out, "two-mail-name", "two-mail-a", "two-mail-b")
	if strings.Count(out, "\n") != 4 || strings.Count(out, "unknown") != 2 {
		t.Fatal(out)
	}
	out, _ = invoke(t, t.Context(), c, 0, "list", "--question", "dns.caa", "--family", "two", "--json")
	if out != "[]\n" {
		t.Fatal(out)
	}
	out, _ = invoke(t, t.Context(), c, 0, "list", "--help")
	contains(t, out, "--question")
}

func TestListQuestionShortCoversOnlyRequestedTruths(t *testing.T) {
	c := cli{list: scenarios.All()}
	out, diag := invoke(t, t.Context(), c, 0, "list", "--family", "dns", "--short", "--question=dns.caa", "--protocol", "dns", "--json")
	contains(t, diag, "4 scenarios", "3 question and answer pairs", "adds 1 scenario")
	var rows []struct {
		play.Scenario
		Question play.Question
		Truth    play.Answer
	}
	if err := json.Unmarshal([]byte(out), &rows); err != nil || len(rows) != 4 {
		t.Fatal(out, err)
	}
	// The inherited CAA answer differs between two yes cases. It must
	// still be in the JSON, but must not force both cases into the cover.
	want := []play.Answer{play.Yes, play.No, play.Unknown, play.Unknown}
	for i, id := range []string{"dns-caa-direct", "dns-caa-absent", "dns-failure-one", "dns-failure-two"} {
		row := rows[i]
		index := slices.IndexFunc(c.list, func(s play.Scenario) bool { return s.ID == id })
		if row.ID != id || row.Question != play.QCAA || row.Truth != want[i] || index < 0 ||
			!slices.Equal(row.Facts, c.list[index].Facts) {
			t.Errorf("unexpected row for %s: %+v", id, row)
		}
	}
}

// Compare the public commands across the whole catalogue. In particular,
// an ID with no facts still has a row in questions and an empty JSON list.
func TestListQuestionEveryCount(t *testing.T) {
	c := cli{list: scenarios.All()}
	summary, _ := invoke(t, t.Context(), c, 0, "questions")
	_, lines, _ := strings.Cut(summary, "\n")
	questions, total := 0, 0
	for line := range strings.Lines(lines) {
		id := strings.Fields(line)[0]
		_, counts, _ := strings.Cut(line, "]")
		var want [3]int
		if n, _ := fmt.Sscan(counts, &want[0], &want[1], &want[2]); n != 3 {
			t.Fatalf("missing counts for %s", id)
		}
		coverage := func(args ...string) map[[2]string]bool {
			out, _ := invoke(t, t.Context(), c, 0, append([]string{"list", "--question", id, "--json"}, args...)...)
			var rows []struct {
				ID, Protocol, Question, Truth, Twin string
			}
			if err := json.Unmarshal([]byte(out), &rows); err != nil || rows == nil {
				t.Fatalf("%s: %v, %s", id, err, out)
			}
			seen := map[string]bool{}
			pairs := map[[2]string]bool{}
			got := map[string]int{}
			for _, row := range rows {
				if row.Question != id || seen[row.ID] {
					t.Fatalf("wrong or repeated row for %s: %+v", id, row)
				}
				seen[row.ID] = true
				pairs[[2]string{row.Protocol, row.Truth}] = true
				got[row.Truth]++
			}
			for _, row := range rows {
				if row.Twin != "" && !seen[row.Twin] {
					t.Fatalf("%s split %s from %s", id, row.ID, row.Twin)
				}
			}
			if len(args) == 0 {
				total += len(rows)
				if want != [3]int{got["yes"], got["no"], got["unknown"]} {
					t.Errorf("%s: got %v, want %v", id, got, want)
				}
			}
			return pairs
		}
		if !maps.Equal(coverage(), coverage("--short")) {
			t.Errorf("%s: short selection changed coverage", id)
		}
		questions++
	}
	if questions != len(play.Questions) {
		t.Fatal("missing questions")
	}
	t.Logf("%d questions, %d scenarios, %d facts", questions, len(c.list), total)
}

func TestListQuestionBadID(t *testing.T) {
	c := cli{list: catalogue()}
	for _, tc := range []struct{ input, nearest string }{
		{"tls.1.4", "tls.1.0, tls.1.1, tls.1.2, tls.1.3"},
		{"pq.suported", "pq.supported"},
		{"dns.caax", "dns.caa"},
		{"ssh.pq.defalt", "ssh.pq.default"},
		{strings.Repeat("x", 128), "nearest"},
	} {
		out, diag := invoke(t, t.Context(), c, 2, "list", "--json", "--family", "dns", "--question", tc.input)
		contains(t, diag, "unknown question", tc.nearest)
		if out != "" {
			t.Fatal(out)
		}
	}
	_, diag := invoke(t, t.Context(), c, 2, "list", "--question", strings.Repeat("x", 129))
	contains(t, diag, "128 bytes")
	if strings.Contains(diag, "nearest") || strings.Contains(diag, strings.Repeat("x", 129)) {
		t.Fatal("oversize ID reached suggestions", diag)
	}
	invoke(t, t.Context(), c, 2, "list", "--question=")
	invoke(t, t.Context(), c, 2, "list", "--question")
}

func TestQuestionDistance(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"", "abc", 3}, {"pq", "pq", 0}, {"pq", "qp", 2},
		{"kitten", "sitting", 3}, {"tls.1.é", "tls.1.3", 1},
	} {
		if editDistance(tc.a, tc.b) != tc.want || editDistance(tc.b, tc.a) != tc.want {
			t.Errorf("distance between %q and %q should be %d", tc.a, tc.b, tc.want)
		}
	}
}

func TestDNSInTheCommands(t *testing.T) {
	item := play.Scenario{Number: 700, ID: "dns-example", Family: "dns", Protocol: play.DNS}
	c := cli{list: []play.Scenario{item}}
	out, _ := invoke(t, t.Context(), c, 0, "show", "dns-example")
	contains(t, out, "Ask this server about shop.example.test, over UDP and TCP.")
	out, _ = invoke(t, t.Context(), c, 0, "--help")
	contains(t, out, "ssh, two, dns")

	ctx, cancel := context.WithCancel(t.Context())
	c.start = func(context.Context, *play.Lab, []play.Scenario, int) ([]play.Target, func(), error) {
		cancel() // print the table and stop
		return []play.Target{
			{Scenario: item, Host: play.DNSName, Port: 20700, MailPort: 41000},
			{Scenario: item, Host: play.DNSName, Port: 20701},
		}, func() {}, nil
	}
	out, _ = invoke(t, ctx, c, 0, "up", "--only", "dns-example")
	table := strings.Join(strings.Fields(out), " ")
	contains(t, table, "SERVER NAME MAIL PORT", "20700 dns shop.example.test 41000", "20701 dns shop.example.test -")
}
