// SPDX-License-Identifier: Apache-2.0 OR MIT

package answers

import (
	"fmt"
	"io"
	"maps"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// WriteReport compares one or more Score results in argument order. The
// supported formats are text, markdown, json and html.
//
// JSON schema version 1 contains schema_version, results and an optional
// coverage_warning when the files have different attempt counts per ID.
// Each Result contains tool, version, optional command, counts, by_family,
// by_question, runs and changes. Counts maps each of the six lower-case
// verdicts to an integer. The breakdowns map family or question ID to the
// same six counts. A short result also has short_selection with the proof
// status and omitted servers. See ScoredRun, ScoredFact and Change for rows.
// Filter runs[].facts[] by verdict for the wrong answers and overclaims.
// The example in testdata/report.json is also checked as a golden file.
func WriteReport(w io.Writer, results []Result, format string) error {
	if len(results) == 0 {
		return fmt.Errorf("a report needs at least one result")
	}
	switch format {
	case "json":
		return writeJSON(w, results)
	case "html":
		return htmlReport.Execute(w, comparison(results))
	case "text", "markdown":
		return writeText(w, comparison(results), format == "markdown")
	default:
		return fmt.Errorf("unknown report format %q (use text, markdown, json or html)", format)
	}
}

// Compare each file with the first by scenario, counting every attempt
// regardless of outcome or order. Time is linear in runs, space in IDs.
func coverageWarning(results []Result) string {
	if len(results) < 2 {
		return ""
	}
	count := func(r Result) map[string]int {
		attempts := make(map[string]int)
		for _, run := range r.Runs {
			attempts[run.Scenario]++
		}
		return attempts
	}
	first := count(results[0])
	for _, r := range results[1:] {
		if !maps.Equal(first, count(r)) {
			return "Coverage differs across files. At least one scenario was skipped or run a different number of times. Totals include every recorded attempt."
		}
	}
	return ""
}

// The three human-readable formats share row order, labels and the
// distinction between silence and a run missing from a comparison.
type document struct {
	Warning    string
	Selections []string
	Summary    table
	Problems   []problem
	Tables     []table
}

type problem struct {
	Where    string
	Verdict  Verdict
	Question string
	Detail   string
}

type table struct {
	ID, Caption, Note string
	Columns           []string
	Rows              [][]cell
}

type cell struct {
	Text    string
	Verdict Verdict
	Code    bool
}

func cells(values ...string) []cell {
	row := make([]cell, len(values))
	for i, s := range values {
		row[i].Text = display(s)
	}
	return row
}

// Keep each value on one line and make terminal controls and directional
// overrides visible. The JSON output preserves the original strings.
func display(s string) string {
	for _, r := range s {
		if !unicode.IsPrint(r) && r != '\u00a0' {
			return strconv.Quote(s)
		}
	}
	return s
}

// A long banner can also set the padding for every row of a text table.
// Limit only free text supplied by the tool. Keep all marks and repeats.
func preview(s string) string {
	const limit = 1024
	if len(s) <= limit {
		return s
	}
	n := limit
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "… [truncated, see JSON]"
}

var verdicts = []struct {
	id      Verdict
	meaning string
}{
	{Right, "The answer matches the truth, including unknown."},
	{Wrong, "The tool said yes for no, or no for yes."},
	{Overclaim, "The tool gave a definite answer that nobody outside can know."},
	{Abstained, "The tool said unknown where an answer could be found."},
	{Silent, "The tool gave no answer. This may be outside its scope."},
	{Failed, "The tool failed on this scenario."},
}

func comparison(results []Result) document {
	doc := document{Warning: coverageWarning(results)}
	summary := table{ID: "counts", Caption: "Verdicts by tool",
		Note:    "Each fact counts once per recorded run. Tool numbers follow file order.",
		Columns: []string{"Verdict"}}
	changes := table{ID: "changes", Caption: "Answers that changed",
		Columns: []string{"Scenario", "Tool", "Question", "Answers in run order"}}
	failures := table{ID: "failures", Caption: "Failed runs",
		Columns: []string{"Scenario", "Tool", "Run", "Error"}}
	omitted := table{ID: "omitted", Caption: "What a full run would add",
		Columns: []string{"Scenario", "Tool", "Protocol", "Title"}}
	tools := table{ID: "commands", Caption: "Commands and versions",
		Columns: []string{"Tool", "Version", "Runs", "Command"}}
	grid := table{ID: "grid", Caption: "All scenarios and questions",
		Note:    "Run numbers start at 1 for each scenario and tool. A dash means no matching fact or run.",
		Columns: []string{"Scenario", "Run", "Question", "Truth"}}
	toolColumn := len(grid.Columns)

	// Outer join on the fact and its per-scenario run number. Including
	// truth in the key keeps different catalogues from sharing a verdict.
	type key struct {
		scenario string
		run      int
		question play.Question
		truth    play.Answer
	}
	rows := make(map[key][]cell)
	for i, r := range results {
		number := strconv.Itoa(i + 1)
		label := number + ". " + preview(r.Tool)
		if r.Short != nil {
			doc.Selections = append(doc.Selections, display("Tool "+number+". "+r.Short.Summary))
			for _, s := range r.Short.Omitted {
				omitted.Rows = append(omitted.Rows, cells(s.ID, number, string(s.Protocol), s.Title))
			}
		}
		summary.Columns = append(summary.Columns, display(label))
		grid.Columns = append(grid.Columns, "Tool "+number)
		row := cells(label, preview(r.Version), strconv.Itoa(len(r.Runs)), preview(r.Command))
		if r.Command == "" {
			row[3].Text = "Not recorded"
		} else {
			row[3].Code = true
		}
		tools.Rows = append(tools.Rows, row)
		for _, c := range r.Changes {
			changes.Rows = append(changes.Rows, cells(c.Scenario, number, string(c.Question), strings.Join(c.Answers, ", ")))
		}
		for _, run := range r.Runs {
			ordinal := strconv.Itoa(run.Run)
			if run.Error != "" {
				failures.Rows = append(failures.Rows, cells(run.Scenario, number, ordinal, preview(run.Error)))
			}
			for _, f := range run.Facts {
				if f.Verdict == Wrong || f.Verdict == Overclaim {
					q, _ := play.Lookup(f.Question)
					doc.Problems = append(doc.Problems, problem{
						Where:    display(fmt.Sprintf("Tool %s, %s, run %s", number, run.Scenario, ordinal)),
						Verdict:  f.Verdict,
						Question: display(fmt.Sprintf("%s (%s)", q.Text, f.Question)),
						Detail:   display(fmt.Sprintf("The tool said %s. The truth is %s. %s", f.Answer, f.Truth, f.Why)),
					})
				}
				k := key{run.Scenario, run.Run, f.Question, f.Truth}
				row := rows[k]
				if row == nil {
					row = cells(run.Scenario, ordinal, string(f.Question), string(f.Truth))
					for range results {
						row = append(row, cell{Text: "—"})
					}
					rows[k] = row
					grid.Rows = append(grid.Rows, row)
				}
				text := string(f.Verdict)
				if f.Answer != "" {
					text = fmt.Sprintf("%s (%s)", f.Answer, f.Verdict)
				}
				row[toolColumn+i] = cell{Text: display(text), Verdict: f.Verdict}
			}
		}
	}
	summary.Columns = append(summary.Columns, "Meaning")
	for _, v := range verdicts {
		row := []cell{{Text: string(v.id), Verdict: v.id}}
		for _, r := range results {
			row = append(row, cell{Text: strconv.Itoa(r.Counts[v.id])})
		}
		summary.Rows = append(summary.Rows, append(row, cell{Text: v.meaning}))
	}
	doc.Summary = summary
	for _, t := range []table{changes, failures, omitted} {
		if len(t.Rows) != 0 {
			doc.Tables = append(doc.Tables, t)
		}
	}
	families, questions := breakdowns(results)
	doc.Tables = append(doc.Tables, tools, families, questions, grid)
	return doc
}

func breakdowns(results []Result) (table, table) {
	families := table{ID: "families", Caption: "Counts by family", Columns: []string{"Family", "Tool"}}
	questions := table{ID: "questions", Caption: "Counts by question", Columns: []string{"Question", "Tool"}}
	for _, v := range verdicts {
		families.Columns = append(families.Columns, string(v.id))
		questions.Columns = append(questions.Columns, string(v.id))
	}
	add := func(t *table, name string, i int, counts Counts) {
		if counts == nil {
			return
		}
		row := cells(name, strconv.Itoa(i+1))
		for _, v := range verdicts {
			row = append(row, cell{Text: strconv.Itoa(counts[v.id])})
		}
		t.Rows = append(t.Rows, row)
	}
	// Keep catalogue order, then include any other families in run order.
	// A saved catalogue may differ from the one compiled into this reader.
	seen := make(map[string]bool)
	addFamily := func(name string) {
		if seen[name] {
			return
		}
		seen[name] = true
		for i, r := range results {
			add(&families, name, i, r.ByFamily[name])
		}
	}
	for _, family := range play.Families {
		addFamily(family.Name)
	}
	for _, r := range results {
		for _, run := range r.Runs {
			addFamily(run.Family)
		}
	}
	for _, q := range play.Questions {
		for i, r := range results {
			add(&questions, string(q.ID), i, r.ByQuestion[q.ID])
		}
	}
	return families, questions
}
