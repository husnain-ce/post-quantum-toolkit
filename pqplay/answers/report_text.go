// SPDX-License-Identifier: Apache-2.0 OR MIT

package answers

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strings"
	"text/tabwriter"
)

// Escape Markdown syntax as well as raw HTML. In particular, a command
// may contain a pipe, a link or a run of backticks of any length.
var mdEscape = strings.NewReplacer(
	"\\", "\\\\", "|", "\\|", "`", "\\`", "*", "\\*", "_", "\\_",
	"[", "\\[", "]", "\\]", "~", "\\~", "&", "&amp;", "<", "&lt;", ">", "&gt;",
	"://", "&#58;//", "@", "&#64;", "#", "&#35;",
)

// GitHub also links bare www addresses, without brackets or a scheme.
var www = regexp.MustCompile(`(?i)(www)\.`)

func markdownText(s string) string {
	return www.ReplaceAllString(mdEscape.Replace(s), "${1}&#46;")
}

func writeText(w io.Writer, doc document, markdown bool) error {
	out := bufio.NewWriter(w)
	escape := func(s string) string { return s }
	title, section, subheading := "", "", ""
	if markdown {
		escape = markdownText
		title, section, subheading = "# ", "## ", "### "
	}
	writeTable := func(t table) {
		fmt.Fprintf(out, "\n%s%s\n", section, t.Caption)
		if t.Note != "" {
			fmt.Fprintf(out, "\n%s\n", t.Note)
		}
		fmt.Fprintln(out)
		cols := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		writeRow := func(values []string) {
			if markdown {
				fmt.Fprintln(out, "| "+strings.Join(values, " | ")+" |")
			} else {
				fmt.Fprintln(cols, strings.Join(values, "\t"))
			}
		}
		line := make([]string, len(t.Columns))
		for i, name := range t.Columns {
			line[i] = escape(name)
		}
		writeRow(line)
		if markdown {
			for i := range line {
				line[i] = "---"
			}
			writeRow(line)
		}
		for _, row := range t.Rows {
			for i, c := range row {
				line[i] = escape(c.Text)
			}
			writeRow(line)
		}
		cols.Flush() // out remembers any write error
	}
	fmt.Fprintln(out, title+"Scanner results")
	if doc.Warning != "" {
		fmt.Fprintln(out, "\n"+doc.Warning)
	}
	for _, note := range doc.Selections {
		fmt.Fprintln(out, "\n"+escape(note))
	}
	writeTable(doc.Summary)
	fmt.Fprintln(out, "\n"+section+"Wrong answers and overclaims")
	if len(doc.Problems) == 0 {
		fmt.Fprintln(out, "\nNone recorded.")
	}
	for _, p := range doc.Problems {
		fmt.Fprintf(out, "\n%s%s (%s)\n\n%s\n\n%s\n", subheading, escape(p.Where), p.Verdict, escape(p.Question), escape(p.Detail))
	}
	for _, t := range doc.Tables {
		writeTable(t)
	}
	return out.Flush()
}
