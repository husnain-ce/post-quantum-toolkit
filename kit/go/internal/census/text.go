// SPDX-License-Identifier: Apache-2.0 OR MIT

package census

import (
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Bytes keeps the exact count so a reader can check a fit at the boundary.
func Bytes(n int64) string {
	if n == 1 {
		return "1 byte"
	}
	s := strconv.FormatInt(n, 10)
	var out strings.Builder
	for i := range len(s) {
		if i > 0 && (len(s)-i)%3 == 0 {
			out.WriteByte(',')
		}
		out.WriteByte(s[i])
	}
	out.WriteString(" bytes")
	return out.String()
}

func summary(t Totals) string {
	if t.Files == 1 {
		return "1 file  " + Bytes(t.Bytes)
	}
	return fmt.Sprintf("%d files  %s", t.Files, Bytes(t.Bytes))
}

// Labels are local to one printed report. Only the full IDs enter the
// graph, the planner or the JSON output.
type Labels map[string]string

func WriteKeyTable(w io.Writer, names []string) Labels {
	return writeTable(w, names, "K", "Keys (use the full ID with --retire)")
}

// Names arrive in summary order. A plan can include suites, and a census
// can list one ID in both roles or a policy at several versions.
func writeTable(w io.Writer, names []string, prefix, title string) Labels {
	labels := make(Labels)
	for _, name := range names {
		if len(name) != 64 || labels[name] != "" {
			continue
		}
		if len(labels) == 0 {
			fmt.Fprintln(w, "\n"+title)
		}
		label := prefix + strconv.Itoa(len(labels)+1)
		labels[name] = label
		fmt.Fprintf(w, "  %-7s  %s\n", label, name)
	}
	return labels
}

func (l Labels) Join(names []string) string {
	var out strings.Builder
	for i, name := range names {
		if i != 0 {
			out.WriteString(", ")
		}
		if label := l[name]; label != "" {
			name = label
		}
		out.WriteString(name)
	}
	return out.String()
}
