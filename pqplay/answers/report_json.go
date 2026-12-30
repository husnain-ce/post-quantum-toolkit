// SPDX-License-Identifier: Apache-2.0 OR MIT

package answers

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"unicode"
	"unicode/utf8"
)

// A report can go straight to a terminal. JSON already escapes ASCII
// controls inside strings. Escape DEL, C1 and direction controls too,
// without changing what a JSON reader sees. All fit in one UTF-16 unit.
func writeJSON(w io.Writer, results []Result) error {
	data, err := json.MarshalIndent(struct {
		SchemaVersion int      `json:"schema_version"`
		Warning       string   `json:"coverage_warning,omitempty"`
		Results       []Result `json:"results"`
	}{1, coverageWarning(results), results}, "", "  ")
	if err != nil {
		return err
	}
	out := bufio.NewWriter(w)
	start := 0
	for i := 0; i < len(data); {
		if data[i] < 0x7f {
			i++
			continue
		}
		r, size := utf8.DecodeRune(data[i:])
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			out.Write(data[start:i])
			fmt.Fprintf(out, `\u%04x`, r)
			start = i + size
		}
		i += size
	}
	out.Write(data[start:])
	out.WriteByte('\n')
	return out.Flush()
}
