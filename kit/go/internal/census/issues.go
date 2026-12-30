// SPDX-License-Identifier: Apache-2.0 OR MIT

package census

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"unicode/utf8"
)

// Skipped counts unreadable entries once, including an entire unreadable
// folder as one entry. Report partial results before returning an error.
type Skipped int64

func (n Skipped) Err() error {
	if n == 0 {
		return nil
	}
	return fmt.Errorf("report incomplete, skipped %d entries. Check the listed paths and run again", n)
}

// Scan streams errors ahead of the results, so even a tree of broken files
// needs only one path and reason at a time. In JSON the caller appends the
// rest of the fields and closes the object.
func Scan(out io.Writer, dirs []string, asJSON bool, visit func(File) error) (Skipped, error) {
	var count Skipped
	if asJSON {
		if _, err := io.WriteString(out, `{"errors":[`); err != nil {
			return 0, err
		}
	}
	enc := json.NewEncoder(out)
	skip := func(path string, err error) error {
		count++
		if e, ok := errors.AsType[*os.PathError](err); ok {
			err = e.Err
		}
		if !asJSON {
			_, err = fmt.Fprintf(out, "skipped %q  %q\n", path, err.Error())
			return err
		}
		if count > 1 {
			if _, err := io.WriteString(out, ","); err != nil {
				return err
			}
		}
		if !utf8.ValidString(path) {
			path = strconv.Quote(path)
		}
		return enc.Encode(struct {
			Path   string `json:"path"`
			Reason string `json:"reason"`
		}{path, err.Error()})
	}
	if err := walk(dirs, visit, skip); err != nil {
		return count, err
	}
	var err error
	if asJSON {
		_, err = fmt.Fprintf(out, `],"error_count":%d,"incomplete":%t,`, count, count > 0)
	} else if count > 0 {
		_, err = fmt.Fprintf(out, "Report incomplete, skipped %d entries. Results cover readable files only.\n", count)
	}
	return count, err
}
