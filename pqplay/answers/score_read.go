// SPDX-License-Identifier: Apache-2.0 OR MIT

package answers

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// MaxFileSize is the byte limit for one answer file, including whitespace.
const MaxFileSize = 4 << 20

// MaxRuns is how many runs one answer file may hold. Every run adds one row
// per fact to a report, so a small file could otherwise make a huge one.
const MaxRuns = 3000

// ReadFile reads an answer file and includes its name in any error.
func ReadFile(path string) (File, error) {
	in, err := os.Open(path)
	if err != nil {
		return File{}, err
	}
	defer in.Close()
	f, err := Read(in)
	if err != nil {
		return File{}, fmt.Errorf("%s: %w", path, err)
	}
	return f, nil
}

// Read accepts one UTF-8 JSON object with the exact field names in File
// and Run. Tool, version and scenario must be non-blank and runs must
// contain at least one run. For a successful run, answers must be an
// object ({} for silence). A failed run may omit
// answers or use null, as produced by json.Marshal for a nil map.
// Score checks scenario IDs against the chosen catalogue.
func Read(r io.Reader) (File, error) {
	return readDocument(r, false)
}

// ReadOne accepts a bare run or an answers file containing one run.
// The caller checks the outcome and matches it to the invocation.
func ReadOne(r io.Reader) (Run, error) {
	f, err := readDocument(r, true)
	if err != nil {
		return Run{}, err
	}
	if len(f.Runs) != 1 {
		return Run{}, errors.New("expected exactly one run")
	}
	return f.Runs[0], nil
}

func readDocument(r io.Reader, allowBare bool) (File, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxFileSize+1))
	if err != nil {
		return File{}, fmt.Errorf("read answers: %w", err)
	}
	if len(b) > MaxFileSize {
		return File{}, fmt.Errorf("answer file exceeds %d bytes", MaxFileSize)
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return File{}, errors.New("empty answer file")
	}
	if !utf8.Valid(b) {
		return File{}, errors.New("answer file is not valid UTF-8")
	}
	if err := checkSurrogates(b); err != nil {
		return File{}, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	var f File
	var bare *Run
	err = object(d, func(name string) error {
		// The file and run fields are disjoint. The first field commits
		// to one format so a bad run keeps its own error and byte offset.
		if allowBare {
			switch name {
			case "scenario", "answers", "error", "millis":
				bare = &Run{}
			}
			allowBare = false
		}
		if bare != nil {
			return bare.readField(d, name)
		}
		switch name {
		case "tool":
			return scalar(d, &f.Tool)
		case "version":
			return scalar(d, &f.Version)
		case "command":
			return scalar(d, &f.Command)
		case "short":
			f.Short = &ShortScope{}
			return f.Short.read(d)
		case "runs":
			return readRuns(d, &f)
		default:
			return errors.New("unknown field")
		}
	})
	if err != nil {
		// Even a decoder error can quote an entire out-of-range number.
		// Keep the byte offset and the start of the diagnostic.
		if message := err.Error(); len(message) > 512 {
			err = fmt.Errorf("%.256s… [truncated]", message)
		}
		return File{}, fmt.Errorf("answer file at byte %d: %w", d.InputOffset(), err)
	}
	if _, err := d.Token(); err != io.EOF {
		return File{}, fmt.Errorf("trailing data after answer file at byte %d", d.InputOffset())
	}
	if bare != nil {
		if err := bare.checkInput(); err != nil {
			return File{}, err
		}
		return File{Runs: []Run{*bare}}, nil
	}
	switch {
	case strings.TrimSpace(f.Tool) == "":
		return File{}, errors.New("tool is required")
	case strings.TrimSpace(f.Version) == "":
		return File{}, errors.New("version is required")
	case len(f.Runs) == 0:
		return File{}, errors.New("runs must contain at least one run")
	}
	return f, nil
}

func readRuns(d *json.Decoder, f *File) error {
	tok, err := d.Token()
	if err != nil {
		return err
	}
	if tok != json.Delim('[') {
		return errors.New("expected an array")
	}
	for d.More() {
		if len(f.Runs) == MaxRuns {
			return fmt.Errorf("more than %d runs", MaxRuns)
		}
		var r Run
		err := object(d, func(name string) error { return r.readField(d, name) })
		if err == nil {
			err = r.checkInput()
		}
		if err != nil {
			return fmt.Errorf("run %d: %w", len(f.Runs)+1, err)
		}
		f.Runs = append(f.Runs, r)
	}
	_, err = d.Token() // closing bracket, checked by the decoder
	return err
}

func (r *Run) readField(d *json.Decoder, name string) error {
	switch name {
	case "scenario":
		return scalar(d, &r.Scenario)
	case "error":
		return scalar(d, &r.Error)
	case "millis":
		return scalar(d, &r.Millis)
	case "answers":
		r.Answers = make(map[play.Question]play.Answer)
		err := object(d, func(key string) error {
			var a play.Answer
			if err := scalar(d, &a); err != nil {
				return err
			}
			// Reject an unknown key before the map can grow beyond the
			// question catalogue, even on a failed attempt.
			if err := validateAnswer(play.Question(key), a); err != nil {
				return err
			}
			r.Answers[play.Question(key)] = a
			return nil
		})
		if err == errNullObject {
			r.Answers = nil
			return nil
		}
		return err
	default:
		return errors.New("unknown field")
	}
}

func (r Run) checkInput() error {
	if strings.TrimSpace(r.Scenario) == "" {
		return errors.New("scenario is required")
	}
	if r.Answers == nil && r.Error == "" {
		return errors.New("answers must be an object unless the run failed")
	}
	return validateRun(r)
}

var errNullObject = errors.New("expected an object, got null")

// Decoding directly into a struct would accept case variants and let a
// duplicate key silently overwrite an earlier answer. The callback reads
// exactly one value, so an unexpected field cannot hide a nested object.
func object(d *json.Decoder, field func(string) error) error {
	tok, err := d.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		return errNullObject
	}
	if tok != json.Delim('{') {
		return errors.New("expected an object")
	}
	seen := make(map[string]bool)
	for d.More() {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		name, ok := tok.(string)
		if !ok {
			return errors.New("expected a field name")
		}
		if seen[name] {
			return fmt.Errorf("duplicate field %.96q", name)
		}
		seen[name] = true
		if err := field(name); err != nil {
			return fmt.Errorf("%.96q: %w", name, err)
		}
	}
	_, err = d.Token() // closing brace
	return err
}

func scalar[T ~string | int64](d *json.Decoder, dst *T) error {
	// Decode through a pointer so null cannot pass as zero or "".
	if err := d.Decode(&dst); err != nil {
		return err
	}
	if dst == nil {
		return errors.New("unexpected null")
	}
	return nil
}

// encoding/json silently substitutes U+FFFD for unpaired UTF-16 escapes.
// Check just those pairs, leaving JSON syntax to the decoder.
func checkSurrogates(b []byte) error {
	for i := 0; i+1 < len(b); i++ {
		if b[i] != '\\' {
			continue
		}
		i++
		if b[i] != 'u' || i+4 >= len(b) {
			continue
		}
		u, _ := strconv.ParseUint(string(b[i+1:i+5]), 16, 16)
		if u < 0xd800 || u > 0xdfff {
			continue
		}
		if u < 0xdc00 && i+10 < len(b) && string(b[i+5:i+7]) == "\\u" {
			low, _ := strconv.ParseUint(string(b[i+7:i+11]), 16, 16)
			if low >= 0xdc00 && low <= 0xdfff {
				i += 10
				continue
			}
		}
		return fmt.Errorf("unpaired surrogate at byte %d", i)
	}
	return nil
}
