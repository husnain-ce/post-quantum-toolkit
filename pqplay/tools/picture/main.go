// SPDX-License-Identifier: Apache-2.0 OR MIT

// Command picture draws the README's picture from a real score report.
//
//	pqplay score answers.json --format json -o docs/result.json
//	(the committed copy keeps only the fields read here)
//	go run ./tools/picture < docs/result.json > docs/result.svg
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"os"
	"strings"
	"unicode"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func main() {
	info, err := os.Stdin.Stat()
	if err == nil {
		err = run(os.Stdout, os.Stdin, info.Mode()&os.ModeCharDevice != 0)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "picture:", err)
		os.Exit(1)
	}
}

func run(w io.Writer, r io.Reader, terminal bool) error {
	if !terminal {
		if err := draw(w, r); !errors.Is(err, io.EOF) {
			return err
		}
	}
	return errors.New("usage: go run ./tools/picture < docs/result.json > docs/result.svg")
}

// The verdicts in the order of the bars, left to right.
var verdicts = []struct{ name, fill string }{
	{"right", "#1f6f50"},
	{"wrong", "#b3261e"},
	{"overclaim", "#8a4b9e"},
	{"abstained", "#c78a12"},
	{"silent", "#d9d6cd"},
	{"failed", "#5f5b52"},
}

type result struct {
	Tool     string                    `json:"tool"`
	Version  string                    `json:"version"`
	Counts   map[string]int            `json:"counts"`
	ByFamily map[string]map[string]int `json:"by_family"`
	Runs     []struct {
		Scenario string `json:"scenario"`
	} `json:"runs"`
}

const (
	width    = 760
	left     = 276 // where the bars start
	barWidth = width - left - 24
	rowStep  = 40
)

// The version occupies one line in a fixed-width picture. HTML escaping
// alone leaves control characters that can invalidate the XML.
func versionLabel(version string) string {
	version, _, _ = strings.Cut(version, " (")
	var label strings.Builder
	n := 0
	for _, r := range version {
		if n == 24 {
			label.WriteRune('…')
			break
		}
		if !unicode.IsPrint(r) {
			r = '�'
		}
		label.WriteRune(r)
		n++
	}
	return label.String()
}

func draw(w io.Writer, r io.Reader) error {
	var report struct {
		Results []result `json:"results"`
	}
	if err := json.NewDecoder(r).Decode(&report); err != nil {
		return err
	}
	if len(report.Results) != 1 {
		return errors.New("need a report on one tool")
	}
	res := report.Results[0]
	scenarios := map[string]bool{}
	for _, run := range res.Runs {
		scenarios[run.Scenario] = true
	}
	type row struct {
		label  string
		counts map[string]int
	}
	var rows []row
	for _, f := range play.Families {
		if counts, ok := res.ByFamily[f.Name]; ok {
			rows = append(rows, row{f.Title, counts})
		}
	}
	if len(rows) != len(res.ByFamily) || len(rows) == 0 {
		return errors.New("the report names no family, or one that pqplay does not have")
	}

	var b strings.Builder
	text := func(x, y, size int, attrs, s string) {
		fmt.Fprintf(&b, `<text x="%d" y="%d" font-size="%d"%s>%s</text>`+"\n", x, y, size, attrs, html.EscapeString(s))
	}
	version := versionLabel(res.Version)
	height := 112 + rowStep*len(rows) + 32
	title := fmt.Sprintf("%s, scored against %d local servers", version, len(scenarios))
	var total []string
	for _, v := range verdicts {
		total = append(total, fmt.Sprintf("%d %s", res.Counts[v.name], v.name))
	}
	summary := strings.Join(total, ", ")
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" role="img" aria-label="%s: %s" font-family="ui-sans-serif, system-ui, sans-serif" fill="#1d1b17">`+"\n",
		width, height, width, height, html.EscapeString(title), summary)
	fmt.Fprintf(&b, `<rect width="%d" height="%d" fill="#fbfaf7"/>`+"\n", width, height)
	text(24, 36, 18, ` font-weight="600"`, title)
	text(24, 60, 13, "", "One answer to one question is one fact. Bar length is the share of the family's facts.")
	x := 24
	for _, v := range verdicts {
		fmt.Fprintf(&b, `<rect x="%d" y="78" width="11" height="11" fill="%s"/>`+"\n", x, v.fill)
		label := fmt.Sprintf("%s %d", v.name, res.Counts[v.name])
		text(x+16, 88, 13, "", label)
		x += 16 + 7*len(label) + 22
	}
	y := 112
	for _, r := range rows {
		n := 0
		for _, v := range verdicts {
			n += r.counts[v.name]
		}
		if n == 0 {
			return fmt.Errorf("no facts for %s", r.label)
		}
		text(24, y+15, 13, "", r.label)
		sum := 0
		var parts []string
		for _, v := range verdicts {
			c := r.counts[v.name]
			if c == 0 {
				continue
			}
			from := left + barWidth*sum/n
			sum += c
			to := left + barWidth*sum/n
			fmt.Fprintf(&b, `<rect x="%d" y="%d" width="%d" height="20" fill="%s"><title>%d %s</title></rect>`+"\n", from, y, to-from, v.fill, c, v.name)
			parts = append(parts, fmt.Sprintf("%d %s", c, v.name))
		}
		text(left, y+31, 10, ` fill="#5f5b52"`, strings.Join(parts, ", "))
		y += rowStep
	}
	// Say what the two quiet verdicts mean, to be fair to the tool.
	text(24, y+14, 12, ` fill="#5f5b52"`, "Silent: the tool said nothing, which may be outside its job. Failed: the run ended in an error.")
	b.WriteString("</svg>\n")
	_, err := io.WriteString(w, b.String())
	return err
}
