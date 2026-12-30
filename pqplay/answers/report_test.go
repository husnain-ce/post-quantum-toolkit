// SPDX-License-Identifier: Apache-2.0 OR MIT

package answers

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"flag"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

var updateReports = flag.Bool("update-reports", false, "write the report examples in testdata")

func sampleResults(t *testing.T) []Result {
	t.Helper()
	ash, err := ReadFile("testdata/ash.json")
	if err != nil {
		t.Fatal(err)
	}
	birch := File{Tool: "Birch", Version: "3", Command: "birch --quiet localhost", Runs: []Run{
		{Scenario: "net-example", Answers: map[play.Question]play.Answer{play.QPQ: play.Unknown}},
		{Scenario: "config-example", Answers: map[play.Question]play.Answer{play.QPQ: play.No, play.QTLS13: play.Yes}},
	}}
	var results []Result
	for _, f := range []File{ash, birch} {
		r, err := Score(examples(), f)
		if err != nil {
			t.Fatal(err)
		}
		results = append(results, r)
	}
	return results
}

func render(t *testing.T, results []Result, format string) string {
	t.Helper()
	var out bytes.Buffer
	if err := WriteReport(&out, results, format); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestReportGolden(t *testing.T) {
	results := sampleResults(t)
	for format, ext := range map[string]string{"text": "txt", "markdown": "md", "json": "json", "html": "html"} {
		t.Run(format, func(t *testing.T) {
			got := render(t, results, format)
			path := "testdata/report." + ext
			if *updateReports {
				if err := os.WriteFile(path, []byte(got), 0644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Errorf("report differs from %s:\n%s", path, got)
			}
		})
	}
}

func TestJSONShape(t *testing.T) {
	results := sampleResults(t)
	var got struct {
		Warning       string   `json:"coverage_warning"`
		SchemaVersion int      `json:"schema_version"`
		Results       []Result `json:"results"`
	}
	d := json.NewDecoder(strings.NewReader(render(t, results, "json")))
	d.DisallowUnknownFields()
	if err := d.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.SchemaVersion != 1 || got.Warning == "" || !reflect.DeepEqual(got.Results, results) {
		t.Errorf("JSON lost a result: %+v", got)
	}
}

func TestSingleResult(t *testing.T) {
	results := sampleResults(t)[1:]
	results[0].Command = ""
	for _, format := range []string{"text", "markdown", "html"} {
		out := render(t, results, format)
		for _, s := range []string{"None recorded.", "Not recorded", "unknown (right)", "1. Birch"} {
			if !strings.Contains(out, s) {
				t.Errorf("%s missing %q", format, s)
			}
		}
		for _, s := range []string{"Answers that changed", "Failed runs", "Tool 2"} {
			if strings.Contains(out, s) {
				t.Errorf("%s has unexpected %q", format, s)
			}
		}
	}
}

func TestMixedCatalogues(t *testing.T) {
	results := sampleResults(t)
	results[1].Tool = results[0].Tool
	list := examples()
	list[1].Facts[0].Answer = play.Yes
	list[1].Family = "other"
	r, err := Score(list, File{Tool: "Ash", Version: "4", Runs: []Run{
		{Scenario: "net-example", Answers: map[play.Question]play.Answer{play.QPQ: play.Yes}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	out := render(t, append(results, r), "markdown")
	for _, s := range []string{
		"| Verdict | 1. Ash | 2. Ash | 3. Ash |",
		"| other | 3 | 1 | 0 | 0 | 0 | 0 | 0 |",
		"| net-example | 1 | pq.supported | unknown | yes (overclaim) | unknown (right) | — |",
		"| net-example | 1 | pq.supported | yes | — | — | yes (right) |",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("missing %q in %s", s, out)
		}
	}
}

func TestLongFieldsAndManyFailures(t *testing.T) {
	long := strings.Repeat("文", 24000)
	f := File{Tool: long, Version: long, Command: long, Runs: make([]Run, MaxRuns)}
	for i := range f.Runs {
		f.Runs[i] = Run{Scenario: "net-example", Error: "stopped"}
	}
	f.Runs[0].Error = long
	result, err := Score(examples(), f)
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"text", "markdown", "html"} {
		out := render(t, []Result{result}, format)
		if strings.Count(out, "stopped") != MaxRuns-1 || strings.Count(out, "truncated") < 4 ||
			strings.Contains(out, long) || strings.ContainsRune(out, '\ufffd') {
			t.Errorf("%s: expected all attempts and visibly shortened UTF-8 fields", format)
		}
	}
	var doc struct{ Results []Result }
	if err := json.Unmarshal([]byte(render(t, []Result{result}, "json")), &doc); err != nil || !reflect.DeepEqual(doc.Results, []Result{result}) {
		t.Fatal("JSON must retain every byte and attempt", err)
	}
}

func TestReportEscapesInput(t *testing.T) {
	f := File{
		Tool:    "<script>alert(1)</script> | `name`",
		Version: "<img src=x />",
		Command: "</code><a href=\"#here\">x</a> & `run` | [click](file)\n## Heading\x1b[31m\u202e",
		Runs: []Run{
			{Scenario: "config-example", Answers: map[play.Question]play.Answer{play.QTLS13: play.No}},
			{Scenario: "config-example", Error: "</td><iframe>"},
		},
	}
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	read, err := Read(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	list := examples()
	list[0].Facts[1].Why = "A <b>reason</b> & evidence."
	r, err := Score(list, read)
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"html", "markdown", "text"} {
		out := render(t, []Result{r}, format)
		for _, s := range []string{"\x1b", "\u202e", "\n## Heading"} {
			if strings.Contains(out, s) {
				t.Errorf("%s left a control or line break %q", format, s)
			}
		}
		if format == "text" {
			continue
		}
		for _, s := range []string{"<script>", "<img", "</code><a", "<iframe>", "<b>reason"} {
			if strings.Contains(out, s) {
				t.Errorf("%s contains raw input %q", format, s)
			}
		}
		for _, s := range []string{"&lt;script&gt;", "&lt;img", "&lt;/code&gt;", "&lt;iframe&gt;", "&lt;b&gt;reason", "&amp;"} {
			if !strings.Contains(out, s) {
				t.Errorf("%s lost escaped data %q", format, s)
			}
		}
		if format == "markdown" {
			for _, s := range []string{"\\|", "\\`name\\`", "\\[click\\]"} {
				if !strings.Contains(out, s) {
					t.Errorf("Markdown lost %q", s)
				}
			}
		}
	}
}

// The template uses balanced tags and quoted attributes. Read the emitted
// markup to check every table, including the optional ones, without a browser.
func TestOfflineHTMLTables(t *testing.T) {
	html := render(t, sampleResults(t), "html")
	for _, s := range []string{"prefers-color-scheme: dark", "@media print", "overflow-x: auto", ":focus-visible", "width=device-width", "caption h2, caption p", "overflow-wrap: anywhere"} {
		if !strings.Contains(html, s) {
			t.Errorf("missing %q", s)
		}
	}
	for _, s := range []string{"@import", "url(", "<link", "<script", "<img", "gradient("} {
		if strings.Contains(html, s) {
			t.Errorf("unexpected %q", s)
		}
	}
	d := xml.NewDecoder(strings.NewReader(html))
	tables, regions, columns, rows, captions := 0, 0, 0, 0, 0
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		switch tag := tok.(type) {
		case xml.StartElement:
			attr := make(map[string]string)
			for _, a := range tag.Attr {
				attr[a.Name.Local] = a.Value
			}
			switch tag.Name.Local {
			case "div":
				if attr["role"] == "region" && attr["tabindex"] == "0" && attr["aria-label"] != "" && attr["class"] == "scroll" {
					regions++
				}
			case "table":
				tables++
				columns, rows, captions = 0, 0, 0
			case "caption":
				captions++
			case "th":
				switch attr["scope"] {
				case "row":
					rows++
				case "col":
					columns++
				default:
					t.Error("table heading without scope")
				}
			}
		case xml.EndElement:
			if tag.Name.Local == "table" && (columns == 0 || rows == 0 || captions != 1) {
				t.Errorf("table %d: %d column and %d row headings, %d captions", tables, columns, rows, captions)
			}
		}
	}
	if tables != 7 || regions != tables {
		t.Errorf("%d tables, %d focusable regions", tables, regions)
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestReportErrors(t *testing.T) {
	results := sampleResults(t)
	for _, format := range []string{"text", "markdown", "html", "json"} {
		if err := WriteReport(brokenWriter{}, results, format); !errors.Is(err, io.ErrClosedPipe) {
			t.Errorf("%s lost output error: %v", format, err)
		}
	}
	if err := WriteReport(io.Discard, nil, "text"); err == nil {
		t.Error("accepted no results")
	}
	if err := WriteReport(io.Discard, results, "pdf"); err == nil {
		t.Error("accepted unknown format")
	}
}
