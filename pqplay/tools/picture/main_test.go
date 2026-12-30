// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"os"
	"strings"
	"testing"
)

func TestPictureUsage(t *testing.T) {
	const command = "go run ./tools/picture < docs/result.json > docs/result.svg"
	readme, err := os.ReadFile("../../README.md")
	// The README writes to another name, so that a reader keeps the committed picture.
	if err != nil || !strings.Contains(string(readme), "go run ./tools/picture < docs/result.json > ") {
		t.Error("missing picture command in README")
	}
	// A nil reader makes any attempt to read from the terminal fail the test.
	var out bytes.Buffer
	if err := run(&out, nil, true); err == nil || !strings.Contains(err.Error(), command) || out.Len() != 0 {
		t.Fatal("expected usage without reading terminal input")
	}
	if err := run(&out, strings.NewReader(""), false); err == nil || !strings.Contains(err.Error(), command) {
		t.Fatal("expected usage for empty input")
	}
}

// The picture in the README is drawn from the report beside it, not by hand.
func TestPictureMatchesItsReport(t *testing.T) {
	report, err := os.ReadFile("../../docs/result.json")
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("../../docs/result.svg")
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if err := run(&got, bytes.NewReader(report), false); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), want) {
		t.Fatal("run: go run ./tools/picture < docs/result.json > docs/result.svg")
	}
}

func TestPictureVersionIsShortXMLText(t *testing.T) {
	var r result
	r.Version = "Test <&>\x00\x1b\u202e" + strings.Repeat("文", 5000)
	r.ByFamily = map[string]map[string]int{"config": {"right": 1}}
	r.Counts = r.ByFamily["config"]
	input, err := json.Marshal(map[string]any{"results": []result{r}})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := draw(&out, bytes.NewReader(input)); err != nil {
		t.Fatal(err)
	}
	var svg struct {
		Label string `xml:"aria-label,attr"`
	}
	if err := xml.Unmarshal(out.Bytes(), &svg); err != nil || !strings.HasPrefix(svg.Label, "Test <&>") ||
		strings.ContainsAny(svg.Label, "\x00\x1b\u202e") || !strings.Contains(svg.Label, "…") || len(svg.Label) > 256 {
		t.Errorf("invalid version in chart: %v, label length %d", err, len(svg.Label))
	}
}

func TestDrawRefuses(t *testing.T) {
	for _, bad := range []string{``, `{"results":[]}`, `{"results":[{"by_family":{"other":{"right":1}}}]}`} {
		if err := draw(&bytes.Buffer{}, strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
