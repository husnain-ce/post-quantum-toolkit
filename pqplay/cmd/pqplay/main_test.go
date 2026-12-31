// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/adapters"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func catalogue() []play.Scenario {
	return []play.Scenario{
		{Number: 110, ID: "config-example", Family: "config", Protocol: play.TLS, Title: "Hidden title", Teaches: "A lesson.",
			Facts: []play.Fact{{Question: play.QTLS13, Answer: play.Yes, Why: "A reason."}},
			New: func(*play.Lab) (play.Handler, error) {
				return play.HandlerFunc(func(c net.Conn) { io.WriteString(c, "in memory") }), nil
			}},
		{Number: 410, ID: "mail-example", Family: "mail", Protocol: play.SMTP, Title: "Second title", Teaches: "Another lesson.",
			Facts: []play.Fact{{Question: play.QStartTLS, Answer: play.No, Why: "Another reason."}},
			New: func(*play.Lab) (play.Handler, error) {
				return play.HandlerFunc(func(c net.Conn) { io.WriteString(c, "mail") }), nil
			}},
	}
}

func invoke(t *testing.T, ctx context.Context, c cli, want int, args ...string) (string, string) {
	t.Helper()
	var out, diag bytes.Buffer
	c.out, c.errOut = &out, &diag
	if got := c.run(ctx, args); got != want || (want != 0 && diag.Len() == 0) {
		t.Fatalf("%q: exit %d, want %d, output %q, diagnostic %q", args, got, want, out.String(), diag.String())
	}
	return out.String(), diag.String()
}

func contains(t *testing.T, s string, texts ...string) {
	t.Helper()
	for _, part := range texts {
		if !strings.Contains(s, part) {
			t.Errorf("missing %q in %q", part, s)
		}
	}
}

func TestUsage(t *testing.T) {
	c := cli{list: catalogue()}
	for _, name := range []string{"list", "show", "questions", "run", "up", "verify", "score"} {
		out, _ := invoke(t, t.Context(), c, 0, name, "--help")
		contains(t, out, "Usage: pqplay "+name)
		other, _ := invoke(t, t.Context(), c, 0, "help", name)
		if other != out {
			t.Errorf("help for %s differs", name)
		}
	}
	out, _ := invoke(t, t.Context(), c, 0, "--help")
	contains(t, out, "Exit codes", "questions", "verify")
	if out, _ := invoke(t, t.Context(), c, 0, "--version"); out != version+"\n" {
		t.Errorf("version is %q", out)
	}
	c.adapter = func(string, []string) (adapters.Adapter, error) { return nil, errors.New("unknown tool") }
	for _, argv := range [][]string{
		nil, {"wat"}, {"--version", "extra"}, {"list", "--family", "other"}, {"show"}, {"show", "bad"}, {"show", "a", "b"},
		{"list", "extra"}, {"list", "--wat"}, {"questions", "extra"}, {"verify", "extra"},
		{"up", "--family", "config", "--only", "config-example"}, {"up", "--only", "bad"},
		{"up", "--only", ""}, {"up", "--family="}, {"list", "--family", ""},
		{"up", "--only", "config-example,config-example"}, {"up", "--base", "-1"}, {"up", "--base", "65500"},
		{"run"}, {"run", "--tool", "fake"}, {"run", "-o", "a"}, {"run", "-o", "a", "--tool", "bad"},
		{"run", "-o", "a", "--tool", "fake", "--", "program"}, {"run", "--tool", "generic", "-o", "a"},
		{"run", "--tool", "fake", "-o", "a", "--repeat", "0"}, {"run", "--tool", "fake", "-o", "a", "--repeat", "999999999"}, {"run", "--tool", "fake", "-o", "a", "--timeout", "0s"},
		{"score"}, {"score", "a", "--format", "csv"}, {"score", "--format", "text"}, {"score", "a", "-o"},
	} {
		invoke(t, t.Context(), c, 2, argv...)
	}
}

func TestOnlyList(t *testing.T) {
	items, err := (selection{only: "mail-example,config-example"}).choose(catalogue())
	if err != nil || len(items) != 2 || items[0].ID != "config-example" || items[1].ID != "mail-example" {
		t.Fatal("expected both scenarios in catalogue order", items, err)
	}
}

func TestDescriptions(t *testing.T) {
	c := cli{list: catalogue()}
	out, _ := invoke(t, t.Context(), c, 0, "list")
	contains(t, out, "110", "config-example", "tls", "Second title")
	out, _ = invoke(t, t.Context(), c, 0, "list", "--family", "mail", "--json")
	var items []play.Scenario
	if err := json.Unmarshal([]byte(out), &items); err != nil || len(items) != 1 || items[0].ID != "mail-example" || !slices.Equal(items[0].Facts, c.list[1].Facts) || items[0].Teaches != c.list[1].Teaches {
		t.Fatal(out, err)
	}
	out, _ = invoke(t, t.Context(), c, 0, "show", "config-example")
	contains(t, out, "Hidden title", "A lesson.", "tls.1.3", "Does it accept TLS 1.3?", "yes", "A reason.")
	out, _ = invoke(t, t.Context(), c, 0, "questions")
	for _, q := range play.Questions {
		contains(t, out, string(q.ID), q.Text, fmt.Sprint(q.Protocols))
	}
}

func checkCA(t *testing.T, path string, lab *play.Lab) {
	t.Helper()
	data, err := os.ReadFile(path)
	block, rest := pem.Decode(data)
	if err != nil || block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 || !bytes.Equal(data, lab.CAPEM()) {
		t.Fatalf("expected just the lab authority certificate: %v", err)
	}
}

func TestUp(t *testing.T) {
	for _, truth := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		stopped := false
		var lab *play.Lab
		c := cli{list: catalogue()}
		c.start = func(_ context.Context, l *play.Lab, items []play.Scenario, base int) ([]play.Target, func(), error) {
			if base != 20000 || len(items) != 1 || items[0].ID != "config-example" {
				t.Fatalf("base %d, selected %v", base, items)
			}
			lab = l
			cancel()
			return []play.Target{{Scenario: items[0], Port: base + 110, Host: play.Host}}, func() { stopped = true }, nil
		}
		path := filepath.Join(t.TempDir(), "public.pem")
		argv := []string{"up", "--ca", path, "--only", "config-example"}
		if truth {
			argv = append(argv, "--truth")
		}
		out, diag := invoke(t, ctx, c, 0, argv...)
		checkCA(t, path, lab)
		if !stopped {
			t.Fatal("did not stop")
		}
		contains(t, out, "127.0.0.1", "localhost", "20110", "tls")
		contains(t, diag, "Ctrl-C")
		for _, word := range []string{"config-example", "tls.1.3", "Hidden title", "A lesson.", "A reason.", "yes"} {
			if strings.Contains(out+diag, word) != truth {
				t.Errorf("truth=%v, %q in %q", truth, word, out+diag)
			}
		}
	}
}

func TestUpStopsOnCAFailure(t *testing.T) {
	c := cli{list: catalogue()}
	stopped := false
	c.start = func(_ context.Context, _ *play.Lab, items []play.Scenario, base int) ([]play.Target, func(), error) {
		if base != 0 || len(items) != 1 || items[0].Family != "mail" {
			t.Fatal(base, items)
		}
		return nil, func() { stopped = true }, nil
	}
	invoke(t, t.Context(), c, 1, "up", "--family", "mail", "--base", "0", "--ca", t.TempDir())
	if !stopped {
		t.Fatal("server remains after failure")
	}
}

func TestScore(t *testing.T) {
	c := cli{list: catalogue()}
	expected := "text"
	c.score = func(w io.Writer, list []play.Scenario, files []string, format string) error {
		if format != expected || len(list) != 2 || !slices.Equal(files, []string{"a b", "c", "-d"}) {
			t.Fatalf("%q, %d, %s", files, len(list), format)
		}
		_, err := io.WriteString(w, "report "+format)
		return err
	}
	out, _ := invoke(t, t.Context(), c, 0, "score", "a b", "c", "--", "-d")
	contains(t, out, "report text")
	path := filepath.Join(t.TempDir(), "report")
	for _, format := range []string{"text", "markdown", "html", "json"} {
		expected = format
		out, _ := invoke(t, t.Context(), c, 0, "score", "a b", "c", "--format", format, "-o", path, "--", "-d")
		b, err := os.ReadFile(path)
		if err != nil || string(b) != "report "+format || out != "" {
			t.Fatal(string(b), err, out)
		}
	}
	c.score = func(w io.Writer, _ []play.Scenario, _ []string, _ string) error {
		io.WriteString(w, "incomplete")
		return errors.New("bad file")
	}
	invoke(t, t.Context(), c, 2, "score", path, "-o", path)
	_, diag := invoke(t, t.Context(), c, 1, "score", "--format=json", "input", "-o", path)
	contains(t, diag, "bad file")
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "report json" {
		t.Fatal("lost previous file", err)
	}
}

func TestVerifyCatalogue(t *testing.T) {
	for _, code := range []int{0, 1} {
		c := cli{list: catalogue()}
		c.verify = func(ctx context.Context, list []play.Scenario) ([]verification, error) {
			if len(list) != 2 || list[0].ID != "config-example" || list[1].ID != "mail-example" {
				t.Fatal("expected both scenarios in catalogue order")
			}
			r := make([]verification, len(list))
			if code != 0 {
				r[0].messages, r[0].wrong = []string{"disagreement"}, true
				r[1].err = errors.New("observation failed")
			}
			return r, ctx.Err()
		}
		out, diag := invoke(t, t.Context(), c, code, "verify")
		if code == 1 {
			contains(t, diag, "observation failed", "2 of 2")
			contains(t, out, "config-example", "disagreement")
		} else {
			contains(t, out, "config-example", "mail-example", "ok")
			if strings.Index(out, "config-example") > strings.Index(out, "mail-example") {
				t.Fatal("results out of order", out)
			}
		}
	}
}

func TestNoEmptySuccess(t *testing.T) {
	invoke(t, t.Context(), cli{}, 1, "up")
	invoke(t, t.Context(), cli{}, 1, "verify")
	out, _ := invoke(t, t.Context(), cli{}, 0, "list", "--json")
	if out != "[]\n" {
		t.Fatal(out)
	}
}

// A fact the checker could not observe is reported, but is no failure.
func TestVerifyOpenFacts(t *testing.T) {
	c := cli{list: catalogue()}
	c.verify = func(_ context.Context, list []play.Scenario) ([]verification, error) {
		r := make([]verification, len(list))
		r[0].messages = []string{"no exchange to try"}
		return r, nil
	}
	out, _ := invoke(t, t.Context(), c, 0, "verify")
	contains(t, out, "no exchange to try", "1 of 2 scenarios have facts this checker cannot observe")
}
