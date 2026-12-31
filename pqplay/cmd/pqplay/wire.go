// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/adapters"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/answers"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/verify"
)

// The command reaches the other packages only here, so that its own tests
// can replace them.
func init() {
	linked = services{adapter: lookup, score: scoreFiles, verify: compare}
}

func lookup(name string, argv []string) (adapters.Adapter, error) {
	if name == "generic" {
		return adapters.NewGeneric(argv)
	}
	if a, ok := adapters.ByName(name); ok {
		return a, nil
	}
	var names []string
	for _, a := range adapters.All() {
		names = append(names, a.Name())
	}
	return nil, fmt.Errorf("unknown tool %q (choose from %s)", name, strings.Join(names, ", "))
}

func scoreFiles(w io.Writer, list []play.Scenario, paths []string, format string) error {
	results := make([]answers.Result, 0, len(paths))
	for _, path := range paths {
		f, err := answers.ReadFile(path)
		if err != nil {
			return err
		}
		r, err := answers.Score(list, f)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		results = append(results, r)
	}
	return answers.WriteReport(w, results, format)
}

func compare(ctx context.Context, list []play.Scenario) ([]verification, error) {
	results, err := verify.CheckAll(ctx, list)
	if err != nil {
		return nil, err
	}
	out := make([]verification, len(results))
	for i, r := range results {
		out[i].err = r.Err
		for _, d := range r.Differences {
			out[i].wrong = out[i].wrong || d.Kind == verify.Contradiction
			out[i].messages = append(out[i].messages, fmt.Sprintf("%s  %s: expected %s, observed %s. %s Evidence: %s",
				d.Question, d.Kind, d.Want, d.Got, d.Why, strings.Join(d.Trace, " / ")))
		}
	}
	return out, nil
}
