// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
)

func (c cli) report(fs *flag.FlagSet, args []string) error {
	format := fs.String("format", "text", "text, markdown, json or html")
	path := fs.String("o", "", "write to a file instead of standard output")
	// FlagSet stops at a positional argument. Accept options between or
	// after files too, keeping everything after -- as literal file names.
	var files, literal []string
	if i := slices.Index(args, "--"); i >= 0 {
		literal, args = args[i+1:], args[:i]
	}
	for len(args) > 0 {
		if err := c.parse(fs, args, " answers.json... [--format text|markdown|json|html] [-o file]"); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		files = append(files, fs.Arg(0))
		args = fs.Args()[1:]
	}
	files = append(files, literal...)
	if len(files) == 0 {
		return usage("score needs at least one answers file")
	}
	switch *format {
	case "text", "markdown", "json", "html":
	default:
		return usage("unknown format %q", *format)
	}
	if c.score == nil {
		return fmt.Errorf("scoring is unavailable in this build, rebuild with make")
	}
	write := func(w io.Writer) error { return c.score(w, c.list, files, *format) }
	if *path == "" {
		return write(c.out)
	}
	dest, _ := os.Stat(*path)
	for _, input := range files {
		src, _ := os.Stat(input)
		if filepath.Clean(input) == filepath.Clean(*path) || (src != nil && dest != nil && os.SameFile(src, dest)) {
			return usage("the report would overwrite an answers file")
		}
	}
	return save(*path, write)
}

type verification struct {
	messages []string
	wrong    bool // at least one fact was contradicted, not only left open
	err      error
}

func (c cli) check(ctx context.Context, fs *flag.FlagSet, args []string) error {
	if err := c.parse(fs, args, "\nCheck up to 40 scenarios at a time in memory. Allow up to five minutes per scenario."); err != nil {
		return err
	}
	if len(c.list) == 0 {
		return fmt.Errorf("no scenarios to verify")
	}
	if c.verify == nil {
		return fmt.Errorf("verification is unavailable in this build, rebuild with make")
	}
	results, err := c.verify(ctx, c.list)
	if err != nil {
		return err
	}
	if len(results) != len(c.list) {
		return fmt.Errorf("received %d results for %d scenarios", len(results), len(c.list))
	}
	failed, open := 0, 0
	for i, item := range c.list {
		diffs, err := results[i].messages, results[i].err
		if err == nil && len(diffs) == 0 {
			fmt.Fprintf(c.out, "%s  ok (%d checked)\n", item.ID, len(item.Facts))
			continue
		}
		if err != nil || results[i].wrong {
			failed++
		} else {
			open++
		}
		if err != nil {
			fmt.Fprintf(c.errOut, "%s: %v\n", item.ID, err)
		}
		for _, diff := range diffs {
			fmt.Fprintf(c.out, "%s  %s\n", item.ID, diff)
		}
	}
	if open != 0 {
		fmt.Fprintf(c.out, "%d of %d scenarios have facts this checker cannot observe. Nothing contradicts them.\n", open, len(c.list))
	}
	if failed != 0 {
		return fmt.Errorf("%d of %d scenarios failed verification", failed, len(c.list))
	}
	return nil
}
