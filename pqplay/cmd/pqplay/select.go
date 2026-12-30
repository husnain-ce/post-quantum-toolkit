// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"context"
	"flag"
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/adapters"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/answers"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

type runOptions struct {
	name, version, path string
	short               *answers.ShortScope
	versionErr          error
	repeat              int
	timeout             time.Duration
}

func (c cli) runTool(ctx context.Context, fs *flag.FlagSet, args []string) error {
	var opts runOptions
	var filter selection
	filter.flags(fs)
	name := fs.String("tool", "", "adapter name, or generic for a program after --")
	fs.StringVar(&opts.version, "tool-version", "", "version to record for a generic program (default unknown)")
	fs.IntVar(&opts.repeat, "repeat", 1, "runs per scenario")
	fs.DurationVar(&opts.timeout, "timeout", 5*time.Minute, "time limit per tool invocation")
	fs.StringVar(&opts.path, "o", "", "file for the answers (required)")
	var argv []string
	sep := slices.Index(args, "--")
	if sep >= 0 {
		argv, args = args[sep+1:], args[:sep]
	}
	if err := c.parse(fs, args, " --tool name [--repeat n] [--timeout d] [--only id,... | [--family f] [--protocol p] [--short]] -o answers.json\n       pqplay run --tool generic -o answers.json -- program {host} {port} {ca} {scenario} {protocol} {mailport}"); err != nil {
		return err
	}
	if *name == "" || opts.path == "" || opts.repeat < 1 || opts.timeout <= 0 {
		return usage("run needs --tool and -o, with a positive --repeat and --timeout")
	}
	if *name == "generic" && (len(argv) == 0 || argv[0] == "") {
		return usage("generic needs a program and its arguments after --")
	}
	if *name != "generic" && (sep >= 0 || opts.version != "") {
		return usage("only --tool generic takes --tool-version or a command after --")
	}
	items, err := filter.choose(c.list)
	if err != nil {
		return err
	}
	if c.adapter == nil {
		return fmt.Errorf("adapters are unavailable in this build, rebuild with make")
	}
	tool, err := c.adapter(*name, argv)
	if err != nil {
		return usage("%v", err)
	}
	protocols := tool.Protocols()
	var selected []play.Scenario
	for _, item := range items {
		if slices.Contains(protocols, item.Protocol) {
			selected = append(selected, item)
		} else if filter.only != "" {
			return usage("%s cannot run %s (%s)", *name, item.ID, item.Protocol)
		}
	}
	eligible := selected
	if len(selected) == 0 {
		c.skipped(items, eligible, selected)
		return fmt.Errorf("no matching scenarios for %s", *name)
	}
	var note string
	if filter.short {
		opts.short = &answers.ShortScope{Family: filter.family}
		for _, s := range selected {
			if !slices.Contains(opts.short.Protocols, s.Protocol) {
				opts.short.Protocols = append(opts.short.Protocols, s.Protocol)
			}
		}
		plan, err := play.Short(selected)
		if err != nil {
			return err
		}
		if len(plan.Scenarios) == 0 {
			return fmt.Errorf("no facts to cover")
		}
		note = plan.Summary()
		selected = plan.Scenarios
	}
	if opts.repeat > answers.MaxRuns/len(selected) {
		return usage("%d scenarios repeated %d times is more than the %d runs an answers file can hold",
			len(selected), opts.repeat, answers.MaxRuns)
	}
	opts.name = tool.Name()
	if len(argv) > 0 {
		opts.name = filepath.Base(argv[0])
	}
	opts.version, opts.versionErr = c.toolVersion(ctx, tool, opts.version, opts.timeout)
	if err := adapters.CheckVersion(tool, opts.version); err != nil {
		return err
	}
	if opts.versionErr != nil {
		opts.version = "unknown"
	}
	if note != "" {
		fmt.Fprintln(c.errOut, note)
	}
	c.skipped(items, eligible, selected)
	if runtime.GOOS == "windows" {
		fmt.Fprintln(c.errOut, "On Windows a timeout stops only the tool itself.")
	}
	return c.collect(ctx, selected, tool, opts)
}
