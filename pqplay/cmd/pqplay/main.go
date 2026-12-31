// SPDX-License-Identifier: Apache-2.0 OR MIT

// Command pqplay runs a local playground for checking scanners.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/adapters"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios"
)

// The other packages own the tool formats, verdicts and observations.
// Keep their concrete APIs in wire.go.
type services struct {
	adapter func(name string, argv []string) (adapters.Adapter, error)
	score   func(io.Writer, []play.Scenario, []string, string) error
	verify  func(context.Context, []play.Scenario) ([]verification, error)
}

var linked services

type cli struct {
	services
	invokedAs   string
	list        []play.Scenario
	out, errOut io.Writer
	start       func(context.Context, *play.Lab, []play.Scenario, int) ([]play.Target, func(), error)
	exec        func(context.Context, string, []string) (processOutput, error)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	c := cli{services: linked, invokedAs: os.Args[0], list: scenarios.All(), out: os.Stdout, errOut: os.Stderr, start: listen, exec: execute}
	code := c.run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

func listen(ctx context.Context, lab *play.Lab, list []play.Scenario, base int) ([]play.Target, func(), error) {
	r, err := play.Start(ctx, lab, list, base)
	if err != nil {
		return nil, nil, err
	}
	return r.Targets, r.Stop, nil
}

// version is the release line of the toolkit.
const version = "0.1.0"

const helpText = `Usage: pqplay <command> [options]

  list        List scenarios, or print their full descriptions as JSON
  show        Explain one scenario and its answers
  questions   Print the questions and the protocols they apply to
  up          Keep the selected servers on 127.0.0.1 until Ctrl-C
  run         Run a tool against fresh local servers and save its answers
  score       Compare one or more answers files with the stated facts
  verify      Check every scenario with an independent client in memory

Families: %s
Use pqplay <command> --help for options and pqplay --version for the version.
Exit codes: 0 done, 1 tool or check failed, 2 wrong use.
`

type usageError struct{ error }

func usage(format string, args ...any) error {
	return usageError{fmt.Errorf(format, args...)}
}

func (c cli) run(ctx context.Context, args []string) int {
	err := c.dispatch(ctx, args)
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return 0
	}
	fmt.Fprintln(c.errOut, "pqplay:", err)
	var bad usageError
	if errors.As(err, &bad) {
		fmt.Fprintf(c.errOut, "See %s --help.\n", c.program())
		return 2
	}
	return 1
}

func (c cli) dispatch(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usage("a command is required")
	}
	name, args := args[0], args[1:]
	switch name {
	case "--version":
		if len(args) != 0 {
			return usage("--version takes nothing else")
		}
		_, err := fmt.Fprintln(c.out, version)
		return err
	case "-h", "--help", "help":
		if name == "help" && len(args) == 1 && args[0] != "help" {
			return c.dispatch(ctx, []string{args[0], "--help"})
		}
		if len(args) != 0 {
			return usage("expected pqplay help [command]")
		}
		_, err := fmt.Fprintf(c.out, helpText, familyNames())
		return err
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	switch name {
	case "list", "show", "questions":
		return c.describe(fs, args)
	case "up":
		return c.up(ctx, fs, args)
	case "run":
		return c.runTool(ctx, fs, args)
	case "score":
		return c.report(fs, args)
	case "verify":
		return c.check(ctx, fs, args)
	default:
		return usage("unknown command %q", name)
	}
}

func (c cli) parse(fs *flag.FlagSet, args []string, synopsis string) error {
	fs.Usage = func() {}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(c.out, "Usage: pqplay %s%s\n", fs.Name(), synopsis)
			fs.SetOutput(c.out)
			fs.PrintDefaults()
			return err
		}
		return usage("%s: %v", fs.Name(), err)
	}
	if fs.NArg() > 0 && fs.Name() != "show" && fs.Name() != "score" {
		return usage("%s: unexpected argument %q", fs.Name(), fs.Arg(0))
	}
	// An empty filter supplied by a script must never mean "select all".
	var empty error
	fs.Visit(func(f *flag.Flag) {
		if f.Value.String() == "" {
			empty = usage("%s: empty value for -%s", fs.Name(), f.Name)
		}
	})
	return empty
}

// Replace the destination only once all bytes have been written. This also
// keeps an existing report intact if reading or scoring a later file fails.
func save(path string, write func(io.Writer) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".pqplay-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = write(f)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
