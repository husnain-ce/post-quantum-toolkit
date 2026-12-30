// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/adapters"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/answers"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

type processOutput struct {
	stdout, stderr []byte
	exitCode       int
}

// Match the adapter's combined stream limit and the score reader's file
// limit. The linked build checks these against the package constants.
const (
	outputLimit = 1 << 20
	fileLimit   = 4 << 20
)

var errFileLimit = errors.New("answers exceed 4 MiB, select fewer scenarios or repeats")
var errOutputLimit = errors.New("combined tool output exceeds 1 MiB")

type capture struct {
	buf    bytes.Buffer
	total  *atomic.Int64
	cancel context.CancelFunc
}

func (b *capture) Write(p []byte) (int, error) {
	if b.total.Add(int64(len(p))) > outputLimit {
		b.cancel()
		return 0, errOutputLimit
	}
	return b.buf.Write(p)
}

func execute(ctx context.Context, program string, args []string) (processOutput, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	report := ""
	if i := slices.Index(args, adapters.ReportFile); i >= 0 {
		dir, err := os.MkdirTemp("", "pqplay-*")
		if err != nil {
			return processOutput{}, err
		}
		defer os.RemoveAll(dir)
		report = filepath.Join(dir, "report")
		args = slices.Clone(args)
		args[i] = report
	}
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.WaitDelay = 2 * time.Second
	ownGroup(cmd)
	var total atomic.Int64
	stdout := capture{total: &total, cancel: cancel}
	stderr := capture{total: &total, cancel: cancel}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if total.Load() > outputLimit {
		return processOutput{}, errOutputLimit
	}
	if ctx.Err() != nil {
		return processOutput{}, ctx.Err()
	}
	// Some tools use a non-zero code to signal a finding. Only the
	// adapter knows which codes mean that its answers can be used.
	var exit *exec.ExitError
	if err != nil && (!errors.As(err, &exit) || !exit.Exited()) {
		return processOutput{}, err
	}
	out := processOutput{stdout.buf.Bytes(), stderr.buf.Bytes(), cmd.ProcessState.ExitCode()}
	if report == "" {
		return out, nil
	}
	out.stderr, err = readReport(report)
	return out, err
}

// readReport returns nothing for a tool that stopped before it wrote a report.
// Its exit code or the parser then tells what happened.
func readReport(path string) ([]byte, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, outputLimit+1))
	if len(data) > outputLimit {
		return nil, errOutputLimit
	}
	return data, err
}

func (c cli) toolVersion(ctx context.Context, tool adapters.Adapter, supplied string, timeout time.Duration) (string, error) {
	prog, args := tool.VersionCommand()
	if prog == "" {
		if v := strings.TrimSpace(supplied); v != "" {
			return v, nil
		}
		return "unknown", nil
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := c.exec(ctx, prog, args)
	if err != nil {
		return "unknown", err
	}
	v := versionText(out.stdout)
	if v == "" {
		v = versionText(out.stderr)
	}
	// A failed command can still positively identify an incompatible tool.
	if out.exitCode != 0 {
		return v, fmt.Errorf("exit status %d", out.exitCode)
	}
	if v == "" {
		return "unknown", errors.New("empty version output")
	}
	// JSON would silently replace invalid bytes. Keep the original for
	// CheckVersion even on failure, as with a non-zero exit above.
	if !utf8.ValidString(v) {
		return v, errors.New("version output is not valid UTF-8")
	}
	return v, nil
}

var (
	terminalStyle = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)
	versionLine   = regexp.MustCompile(`^(\S+ version \d|Using \S+ \d|(Open|Libre)SSL \d|# \S+ v\d|\d+\.\d+\.\d+)`)
)

// versionText keeps the lines that name the tool's version and the libraries
// it uses, or else the first line. People share answers files, and version
// banners can hold more: testssl.sh prints the computer's name and a path.
func versionText(out []byte) string {
	first := ""
	var named []string
	for line := range strings.Lines(terminalStyle.ReplaceAllString(string(out), "")) {
		line = strings.TrimSpace(line)
		if first == "" {
			first = line
		}
		if versionLine.MatchString(line) {
			named = append(named, line)
		}
	}
	if len(named) == 0 {
		return first
	}
	return strings.Join(named, "; ")
}

func (c cli) collect(ctx context.Context, selected []play.Scenario, tool adapters.Adapter, opts runOptions) error {
	lab, err := play.NewLab()
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "pqplay-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	ca := filepath.Join(dir, "ca.pem")
	if err := writeCA(ca, lab); err != nil {
		return err
	}

	f := answers.File{Tool: opts.name, Version: opts.version, Short: opts.short}
	// The file has one command field. Keep each different argument vector
	// once, in the order first used. Protocols can need different options.
	commands := [][]string{}
	seen := map[string]bool{}
	failed := 0
	size := len(opts.version) + len(f.Tool)
	for _, item := range selected {
		for range opts.repeat {
			if ctx.Err() != nil {
				break
			}
			r, command := c.attempt(ctx, lab, item, tool, ca, opts.timeout)
			// Stop a very long repeat loop before it consumes unbounded
			// memory. Check the exact encoded size below as well.
			record, err := json.Marshal(r)
			if err != nil {
				return err
			}
			size += len(record)
			key := fmt.Sprintf("%q", command)
			if command != nil && !seen[key] {
				seen[key] = true
				commands = append(commands, command)
				for _, arg := range command {
					size += len(arg)
				}
			}
			if size > fileLimit {
				return errFileLimit
			}
			if r.Error != "" {
				failed++
				fmt.Fprintf(c.errOut, "%s: %q\n", item.ID, r.Error)
			}
			f.Runs = append(f.Runs, r)
		}
	}
	if len(f.Runs) == 0 {
		return ctx.Err()
	}
	if err := saveAnswers(opts.path, f, commands); err != nil {
		return err
	}
	return c.summary(opts.path, len(f.Runs), failed, ctx.Err() != nil, opts.versionErr)
}

func saveAnswers(path string, f answers.File, commands [][]string) error {
	raw, err := json.Marshal(commands)
	if err != nil {
		return err
	}
	f.Command = string(raw)
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if len(data)+1 > fileLimit {
		return errFileLimit
	}
	return save(path, func(w io.Writer) error {
		_, err := w.Write(append(data, '\n'))
		return err
	})
}

func (c cli) attempt(ctx context.Context, lab *play.Lab, item play.Scenario, tool adapters.Adapter, ca string, timeout time.Duration) (answers.Run, []string) {
	r := answers.Run{Scenario: item.ID, Answers: map[play.Question]play.Answer{}}
	targets, stop, err := c.start(ctx, lab, []play.Scenario{item}, 0)
	if err != nil {
		r.Error = err.Error()
		return r, nil
	}
	defer stop()
	labTarget := targets[0]
	t := adapters.Target{Host: labTarget.Host, Port: labTarget.Port, MailPort: labTarget.MailPort,
		Protocol: item.Protocol, ID: item.ID}
	program, args, command := tool.Command(t, ca)
	if program == "" {
		r.Error = "adapter returned no command"
		return r, nil
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	out, err := c.exec(ctx, program, args)
	r.Millis = time.Since(start).Milliseconds()
	if err == nil {
		var parsed map[play.Question]play.Answer
		parsed, err = tool.Parse(t, out.stdout, out.stderr, out.exitCode)
		if err == nil && parsed != nil {
			r.Answers = parsed
		}
	}
	if err != nil {
		r.Error = err.Error()
	}
	return r, command
}
