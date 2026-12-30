// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// Keep a positive list of public fields. Embedding a target would also
// publish its scenario, including the answers, without --truth.
func writePorts(w io.Writer, targets []play.Target, truth bool) error {
	enc := json.NewEncoder(w)
	for _, t := range targets {
		row := struct {
			Address    string         `json:"address"`
			Port       int            `json:"port"`
			Protocol   play.Protocol  `json:"protocol"`
			ServerName string         `json:"server_name"`
			MailPort   int            `json:"mail_port,omitempty"`
			Scenario   *play.Scenario `json:"scenario,omitempty"`
		}{Address: "127.0.0.1", Port: t.Port, Protocol: t.Scenario.Protocol, ServerName: t.Host, MailPort: t.MailPort}
		if truth {
			row.Scenario = &t.Scenario
		}
		if err := enc.Encode(row); err != nil {
			return err
		}
	}
	return nil
}

// fewSkipped is how many names still help in one line. Above that the count is
// enough, and pqplay list gives the names.
const fewSkipped = 5

// Give each skipped ID exactly one reason, in the order filters apply.
// Keep groups and IDs in catalogue order even with a mixed family.
func (c cli) skipped(filtered, eligible, selected []play.Scenario) {
	if len(selected) == len(c.list) {
		return
	}
	reasons := map[string]string{}
	for _, item := range c.list {
		reasons[item.ID] = "outside selection"
	}
	for _, item := range filtered {
		reasons[item.ID] = "unsupported protocol"
	}
	for _, item := range eligible {
		reasons[item.ID] = "short selection"
	}
	for _, item := range selected {
		delete(reasons, item.ID)
	}
	var order []string
	groups := map[string][]string{}
	for _, item := range c.list {
		if why := reasons[item.ID]; why != "" {
			key := why + " (" + string(item.Protocol) + ")"
			if groups[key] == nil {
				order = append(order, key)
			}
			groups[key] = append(groups[key], item.ID)
		}
	}
	var line strings.Builder
	fmt.Fprintf(&line, "Skipped %d", len(reasons))
	if len(reasons) == 1 {
		line.WriteString(" scenario")
	} else {
		line.WriteString(" scenarios")
	}
	for _, key := range order {
		fmt.Fprintf(&line, ". %d %s", len(groups[key]), key)
		if len(groups[key]) <= fewSkipped {
			fmt.Fprintf(&line, " [%s]", strings.Join(groups[key], ", "))
		}
	}
	fmt.Fprintln(c.errOut, line.String())
}

var simplePath = regexp.MustCompile(`^[A-Za-z0-9_./+-]+$`)

// A shell may treat even a quoted dollar sign in a file name as code
// inside double quotes. Use single quotes for the suggested command.
func shellPath(path string) string {
	if simplePath.MatchString(path) {
		return path
	}
	if strings.IndexFunc(path, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		// A shell with ANSI C quoting can keep a newline on one line.
		q := strconv.Quote(path)
		return "$'" + strings.ReplaceAll(q[1:len(q)-1], "'", "\\'") + "'"
	}
	return "'" + strings.ReplaceAll(path, "'", "'\\''") + "'"
}

// A local build need not be on PATH.
func (c cli) program() string {
	if c.invokedAs == "" {
		return "pqplay"
	}
	return shellPath(c.invokedAs)
}

func (c cli) scoreCommand(path string) string {
	cmd := c.program() + " score "
	if strings.HasPrefix(path, "-") {
		cmd += "-- "
	}
	return cmd + shellPath(path)
}

func (c cli) summary(path string, total, failed int, interrupted bool, versionErr error) error {
	message := "answers"
	if interrupted {
		message = "interrupted, partial answers"
	} else if versionErr != nil {
		message = fmt.Sprintf("version command failed (%q), answers", versionErr)
	}
	noun := "runs"
	if total == 1 {
		noun = "run"
	}
	line := fmt.Sprintf("%d of %d %s failed, %s saved to %q. Run %s", failed, total, noun, message, path, c.scoreCommand(path))
	if interrupted || failed > 0 || versionErr != nil {
		return errors.New(line)
	}
	_, err := fmt.Fprintln(c.errOut, line)
	return err
}
