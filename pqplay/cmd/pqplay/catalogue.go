// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// familyNames lists the families as the help shows them.
func familyNames() string {
	var names []string
	for _, f := range play.Families {
		names = append(names, f.Name)
	}
	return strings.Join(names, ", ")
}

type selection struct {
	family, only, protocol string
	short                  bool
}

func (s *selection) flags(fs *flag.FlagSet) {
	fs.StringVar(&s.family, "family", "", "select a family ("+familyNames()+")")
	if fs.Name() == "list" || fs.Name() == "run" {
		fs.BoolVar(&s.short, "short", false, "find a minimum cover of all answers per selected protocol")
		fs.StringVar(&s.protocol, "protocol", "", "select a protocol (tls, smtp, ssh, dns)")
	}
	if fs.Name() != "list" {
		fs.StringVar(&s.only, "only", "", "select comma-separated scenario ids")
	}
}

func (s selection) choose(list []play.Scenario) ([]play.Scenario, error) {
	if s.only != "" && (s.short || s.protocol != "") {
		return nil, usage("--only cannot be combined with --short or --protocol")
	}
	if s.protocol != "" && !slices.ContainsFunc(list, func(item play.Scenario) bool { return string(item.Protocol) == s.protocol }) {
		return nil, usage("unknown protocol %q", s.protocol)
	}
	if s.family != "" && s.only != "" {
		return nil, usage("choose either --family or --only")
	}
	if s.family != "" && !slices.ContainsFunc(play.Families, func(f play.Family) bool { return f.Name == s.family }) {
		return nil, usage("unknown family %q", s.family)
	}
	want := make(map[string]bool)
	if s.only != "" {
		for id := range strings.SplitSeq(s.only, ",") {
			if id == "" || want[id] {
				return nil, usage("empty or repeated id in --only %q", s.only)
			}
			want[id] = true
		}
	}
	selected := []play.Scenario{}
	for _, item := range list {
		if (s.protocol == "" || string(item.Protocol) == s.protocol) && (s.family == "" || item.Family == s.family) && (s.only == "" || want[item.ID]) {
			selected = append(selected, item)
			delete(want, item.ID)
		}
	}
	for id := range want {
		return nil, usage("unknown scenario %q", id)
	}
	return selected, nil
}

func (c cli) describe(fs *flag.FlagSet, args []string) error {
	table := tabwriter.NewWriter(c.out, 0, 4, 2, ' ', 0)
	switch fs.Name() {
	case "questions":
		if err := c.parse(fs, args, ""); err != nil {
			return err
		}
		// How often each answer is the truth. A question without a yes or
		// without a no does not test a tool that always says the other.
		facts := map[play.Question]map[play.Answer]int{}
		for _, item := range c.list {
			for _, f := range item.Facts {
				if facts[f.Question] == nil {
					facts[f.Question] = map[play.Answer]int{}
				}
				facts[f.Question][f.Answer]++
			}
		}
		fmt.Fprintln(table, "ID\tPROTOCOLS\tYES\tNO\tUNKNOWN\tQUESTION")
		for _, q := range play.Questions {
			n := facts[q.ID]
			fmt.Fprintf(table, "%s\t%v\t%d\t%d\t%d\t%s\n", q.ID, q.Protocols, n[play.Yes], n[play.No], n[play.Unknown], q.Text)
		}
	case "show":
		if err := c.parse(fs, args, " <id>"); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return usage("show needs one scenario id")
		}
		for _, item := range c.list {
			if item.ID == fs.Arg(0) {
				return explain(c.out, item)
			}
		}
		return usage("unknown scenario %q", fs.Arg(0))
	case "list":
		var filter selection
		filter.flags(fs)
		question := fs.String("question", "", "show the truth for one question id from pqplay questions")
		asJSON := fs.Bool("json", false, "include the facts, reasons and lessons in JSON")
		if err := c.parse(fs, args, " [--family f] [--protocol p] [--question id] [--short] [--json]"); err != nil {
			return err
		}
		items, err := filter.choose(c.list)
		if err != nil {
			return err
		}
		var rows map[string]questionRow
		if *question != "" {
			items, rows, err = selectQuestion(items, play.Question(*question))
			if err != nil {
				return err
			}
		}
		if filter.short {
			plan, err := play.Short(items)
			if err != nil {
				return err
			}
			w := c.out
			if *asJSON {
				w = c.errOut
			}
			if _, err := fmt.Fprintln(w, plan.Summary()); err != nil {
				return err
			}
			items = plan.Scenarios
		}
		if rows != nil {
			if *asJSON {
				result := make([]questionRow, len(items))
				for i, item := range items {
					result[i] = rows[item.ID]
				}
				return json.NewEncoder(c.out).Encode(result)
			}
			fmt.Fprintln(table, "NUMBER\tFAMILY\tID\tPROTOCOL\tTRUTH\tTITLE")
			for _, item := range items {
				fmt.Fprintf(table, "%d\t%s\t%s\t%s\t%s\t%s\n", item.Number, item.Family, item.ID, item.Protocol, rows[item.ID].Truth, item.Title)
			}
			return table.Flush()
		}
		if *asJSON {
			return json.NewEncoder(c.out).Encode(items)
		}
		fmt.Fprintln(table, "NUMBER\tFAMILY\tID\tPROTOCOL\tTITLE")
		for _, item := range items {
			fmt.Fprintf(table, "%d\t%s\t%s\t%s\t%s\n", item.Number, item.Family, item.ID, item.Protocol, item.Title)
		}
	}
	return table.Flush()
}

func explain(out io.Writer, item play.Scenario) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%s  %s  (%s, %s, %d)\n%s\n", item.ID, item.Title, item.Family, item.Protocol, item.Number, item.Teaches)
	if item.Protocol == play.DNS {
		fmt.Fprintf(&b, "Ask this server about %s, over UDP and TCP.\n", play.DNSName)
	}
	for _, f := range item.Facts {
		q, _ := play.Lookup(f.Question)
		fmt.Fprintf(&b, "\n%s  %s\n  %s. %s\n", f.Question, q.Text, f.Answer, f.Why)
	}
	_, err := io.WriteString(out, b.String())
	return err
}

func (c cli) up(ctx context.Context, fs *flag.FlagSet, args []string) error {
	var filter selection
	filter.flags(fs)
	base := fs.Int("base", 20000, "add each scenario number to this port (0 picks free ports)")
	ca := fs.String("ca", "", "save the public test authority certificate in this file")
	asJSON := fs.Bool("json", false, "print one JSON object per server")
	truth := fs.Bool("truth", false, "show the ids, facts and lessons as well as the ports")
	if err := c.parse(fs, args, " [--family f | --only id,...] [--base 20000] [--ca file] [--truth] [--json]"); err != nil {
		return err
	}
	items, err := filter.choose(c.list)
	if err != nil {
		return err
	}
	if *base < 0 || *base > 65535 {
		return usage("--base must be between 0 and 65535")
	}
	for _, item := range items {
		if *base > 65535-item.Number {
			return usage("--base plus scenario number %d exceeds 65535", item.Number)
		}
	}
	if len(items) == 0 {
		return fmt.Errorf("no scenarios to start")
	}
	lab, err := play.NewLab()
	if err != nil {
		return err
	}
	targets, stop, err := c.start(ctx, lab, items, *base)
	if err != nil {
		return err
	}
	defer stop()
	if *ca != "" {
		if err := writeCA(*ca, lab); err != nil {
			return err
		}
	}
	if *asJSON {
		err = writePorts(c.out, targets, *truth)
	} else {
		err = writePortTable(c.out, targets, *truth)
	}
	if err != nil {
		return err
	}
	fmt.Fprintln(c.errOut, "Press Ctrl-C to stop.")
	<-ctx.Done()
	return nil
}

func writePortTable(out io.Writer, targets []play.Target, truth bool) error {
	// Even an id or title can give away the answer.
	// DNS scenarios need a column of their own for the mail host.
	mail := slices.ContainsFunc(targets, func(t play.Target) bool { return t.MailPort != 0 })
	table := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprint(table, "ADDRESS\tPORT\tPROTOCOL\tSERVER NAME")
	if mail {
		fmt.Fprint(table, "\tMAIL PORT")
	}
	fmt.Fprintln(table)
	for _, t := range targets {
		fmt.Fprintf(table, "127.0.0.1\t%d\t%s\t%s", t.Port, t.Scenario.Protocol, t.Host)
		if mail && t.MailPort != 0 {
			fmt.Fprintf(table, "\t%d", t.MailPort)
		} else if mail {
			fmt.Fprint(table, "\t-")
		}
		fmt.Fprintln(table)
	}
	if err := table.Flush(); err != nil {
		return err
	}
	if truth {
		for _, t := range targets {
			fmt.Fprintf(out, "\nPort %d\n", t.Port)
			if err := explain(out, t.Scenario); err != nil {
				return err
			}
		}
	}
	return nil
}

func writeCA(path string, lab *play.Lab) error {
	err := save(path, func(w io.Writer) error {
		_, err := w.Write(lab.CAPEM())
		return err
	})
	if err != nil {
		return err
	}
	// A certificate is public, and the tool may run as somebody else.
	return os.Chmod(path, 0o644)
}
