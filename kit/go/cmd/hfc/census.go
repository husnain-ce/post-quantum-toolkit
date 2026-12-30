// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/census"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/planner"
)

const censusHelp = `hfc census DIR... [--json]
Use a stable folder tree. The census reads headers twice and skips symbolic links.
Find your ID in the key table. Text uses labels, JSON keeps full IDs.
Look for a recipient in exposed_by to see which files a leak could expose.
Look for it in lost_if to see which files have no other listed recipient.
Files and keys with the same group are connected through recipients or signers.
Skipped entries make the report incomplete and give exit code 1.
The limits are 128 directory levels and 1048576 distinct keys and policy versions combined.
`

const planHelp = `hfc plan DIR... --retire KEYID|SUITE... --per-night SIZE [--goal exposure|nights] [--json]
Give full 64-digit hex key IDs or suite names. Labels such as K1 are for reading only.
You can repeat --retire. The plan changes no files.
SIZE is a positive byte count, optionally followed by KB, MB, GB, TB,
KiB, MiB, GiB or TiB. The budget counts whole encrypted files on disk.
--goal exposure (default) aims for the highest value each night.
--goal nights aims for the fewest nights, then moves high value batches first.
The lower bound and shortest proof cover only files that fit the budget.
Skipped entries make the report incomplete and give exit code 1.
The limits are 128 directory levels and 1048576 matching files.
`

func censusCommand(args []string, stdout, _ io.Writer) error {
	if helpOnly(args) {
		_, err := io.WriteString(stdout, censusHelp)
		return err
	}
	o, err := parseInventory(args, false)
	if err != nil {
		return err
	}
	return census.Report(stdout, o.dirs, o.json)
}

func planCommand(args []string, stdout, _ io.Writer) error {
	if helpOnly(args) {
		_, err := io.WriteString(stdout, planHelp)
		return err
	}
	o, err := parseInventory(args, true)
	if err != nil {
		return err
	}
	p := planner.New(o.budget, o.retire, time.Now().Unix())
	out := bufio.NewWriter(stdout)
	skipped, err := census.Scan(out, o.dirs, o.json, p.Add)
	if err != nil {
		return err
	}
	plan := p.Schedule(o.goal)
	if skipped > 0 {
		plan.Shortest = false
		plan.Search = ""
		if !o.json {
			fmt.Fprintln(out, "Plan incomplete. Resolve the skipped entries before retiring keys.")
		}
	}
	if err := writePlan(out, plan, o.json); err != nil {
		return err
	}
	if err := out.Flush(); err != nil {
		return err
	}
	return skipped.Err()
}

func helpOnly(args []string) bool {
	return len(args) == 1 && (args[0] == "--help" || args[0] == "-h")
}

type inventoryOptions struct {
	dirs   []string
	json   bool
	budget int64
	retire []string
	goal   planner.Goal
}

// These two commands take directories before the flags. The standard flag
// parser stops at the first directory and accepts only one value per flag.
func parseInventory(args []string, plan bool) (inventoryOptions, error) {
	var o inventoryOptions
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		switch {
		case arg == "--":
			o.dirs = append(o.dirs, args...)
			args = nil
		case arg == "--json":
			o.json = true
		case !strings.HasPrefix(arg, "-"):
			o.dirs = append(o.dirs, arg)
		case plan && arg == "--goal":
			if len(args) == 0 || o.goal != "" {
				return o, wrongUse("Give --goal once with exposure or nights.")
			}
			o.goal = planner.Goal(args[0])
			if o.goal != planner.Exposure && o.goal != planner.FewestNights {
				return o, wrongUse("Choose exposure or nights after --goal.")
			}
			args = args[1:]
		case plan && arg == "--per-night":
			if len(args) == 0 || o.budget != 0 {
				return o, wrongUse("Give --per-night once with a positive size.")
			}
			budget, err := nightSize(args[0])
			if err != nil {
				return o, err
			}
			o.budget = budget
			args = args[1:]
		case plan && arg == "--retire":
			before := len(o.retire)
			for len(args) > 0 && !strings.HasPrefix(args[0], "-") {
				name, err := retirementTarget(args[0])
				if err != nil {
					return o, err
				}
				o.retire = append(o.retire, name)
				args = args[1:]
			}
			if len(o.retire) == before {
				return o, wrongUse("Give a key ID or suite name after --retire.")
			}
		default:
			return o, wrongUse("Unknown option. See hfc census --help or hfc plan --help.")
		}
	}
	if len(o.dirs) == 0 {
		return o, wrongUse("Give at least one directory.")
	}
	for _, dir := range o.dirs {
		if err := checkName(dir); err != nil {
			return o, err
		}
	}
	if plan && (o.budget == 0 || len(o.retire) == 0) {
		return o, wrongUse("Give --retire and --per-night. See hfc plan --help.")
	}
	if plan && o.goal == "" {
		o.goal = planner.Exposure
	}
	return o, nil
}

func retirementTarget(name string) (string, error) {
	switch name {
	case hfc.HybridX25519, hfc.HybridP384, hfc.Pure1024:
		return name, nil
	}
	if len(name) != 64 {
		return "", wrongUse("Give a suite name or a 64-digit hex key ID after --retire.")
	}
	if _, err := hex.DecodeString(name); err != nil {
		return "", wrongUse("Key IDs must be hexadecimal.")
	}
	return strings.ToLower(name), nil
}

func nightSize(s string) (int64, error) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	n, err := strconv.ParseUint(s[:i], 10, 63)
	factor := map[string]uint64{
		"": 1, "B": 1, "KiB": 1 << 10, "MiB": 1 << 20, "GiB": 1 << 30, "TiB": 1 << 40,
		"KB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12,
	}[s[i:]]
	if err != nil || n == 0 || factor == 0 || n > math.MaxInt64/factor {
		return 0, wrongUse("Give a positive byte budget such as 5000000 or 2GiB.")
	}
	return int64(n * factor), nil
}

const valueRule = "Multiply KiB rounded up by the number of distinct retiring keys and suites. Add one point per day of age up to 3,650."
const choiceRule = "Take the higher score from knapsack and greedy. Greedy tries value per byte and the best single file. The upper bound allows partial files."
const roundingRule = "Up to 16 remaining files use exact bytes. Otherwise knapsack rounds each size up by less than one unit and can miss a fit."
const packingRule = "First fit decreasing takes files largest first and uses the earliest night with room."

func writePlan(out io.Writer, p planner.Plan, asJSON bool) error {
	choice, rounding := choiceRule, roundingRule
	if p.Goal == planner.FewestNights {
		choice, rounding = packingRule, ""
		switch p.Search {
		case "complete":
			choice += " Exact search checked shorter schedules and proved the minimum."
		case "file_limit":
			choice += " Exact search skips sets above 20 files."
		case "work_limit":
			choice += " Exact search stopped at 100,000 placements."
		}
		choice += " Nights run in descending order of value."
	}
	if asJSON {
		data, err := json.Marshal(struct {
			Warning    string `json:"warning"`
			ValueRule  string `json:"value_rule"`
			ChoiceRule string `json:"choice_rule"`
			Rounding   string `json:"rounding,omitempty"`
			NightCount int    `json:"night_count"`
			planner.Plan
		}{census.Warning, valueRule, choice, rounding, len(p.Nights), p})
		if err != nil {
			return err
		}
		// Scan already opened this object and streamed its errors.
		_, err = out.Write(append(data[1:], '\n'))
		return err
	}
	w := bufio.NewWriter(out)
	proof := "shortest unproven"
	if p.Shortest {
		proof = "shortest proven"
	}
	fmt.Fprintf(w, "Nights %d  |  lower bound %d  |  %s for files that fit\n", len(p.Nights), p.LowerBound, proof)
	fmt.Fprintf(w, "%s per night  |  oversized files %d\n", census.Bytes(p.PerNight), len(p.Oversized))
	fmt.Fprintln(w, census.Warning)
	keys := census.WriteKeyTable(w, p.Retire)
	fmt.Fprintln(w, "retire", keys.Join(p.Retire))
	printItem := func(f planner.Item) {
		fmt.Fprintf(w, "  %q  %s  value %d  age %dd  matches %s\n", f.Path, census.Bytes(f.Bytes), f.Value, f.AgeDays, keys.Join(f.Matches))
	}
	if len(p.Oversized) > 0 {
		fmt.Fprintln(w, "\nCannot move within this budget")
		for _, f := range p.Oversized {
			printItem(f)
		}
	} else if len(p.Nights) == 0 {
		fmt.Fprintln(w, "No matching files.")
	}
	for _, night := range p.Nights {
		fmt.Fprintf(w, "\nnight %d  %s  value %d\n", night.Number, census.Bytes(night.Bytes), night.Value)
		if night.Comparison != nil {
			comparison := "knapsack improved the score"
			if night.GreedyAsGood {
				comparison = "greedy was as good"
			}
			fmt.Fprintf(w, "  greedy %d  upper bound %d  %s\n", night.GreedyValue, night.UpperBound, comparison)
		}
		for _, f := range night.Files {
			printItem(f)
		}
	}
	fmt.Fprintf(w, "\nMethod for --goal %s\n%s\n%s\n", p.Goal, choice, valueRule)
	if rounding != "" {
		fmt.Fprintf(w, "%d units per night. %s\n", p.Units, rounding)
	}
	return w.Flush()
}
