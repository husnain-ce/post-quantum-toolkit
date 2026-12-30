// SPDX-License-Identifier: Apache-2.0 OR MIT

package census

import (
	"bufio"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
)

const Warning = "All header fields are unverified claims. Anyone could have written them."

const meaning = "exposed_by lists recipient IDs. lost_if identifies a sole recipient. Each group is named by its smallest recipient ID."

// Report needs a stable directory tree. The second walk streams the file
// queries and checks them against the first pass. Neither walk is a snapshot.
// Sorting only vertices costs O(V log V) time and O(V) additional space.
func Report(out io.Writer, dirs []string, asJSON bool) error {
	g := newGraph()
	w := bufio.NewWriter(out)
	skipped, err := Scan(w, dirs, asJSON, g.add)
	if err != nil {
		return err
	}
	r := reporter{w: w}
	if asJSON {
		r.enc = json.NewEncoder(w)
		fmt.Fprintf(w, `"warning":%q,"meaning":%q,"total":`, Warning, meaning)
		if err := r.enc.Encode(g.total); err != nil {
			return err
		}
		fmt.Fprint(w, `,"suites":`)
		if err := r.enc.Encode(g.suites); err != nil {
			return err
		}
		fmt.Fprint(w, `,"policies":[`)
	} else {
		fmt.Fprintln(w, "total", summary(g.total))
		fmt.Fprintln(w, Warning)
		for _, name := range slices.Sorted(maps.Keys(g.suites)) {
			fmt.Fprintln(w, "suite", name, summary(g.suites[name]))
		}
	}
	if err := r.summaries(g); err != nil {
		return err
	}
	var again Skipped
	if err := walk(dirs, func(f File) error {
		row, err := g.impact(f)
		if err != nil {
			return err
		}
		g.consume(f)
		if asJSON {
			return r.element(row)
		}
		fmt.Fprintf(w, "file %q  %s  group %s  suite %s  policy %s version %d\n",
			f.Path, Bytes(f.Bytes), r.keys[row.Group], f.Suite, r.policies[f.Policy.ID], f.Policy.Version)
		fmt.Fprint(w, "  exposed_by ", r.keys.Join(f.Recipients))
		if f.Signer != "" {
			fmt.Fprint(w, "  signer ", r.keys[f.Signer])
		}
		if row.LostIf != "" {
			fmt.Fprint(w, "  lost_if ", r.keys[row.LostIf])
		}
		_, err = fmt.Fprintln(w)
		return err
	}, func(string, error) error {
		again++
		return nil
	}); err != nil {
		return err
	}
	if again != skipped || !g.consumed() {
		return changed()
	}
	if asJSON {
		fmt.Fprintln(w, "]}")
	} else {
		fmt.Fprintln(w, "\nexposed_by lists recipients. lost_if marks a sole recipient.")
		fmt.Fprintln(w, "Files in one group are linked through recipients or signers.")
	}
	if err := w.Flush(); err != nil {
		return err
	}
	return skipped.Err()
}

type reporter struct {
	w              *bufio.Writer
	enc            *json.Encoder
	comma          bool
	keys, policies Labels
}

// Encode one element at a time. Encoding the graph as a single value would
// build the entire output in memory before writing its first byte.
func (r *reporter) element(v any) error {
	if r.comma {
		r.w.WriteByte(',')
	}
	r.comma = true
	return r.enc.Encode(v)
}

func (r *reporter) summaries(g *graph) error {
	policies := slices.SortedFunc(maps.Keys(g.policies), func(a, b Policy) int {
		return cmp.Or(cmp.Compare(a.ID, b.ID), cmp.Compare(a.Version, b.Version))
	})
	keys := slices.SortedFunc(maps.Keys(g.keys), func(a, b Key) int {
		return cmp.Or(cmp.Compare(a.Role, b.Role), cmp.Compare(a.ID, b.ID))
	})
	if r.enc == nil {
		ids := make([]string, 0, max(len(keys), len(policies)))
		for _, k := range keys {
			ids = append(ids, k.ID)
		}
		r.keys = WriteKeyTable(r.w, ids)
		ids = ids[:0]
		for _, p := range policies {
			ids = append(ids, p.ID)
		}
		r.policies = writeTable(r.w, ids, "P", "Policies")
		fmt.Fprintln(r.w)
	}
	for _, p := range policies {
		t := g.policies[p]
		if r.enc != nil {
			if err := r.element(struct {
				Policy
				Totals
			}{p, t}); err != nil {
				return err
			}
		} else {
			fmt.Fprintf(r.w, "policy %s version %d  %s\n", r.policies[p.ID], p.Version, summary(t))
		}
	}
	if r.enc != nil {
		fmt.Fprint(r.w, `],"keys":[`)
		r.comma = false
	}
	for _, key := range keys {
		v := g.keys[key]
		group := v.root().group
		if r.enc != nil {
			if err := r.element(struct {
				Key
				Totals
				Group string `json:"group"`
			}{key, v.totals, group}); err != nil {
				return err
			}
		} else {
			fmt.Fprintf(r.w, "%s %s %s  group %s\n", key.Role, r.keys[key.ID], summary(v.totals), r.keys[group])
		}
	}
	if r.enc != nil {
		fmt.Fprint(r.w, `],"files":[`)
		r.comma = false
	} else if len(keys) > 0 {
		fmt.Fprintln(r.w)
	}
	return nil
}
