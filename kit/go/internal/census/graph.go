// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package census projects each unverified file onto its keys. After each file,
// two keys have the same root exactly when a path of files joins them. A file
// joins all its keys, including its signer. Suites and policies count edges
// but cannot join teams. Only recipients can expose plaintext.
//
// With E edges and V distinct keys and policy versions, the first pass costs
// O(E α(V)) time and O(V) space. A second pass streams the file edges with
// final group names. Keeping file paths or posting lists would cost O(E) space.
package census

import (
	"errors"
	"math"
)

// File contains only public claims and the measured size on disk in bytes.
// The recipients are precisely the IDs whose decryption keys could expose it.
type File struct {
	Path       string   `json:"path"`
	Bytes      int64    `json:"bytes"`
	Suite      string   `json:"suite"`
	Policy     Policy   `json:"policy"`
	Time       uint64   `json:"time"`
	Signer     string   `json:"signer,omitempty"`
	Recipients []string `json:"exposed_by"`
}

type Policy struct {
	ID      string `json:"id"`
	Version uint64 `json:"version"`
}

type Totals struct {
	Files int64 `json:"files"`
	Bytes int64 `json:"bytes"`
}

func (t Totals) plus(size int64) Totals {
	return Totals{t.Files + 1, t.Bytes + size}
}

// A dishonest header can put the same bytes in two different roles.
type Key struct {
	Role string `json:"role"`
	ID   string `json:"id"`
}

const (
	recipient = "recipient"
	signer    = "signer"
	// Stop explicitly even if each file invents a different policy or key.
	maxVertices = 1 << 20
)

type vertex struct {
	totals Totals
	parent *vertex
	size   int
	group  string
}

func (v *vertex) root() *vertex {
	for v.parent != v {
		v.parent = v.parent.parent
		v = v.parent
	}
	return v
}

// Keep trees shallow by size. Name a group by its smallest recipient ID
// so directory order and the choice of tree root cannot change its name.
func join(a, b *vertex) {
	a, b = a.root(), b.root()
	if a == b {
		return
	}
	if a.size < b.size {
		a, b = b, a
	}
	b.parent = a
	a.size += b.size
	a.group = min(a.group, b.group)
}

type graph struct {
	total    Totals
	suites   map[string]Totals
	policies map[Policy]Totals
	keys     map[Key]*vertex
}

func newGraph() *graph {
	return &graph{
		suites: make(map[string]Totals), policies: make(map[Policy]Totals), keys: make(map[Key]*vertex),
	}
}

func (g *graph) add(f File) error {
	if f.Bytes > math.MaxInt64-g.total.Bytes {
		return errors.New("the total file size exceeds the counting limit")
	}
	g.total = g.total.plus(f.Bytes)
	g.suites[f.Suite] = g.suites[f.Suite].plus(f.Bytes)
	g.policies[f.Policy] = g.policies[f.Policy].plus(f.Bytes)

	// The parser guarantees a nonempty, strictly ordered recipient list.
	first := f.Recipients[0]
	link := func(key Key) *vertex {
		v := g.keys[key]
		if v == nil {
			v = &vertex{size: 1, group: first}
			v.parent = v
			g.keys[key] = v
		}
		v.totals = v.totals.plus(f.Bytes)
		return v
	}
	base := link(Key{recipient, first})
	for _, id := range f.Recipients[1:] {
		join(base, link(Key{recipient, id}))
	}
	if f.Signer != "" {
		join(base, link(Key{signer, f.Signer}))
	}
	if len(g.keys)+len(g.policies) > maxVertices {
		return errors.New("more than 1048576 keys and policy versions. Census smaller sets of folders")
	}
	return nil
}

type impact struct {
	File
	Group  string `json:"group"`
	LostIf string `json:"lost_if,omitempty"`
}

func changed() error {
	return errors.New("the files changed during the census. Run again on a stable copy")
}

func (g *graph) impact(f File) (impact, error) {
	row := impact{File: f}
	if g.policies[f.Policy].Files == 0 || g.suites[f.Suite].Files == 0 {
		return impact{}, changed()
	}
	for _, id := range f.Recipients {
		v := g.keys[Key{recipient, id}]
		if v == nil || row.Group != "" && row.Group != v.root().group {
			return impact{}, changed()
		}
		row.Group = v.root().group
	}
	if f.Signer != "" {
		v := g.keys[Key{signer, f.Signer}]
		if v == nil || v.root().group != row.Group {
			return impact{}, changed()
		}
	}
	if len(f.Recipients) == 1 {
		row.LostIf = f.Recipients[0]
	}
	return row, nil
}

// Once counts have been printed, reuse them to detect missing files or
// changed dependencies without keeping a second copy of the graph.
func (g *graph) consume(f File) {
	sub := func(t Totals) Totals { return Totals{t.Files - 1, t.Bytes - f.Bytes} }
	g.suites[f.Suite] = sub(g.suites[f.Suite])
	g.policies[f.Policy] = sub(g.policies[f.Policy])
	for _, id := range f.Recipients {
		v := g.keys[Key{recipient, id}]
		v.totals = sub(v.totals)
	}
	if f.Signer != "" {
		v := g.keys[Key{signer, f.Signer}]
		v.totals = sub(v.totals)
	}
}

func (g *graph) consumed() bool {
	for _, t := range g.suites {
		if t != (Totals{}) {
			return false
		}
	}
	for _, t := range g.policies {
		if t != (Totals{}) {
			return false
		}
	}
	for _, v := range g.keys {
		if v.totals != (Totals{}) {
			return false
		}
	}
	return true
}
