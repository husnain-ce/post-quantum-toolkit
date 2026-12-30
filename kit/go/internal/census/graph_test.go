// SPDX-License-Identifier: Apache-2.0 OR MIT

package census

import (
	"math"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"
)

func TestGraph(t *testing.T) {
	p := Policy{"work", 1}
	zero := "0"
	// The last file joins two established groups. Files d and e share
	// metadata with them, but have no key in common.
	files := []File{
		{Path: "a", Bytes: 10, Suite: "one", Policy: p, Recipients: []string{"b"}, Signer: zero},
		{Path: "b", Bytes: 20, Suite: "one", Policy: p, Recipients: []string{"c", "d"}},
		{Path: "c", Bytes: 30, Suite: "one", Policy: Policy{"work", 2}, Recipients: []string{"a"}, Signer: zero},
		{Path: "d", Bytes: 40, Suite: "one", Policy: p, Recipients: []string{"z"}},
		{Path: "e", Bytes: 50, Suite: "one", Policy: p, Recipients: []string{zero}},
		{Path: "f", Bytes: 60, Suite: "two", Policy: Policy{"home", 1}, Recipients: []string{"b", "d"}},
	}
	for _, order := range [][]int{{0, 1, 2, 3, 4, 5}, {5, 4, 3, 2, 1, 0}} {
		g := newGraph()
		for _, i := range order {
			if err := g.add(files[i]); err != nil {
				t.Fatal(err)
			}
		}
		if g.total != (Totals{6, 210}) || !reflect.DeepEqual(g.suites, map[string]Totals{"one": {5, 150}, "two": {1, 60}}) {
			t.Errorf("wrong totals: %v %v", g.total, g.suites)
		}
		if !reflect.DeepEqual(g.policies, map[Policy]Totals{p: {4, 120}, {"work", 2}: {1, 30}, {"home", 1}: {1, 60}}) {
			t.Errorf("policies: %v", g.policies)
		}
		for key, want := range map[Key]Totals{
			{recipient, "b"}: {2, 70}, {recipient, "d"}: {2, 80}, {signer, zero}: {2, 40}, {recipient, zero}: {1, 50},
		} {
			if got := g.keys[key].totals; got != want {
				t.Errorf("%v counts %v, want %v", key, got, want)
			}
		}
		var leaked, lost []string
		for i, f := range files {
			got, err := g.impact(f)
			if err != nil {
				t.Fatal(err)
			}
			if want := []string{"a", "a", "a", "z", zero, "a"}[i]; got.Group != want {
				t.Errorf("%s in %v, want %v", f.Path, got.Group, want)
			}
			if slices.Contains(got.Recipients, "b") {
				leaked = append(leaked, got.Path)
			}
			if got.LostIf == "b" {
				lost = append(lost, got.Path)
			}
			if i == 0 && slices.Contains(got.Recipients, zero) {
				t.Error("signing grants no decryption rights")
			}
		}
		if !reflect.DeepEqual(leaked, []string{"a", "f"}) || !reflect.DeepEqual(lost, []string{"a"}) {
			t.Errorf("leaked %v, lost %v", leaked, lost)
		}
	}
}

// Compare the compact key projection with an explicit traversal on files.
// A fresh file joins another only through a shared signer or recipient.
func TestGroupsAgainstTraversal(t *testing.T) {
	ids := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"}
	r := rand.New(rand.NewPCG(17, 31))
	for range 250 {
		g := newGraph()
		files := make([]File, 1+r.IntN(15))
		for i := range files {
			f := File{Bytes: int64(1 + i), Recipients: []string{ids[r.IntN(len(ids))]}}
			if r.IntN(2) == 0 {
				f.Recipients = append(f.Recipients, ids[r.IntN(len(ids))])
				slices.Sort(f.Recipients)
				f.Recipients = slices.Compact(f.Recipients)
			}
			if r.IntN(2) == 0 {
				f.Signer = ids[r.IntN(3)]
			}
			if err := g.add(f); err != nil {
				t.Fatal(err)
			}
			files[i] = f
		}
		for start, f := range files {
			seen := map[int]bool{start: true}
			queue := []File{f}
			want := f.Recipients[0]
			for len(queue) > 0 {
				head := queue[0]
				queue = queue[1:]
				want = min(want, head.Recipients[0])
				for j, other := range files {
					if seen[j] {
						continue
					}
					linked := head.Signer != "" && head.Signer == other.Signer
					for _, id := range head.Recipients {
						linked = linked || slices.Contains(other.Recipients, id)
					}
					if linked {
						seen[j] = true
						queue = append(queue, other)
					}
				}
			}
			if got, err := g.impact(f); err != nil || got.Group != want {
				t.Fatalf("file %d in %v: group %q, want %q, error %v", start, files, got.Group, want, err)
			}
		}
	}
}

func TestPassChangesAndSizeOverflow(t *testing.T) {
	g := newGraph()
	f := File{Bytes: 23, Recipients: []string{"a"}, Signer: "s"}
	for _, file := range []File{f, {Bytes: 15, Recipients: []string{"b"}}} {
		if err := g.add(file); err != nil {
			t.Fatal(err)
		}
	}
	for _, changed := range []File{
		{Recipients: []string{"c"}}, {Recipients: []string{"a", "b"}},
		{Recipients: []string{"b"}, Signer: "s"}, {Recipients: []string{"a"}, Signer: "other"},
		{Recipients: []string{"a"}, Policy: Policy{"id", 2}},
	} {
		if _, err := g.impact(changed); err == nil {
			t.Errorf("missed change %v", changed)
		}
	}
	f.Bytes++
	g.consume(f)
	g.consume(File{Bytes: 14, Recipients: []string{"b"}})
	if g.consumed() {
		t.Fatal("changes that preserve total bytes went unnoticed")
	}
	if err := g.add(File{Bytes: math.MaxInt64, Recipients: []string{"a"}}); err == nil {
		t.Fatal("count overflow went unnoticed")
	}
}

func TestManyFilesReuseVertices(t *testing.T) {
	g := newGraph()
	f := File{Bytes: 1 << 32, Policy: Policy{"p", 1}, Recipients: []string{"a", "b"}, Signer: "c"}
	for range 1_000_000 {
		if err := g.add(f); err != nil {
			t.Fatal(err)
		}
	}
	if len(g.keys) != 3 || len(g.policies) != 1 || g.total != (Totals{1_000_000, 1_000_000 << 32}) {
		t.Fatalf("%d keys, %d policies, totals %v", len(g.keys), len(g.policies), g.total)
	}
}
