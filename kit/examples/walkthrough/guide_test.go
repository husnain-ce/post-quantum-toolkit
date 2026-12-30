// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestTreeOffsets(t *testing.T) {
	v, err := load()
	if err != nil {
		t.Fatal(err)
	}
	trace, err := v.walk()
	if err != nil {
		t.Fatal(err)
	}
	rows := regexp.MustCompile(`(?m)^\| ([^|]+) \| (\d+) \| (\d+) \|`)
	offsets := make(map[string]string)
	end := 0
	for _, row := range rows.FindAllStringSubmatch(trace, -1) {
		if row[2] != strconv.Itoa(end) {
			t.Fatalf("gap or overlap before %s at %s, expected %d", row[1], row[2], end)
		}
		offsets[row[1]] = row[2]
		size, _ := strconv.Atoi(row[3])
		end += size
	}
	if end != len(v.File) {
		t.Fatalf("fields cover %d of %d bytes", end, len(v.File))
	}

	// A parent and its first field start at the same byte.
	doc := guide(t)
	for node, field := range map[string]string{
		"File": "Magic", "Body B": "Magic", "Header H": "Magic", "Magic through count": "Magic",
		"Recipient entry": "Recipient ID", "Recipient ID": "Recipient ID", "enc": "ML-KEM ciphertext",
		"Wrapped key": "Wrapped key", "Header tag M": "Header tag M", "Records": "Nonce 0",
		"Record 0": "Nonce 0", "Record 1": "Nonce 1", "Signature S": "ML-DSA-65",
		"ML-DSA-65": "ML-DSA-65", "Ed25519": "Ed25519",
	} {
		want := fmt.Sprintf(`["%s at %s"]`, node, offsets[field])
		if offsets[field] == "" || !strings.Contains(doc, want) {
			t.Errorf("expected tree node %s from %s", want, field)
		}
	}
}

// Recompute the medians from the raw samples. A change to the published
// results should prompt a look at the guide without running benchmarks.
func TestSavedMeasurements(t *testing.T) {
	type operation struct {
		Times []struct {
			NS []int64 `json:"samples_ns"`
		}
	}
	var report struct {
		Sizes []int `json:"plain_bytes"`
		Cases []struct {
			Language, Suite string
			Recipients      int
			Signed          bool
			Seal, Open      operation
		}
		Memory struct {
			Suite      string
			Recipients int
			Signed     bool
			Sizes      []int `json:"plain_bytes"`
			Peaks      map[string]map[string][]struct {
				Bytes []int64 `json:"samples_bytes"`
			} `json:"peak_rss"`
		}
	}
	b, err := os.ReadFile("../../measure/results.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &report); err != nil {
		t.Fatal(err)
	}
	doc := guide(t)
	median := func(samples []int64, count int) float64 {
		t.Helper()
		if len(samples) != count {
			t.Fatalf("expected %d measurements, got %d", count, len(samples))
		}
		slices.Sort(samples)
		return float64(samples[count/2])
	}
	const mib = 1 << 20
	rows := 0
	for _, c := range report.Cases {
		if c.Language != "go" || c.Suite != "hybrid-x25519" {
			continue
		}
		for i, n := range report.Sizes {
			label, signed := "", "No"
			switch {
			case n == 1024 && !c.Signed && (c.Recipients == 1 || c.Recipients == 64):
				label = "1 KiB"
			case n == 64*mib && c.Recipients == 1:
				label = "64 MiB"
				if c.Signed {
					signed = "Yes"
				}
			default:
				continue
			}
			if i >= len(c.Seal.Times) || i >= len(c.Open.Times) {
				t.Fatalf("missing %s samples", label)
			}
			row := fmt.Sprintf("| %s | %d | %s | %.2f | %.2f |", label, c.Recipients, signed,
				median(c.Seal.Times[i].NS, 9)/1e6, median(c.Open.Times[i].NS, 9)/1e6)
			if !strings.Contains(doc, row) {
				t.Errorf("expected measured row %s", row)
			}
			rows++
		}
	}
	if rows != 4 {
		t.Errorf("expected four timing rows, got %d", rows)
	}
	if report.Memory.Suite != "hybrid-x25519" || report.Memory.Recipients != 1 || report.Memory.Signed {
		t.Fatal("memory samples must describe unsigned suite 1 with one recipient")
	}
	i := slices.Index(report.Memory.Sizes, 64*mib)
	for _, op := range []string{"seal", "open"} {
		peaks := report.Memory.Peaks["go"][op]
		if i < 0 || i >= len(peaks) {
			t.Fatalf("missing 64 MiB memory samples for %s", op)
		}
		want := fmt.Sprintf("rounded to %.0f MiB for each operation", median(peaks[i].Bytes, 5)/mib)
		if !strings.Contains(doc, want) {
			t.Errorf("%s peak memory should be %s", op, want)
		}
	}
}
