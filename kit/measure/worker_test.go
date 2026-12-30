// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"runtime"
	"testing"
)

// timed says whether a call was measured. The clock of Windows moves in steps of
// about half a millisecond, so a short call can take no time there.
func timed(ns int64) bool {
	return ns > 0 || ns == 0 && runtime.GOOS == "windows"
}

func TestPeakRSS(t *testing.T) {
	// A peak is a high water mark for the process, in bytes. It includes
	// more than this Go allocation even when the Go heap has just shrunk.
	before := must(peakRSS())
	if before <= 0 {
		t.Fatal("missing peak resident memory")
	}
	measure(1<<20, nil, false)
	if after := must(peakRSS()); after < before || after < 1<<20 {
		t.Fatalf("peak resident bytes before %d, after %d", before, after)
	}
}

func TestCalls(t *testing.T) {
	// The driver supplies the independent size calculation for every suite.
	// These hand counts also pin the worker's single-call AES comparison.
	for _, tc := range []struct {
		suite  string
		count  int
		signed bool
		empty  int
	}{
		{"aes", 0, false, 16},
		{"hybrid-x25519", 1, false, 1325},
		{"hybrid-p384", 2, true, 8386},
		{"pure-1024", 1, true, 6448},
	} {
		t.Run(tc.suite, func(t *testing.T) {
			q := request{"time", tc.suite, "archive", tc.count, tc.signed, []int{0, 65537}}
			r := run(q)
			if tc.count > 0 && !timed(r.Reader) || tc.count == 0 && r.Reader != 0 ||
				tc.signed && !timed(r.Signer) || !tc.signed && r.Signer != 0 {
				t.Fatal("wrong key timings")
			}
			if len(r.Samples) != 2 {
				t.Fatal("missing timing")
			}
			for i, s := range r.Samples {
				want := tc.empty + q.Sizes[i]
				if i == 1 && tc.count > 0 {
					want += 28
				}
				if s.Size != q.Sizes[i] || s.Wire != want || !timed(s.Seal) || !timed(s.Open) {
					t.Fatalf("wanted %d bytes and two timings, got %+v", want, s)
				}
			}
			if tc.count > 0 {
				q.Mode = "seal"
				s := run(q).Samples[0]
				if s.Wire != tc.empty || s.Open != 0 {
					t.Fatalf("wanted a separate seal, got %+v", s)
				}
			}
		})
	}
}
