// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package answers holds what scanners said, and scores it.
package answers

import "github.com/husnain-ce/post-quantum-toolkit/pqplay/play"

// File is one tool's answers for one run.
type File struct {
	Tool    string      `json:"tool"`
	Version string      `json:"version"`
	Command string      `json:"command,omitempty"` // as run, so others can repeat it
	Short   *ShortScope `json:"short,omitempty"`
	Runs    []Run       `json:"runs"`
}

// Run is the tool's answers about one scenario. A question it says nothing
// about is left out, which is not the same as answering "unknown".
type Run struct {
	Scenario string                        `json:"scenario"`
	Answers  map[play.Question]play.Answer `json:"answers"`
	Error    string                        `json:"error,omitempty"` // the tool failed, or its output could not be read
	Millis   int64                         `json:"millis,omitempty"`
}

// Verdict is how one answer compares with the truth.
type Verdict string

// The verdicts.
const (
	Right     Verdict = "right"     // the truth, "unknown" where nobody can know included
	Wrong     Verdict = "wrong"     // yes for no, or no for yes
	Overclaim Verdict = "overclaim" // yes or no where nobody outside can know
	Abstained Verdict = "abstained" // "unknown" where the answer could be found
	Silent    Verdict = "silent"    // said nothing about it
	Failed    Verdict = "failed"    // the tool failed on this scenario
)
