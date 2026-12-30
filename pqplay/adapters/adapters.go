// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package adapters turns the output of existing scanners into answers. The
// scanners are separate programs that the user installs; none is included.
package adapters

import "github.com/husnain-ce/post-quantum-toolkit/pqplay/play"

// Target identifies a single attempt. Keeping the scenario itself in the
// runner prevents a parser from reading the lesson, facts or factory.
type Target struct {
	Host           string
	Port, MailPort int
	Protocol       play.Protocol
	ID             string
}

// Adapter runs one scanner. Parse must not guess: a question the output
// does not settle is left out of the map, and an output it cannot read is
// an error.
type Adapter interface {
	Name() string
	Protocols() []play.Protocol
	// Command returns the program and expanded arguments for this attempt,
	// plus the original vector (including the program) for the report.
	Command(t Target, caFile string) (program string, args, template []string)
	// VersionCommand prints the scanner's version.
	VersionCommand() (program string, args []string)
	Parse(t Target, stdout, stderr []byte, exitCode int) (map[play.Question]play.Answer, error)
}
