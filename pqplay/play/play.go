// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package play is the core of a playground for testing post-quantum
// scanners. A Scenario is a small server whose behaviour is known exactly.
// A scanner looks at it from outside and answers questions; the score says
// which answers were right, which were wrong, and which claimed to know
// something that nobody outside can know.
//
// Everything listens on loopback only.
package play

import (
	"fmt"
	"net"
	"regexp"
	"slices"
)

// Protocol is what a scenario speaks on its port.
type Protocol string

// The protocols.
const (
	TLS  Protocol = "tls"  // TLS from the first byte
	SMTP Protocol = "smtp" // mail delivery, port 25 style, with or without STARTTLS
	SSH  Protocol = "ssh"
)

// Answer is a scanner's answer to one question, or the truth.
type Answer string

// The answers. As a truth, Unknown means that the question cannot be
// settled from outside: a scanner that answers yes or no claims too much.
// As a scanner's answer it means "I do not know", said openly.
const (
	Yes     Answer = "yes"
	No      Answer = "no"
	Unknown Answer = "unknown"
)

// Fact is the truth about one question, and why it is true.
type Fact struct {
	Question Question `json:"question"`
	Answer   Answer   `json:"answer"`
	Why      string   `json:"why"` // one sentence, for the person who reads the result
}

// Scenario is one server and the truth about it.
type Scenario struct {
	// Number is permanent and unique; the port is the base port plus it.
	// Each family has its own range (Families).
	Number   int      `json:"number"`
	ID       string   `json:"id"` // permanent: family-short-name
	Family   string   `json:"family"`
	Title    string   `json:"title"`
	Teaches  string   `json:"teaches"` // what a scanner gets wrong here, and why it matters
	Protocol Protocol `json:"protocol"`
	Facts    []Fact   `json:"facts"`
	Twin     string   `json:"twin,omitempty"`   // permanent ID of the other server in an inseparable pair
	Millis   int64    `json:"millis,omitempty"` // comparable whole-run estimate, zero if unavailable
	// New makes a fresh handler. State (how many connections came so far)
	// lives in the handler, so every run starts the same way.
	New func(*Lab) (Handler, error) `json:"-"`
}

// Handler serves one connection. The caller runs it in its own goroutine
// and closes the connection afterwards. It must return when the connection
// is closed and must never dial out, resolve a name or run a command.
type Handler interface {
	Serve(net.Conn)
}

// HandlerFunc makes a function a Handler.
type HandlerFunc func(net.Conn)

// Serve calls f.
func (f HandlerFunc) Serve(c net.Conn) { f(c) }

// Family is a group of scenarios with its own number range.
type Family struct {
	Name, Title string
	From, To    int
}

// Families lists the families in order.
var Families = []Family{
	{"config", "TLS as administrators set it up", 100, 199},
	{"wire", "TLS details on the wire", 200, 299},
	{"net", "Networks that lose, delay and limit", 300, 399},
	{"mail", "Mail delivery with STARTTLS", 400, 499},
	{"ssh", "SSH", 500, 599},
	{"two", "Servers that answer scanners differently", 600, 699},
}

var idRe = regexp.MustCompile(`^[a-z]+(-[a-z0-9]+)+$`)

// Check reports what is wrong with a list of scenarios: numbers outside
// the family's range, repeated numbers or ids, unknown questions, facts
// without a reason, or a scenario without facts.
func Check(list []Scenario) []error {
	var errs []error
	bad := func(s Scenario, format string, a ...any) {
		errs = append(errs, fmt.Errorf("%d %s: %s", s.Number, s.ID, fmt.Sprintf(format, a...)))
	}
	numbers, ids := map[int]bool{}, map[string]bool{}
	for _, s := range list {
		i := slices.IndexFunc(Families, func(f Family) bool { return f.Name == s.Family })
		if i < 0 {
			bad(s, "unknown family %q", s.Family)
		} else if s.Number < Families[i].From || s.Number > Families[i].To {
			bad(s, "number outside %d to %d", Families[i].From, Families[i].To)
		}
		if numbers[s.Number] || ids[s.ID] {
			bad(s, "number or id used twice")
		}
		numbers[s.Number], ids[s.ID] = true, true
		if !idRe.MatchString(s.ID) || s.Title == "" || s.Teaches == "" || s.New == nil {
			bad(s, "needs a lower-case id, a title, what it teaches, and New")
		}
		if len(s.Facts) == 0 {
			bad(s, "no facts")
		}
		seen := map[Question]bool{}
		for _, f := range s.Facts {
			q, ok := Lookup(f.Question)
			switch {
			case !ok:
				bad(s, "unknown question %q", f.Question)
			case !slices.Contains(q.Protocols, s.Protocol):
				bad(s, "question %q does not apply to %s", f.Question, s.Protocol)
			}
			if seen[f.Question] {
				bad(s, "question %q twice", f.Question)
			}
			seen[f.Question] = true
			if f.Why == "" || (f.Answer != Yes && f.Answer != No && f.Answer != Unknown) {
				bad(s, "question %q needs yes, no or unknown, and a reason", f.Question)
			}
		}
	}
	return errs
}
