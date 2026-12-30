// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package verify checks the facts of a playground server through its public
// protocol. Only the comparison step reads facts. Observe uses a fresh connection
// supplied by the caller for each exchange. DNS uses framed TCP here.
// ObserveLocal also checks UDP and the companion mail service.
//
// Acceptance requires a complete exchange. For standalone MLKEM768,
// X25519Kyber768Draft00 and SSH sntrup, the permitted clients can establish
// a refusal but cannot complete the exchange. A selection or advertisement
// alone goes in the trace with NoAnswer. A request for a share and an SSH
// algorithm offer are separate questions that the public messages can settle.
// TLS 1.2 signature, signed group and extension questions concern only
// the server flight. They do not assert a completed key exchange.
package verify

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// Answer separates conflicting replies from silence.
type Answer string

const (
	Yes      Answer = "yes"
	No       Answer = "no"
	Mixed    Answer = "mixed"
	NoAnswer Answer = "no answer"

	// An explicit failure of this attempt. Only a repeated, consistent
	// refusal can establish that the ordinary client cannot connect.
	refused Answer = "refused"
)

// Observation counts evidence, including failed attempts. Trace keeps one
// example of each outcome, plus a comparison without the server name for
// the browser offer. A missing reply never casts a vote for no. For overall
// TLS support the counts describe a supporting group or sets of refusals
// across every group.
type Observation struct {
	Answer  Answer   `json:"answer"`
	Yes     int      `json:"yes"`
	No      int      `json:"no"`
	Missing int      `json:"missing"`
	Trace   []string `json:"trace"`
	// Refused counts negative outcomes due to a steady refusal,
	// as distinct from completed classical exchanges.
	Refused int `json:"refused,omitempty"`
}

// Observations has one entry per applicable question, including unanswered ones.
type Observations map[play.Question]Observation

// One completed exchange proves an offer can work. A default, a retry
// decision or a certificate property can instead vary between connections.
func existential(q play.Question) bool {
	switch q {
	case play.QStartTLS, play.QTLS10, play.QTLS11, play.QTLS12, play.QTLS13,
		play.QPQ, play.QX25519MLKEM, play.QP256MLKEM, play.QP384MLKEM,
		play.QMLKEM768, play.QMLKEM1024, play.QKyberDraft, play.QX25519, play.QP256,
		play.QSignedP224, play.QSHA1Signature, play.QStaticRSA, play.Q3DES,
		play.QSSHPQ, play.QSSHMLKEM, play.QSSHSntrup, play.QSSHSHA1, play.QSSHHostRSA1,
		play.QSSHAES128CBC, play.QSSHHostDSA, play.QSSHHMACSHA196, play.QSSHHostEd25519, play.QSSHGroup1:
		return true
	}
	return false
}

func (o Observations) add(q play.Question, a Answer, detail string) {
	v := o[q]
	n := &v.Missing
	switch a {
	case Yes:
		n = &v.Yes
	case No:
		n = &v.No
	}
	if *n == 0 {
		v.Trace = append(v.Trace, fmt.Sprintf("%s — %.160s", a, detail))
	}
	*n++
	switch {
	case v.Yes > 0 && existential(q):
		v.Answer = Yes
	case v.No > 0 && q == play.QPQOnly:
		v.Answer = No // A single classical client disproves the requirement.
	case v.Yes > 0 && v.No > 0:
		v.Answer = Mixed
	case v.Yes > 0:
		v.Answer = Yes
	case v.No > 0:
		v.Answer = No
	default:
		v.Answer = NoAnswer
	}
	o[q] = v
}

func answer(b bool) Answer {
	if b {
		return Yes
	}
	return No
}

// DifferenceKind distinguishes a definite disagreement from a lack of evidence.
type DifferenceKind string

const (
	Contradiction DifferenceKind = "contradiction"
	Inconclusive  DifferenceKind = "inconclusive"
)

// Difference retains both the author's reason and the client's evidence.
type Difference struct {
	Question play.Question  `json:"question"`
	Want     play.Answer    `json:"want"`
	Got      Answer         `json:"got"`
	Kind     DifferenceKind `json:"kind"`
	Why      string         `json:"why"`
	Trace    []string       `json:"trace"`
}

// Compare checks only stated facts and preserves their order. CompareAll also checks
// that the named twin gave the same evidence.
func Compare(s play.Scenario, o Observations) []Difference {
	return compare(s, o, nil)
}

func compare(s play.Scenario, o Observations, twins map[string]Observations) []Difference {
	var differences []Difference
	for _, f := range s.Facts {
		v := o[f.Question]
		if v.Answer == "" {
			v.Answer = NoAnswer
		}
		kind := Contradiction
		if f.Answer == play.Unknown {
			// Only unresolved evidence can support unknown. Even a matching
			// twin cannot undo a refusal or hide a visible change of answer.
			if v.Answer == NoAnswer {
				if twins == nil {
					continue
				}
				problem := checkTwin(s, f, o, twins)
				if problem == "" {
					continue
				}
				v.Trace = append(slices.Clone(v.Trace), problem)
			}
		} else if v.Answer == Mixed || v.Answer == NoAnswer {
			kind = Inconclusive
		} else if play.Answer(v.Answer) == f.Answer {
			continue
		}
		differences = append(differences, Difference{f.Question, f.Answer, v.Answer, kind, f.Why, v.Trace})
	}
	return differences
}

// Options sets the wait after a lost reply. A zero Pause is useful in tests.
type Options struct {
	Pause time.Duration
}

const (
	maxConnections = 200
	maxDuration    = 5 * time.Minute
	maxExchange    = 10 * time.Second
)

type check struct {
	q   play.Question
	ask func(net.Conn, Observations) (Answer, string)
}

// Observe takes a dial function such as play.Memory.Dial. It returns partial
// observations alongside an error on cancellation or expiry of the time budget.
// A server that stays silent yields missing observations. The budget is
// 200 connections and five minutes. The default pause after a missing
// answer is one second. Use Options.Observe to change it for a single run.
func Observe(ctx context.Context, dial func() (net.Conn, error), protocol play.Protocol, pool *x509.CertPool) (Observations, error) {
	return Options{Pause: time.Second}.Observe(ctx, dial, protocol, pool)
}

// Observe repeats each offer on adjacent connections to catch alternating
// replies, then revisits it later. Lost replies get another turn after other
// offers have had a chance. All attempts share the same time and dial limits.
func (opts Options) Observe(ctx context.Context, dial func() (net.Conn, error), protocol play.Protocol, pool *x509.CertPool) (Observations, error) {
	return opts.observe(ctx, protocol, pool, dial, nil)
}

type dialFunc = func() (net.Conn, error)
type startFunc func(context.Context) (dialFunc, error)

func (opts Options) observe(ctx context.Context, protocol play.Protocol, pool *x509.CertPool, dial dialFunc, start startFunc) (Observations, error) {
	if (dial == nil && start == nil) || opts.Pause < 0 {
		return nil, errors.New("verify needs a dial function and a non-negative pause")
	}
	var checks, extra []check
	switch protocol {
	case play.TLS, play.SMTP:
		checks, extra = tlsChecks(protocol, pool)
	case play.SSH:
		checks = sshChecks()
	case play.DNS:
		ctx, cancel := context.WithTimeout(ctx, maxDuration)
		defer cancel()
		d := dnsClient{tcp: dial, pool: pool}
		return d.observe(ctx)
	default:
		return nil, fmt.Errorf("unknown protocol %q", protocol)
	}
	o := make(Observations)
	for _, q := range play.Questions {
		if slices.Contains(q.Protocols, protocol) {
			o[q.ID] = Observation{Answer: NoAnswer}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, maxDuration)
	defer cancel()
	r := run{remaining: maxConnections, dial: dial, smtp: protocol == play.SMTP, sender: play.Host, o: o, pause: opts.Pause,
		refusals: make(map[play.Question][]string)}
	err := r.observe(ctx, checks, start)
	// Keep the browser and group offers at their usual intervals on
	// rotating servers. Additional TLS 1.2 checks share the same limits.
	if err == nil && len(extra) > 0 {
		err = r.observe(ctx, extra, start)
	}
	r.resolveRefusals()
	if protocol == play.SSH {
		summariseSSH(o)
	} else {
		summariseTLS(o)
	}
	for q, v := range o {
		if len(v.Trace) == 0 {
			reason := "no completed exchange supplied this evidence"
			if r.smtp && !r.canUpgrade {
				reason = "no SMTP conversation reached TLS"
			}
			v.Trace = []string{reason}
			o[q] = v
		}
	}
	return o, err
}

type run struct {
	remaining        int
	dial             func() (net.Conn, error)
	smtp, canUpgrade bool
	sender           string
	o                Observations
	pause            time.Duration
	refusals         map[play.Question][]string
}

func (r *run) record(q play.Question, a Answer, detail string) {
	if a == refused {
		r.refusals[q] = append(r.refusals[q], detail)
		return
	}
	r.o.add(q, a, detail)
}

func (r *run) resolveRefusals() {
	for q, replies := range r.refusals {
		// If this client actually connected, use the negotiated outcomes.
		// A lone failure among lost replies cannot establish a negative.
		a := NoAnswer
		v := r.o[q]
		if v.Yes+v.No == 0 && len(replies) >= 2 && !slices.ContainsFunc(replies, func(s string) bool { return s != replies[0] }) {
			a = No
			v.Refused = len(replies)
			r.o[q] = v
		}
		for _, detail := range replies {
			r.o.add(q, a, detail)
		}
	}
}

func (r *run) observe(ctx context.Context, checks []check, start startFunc) error {
	deadline, _ := ctx.Deadline()
	for pass := 0; r.remaining > 0; pass++ {
		before := r.remaining
		for _, c := range checks {
			// A mail server without STARTTLS needs repeated EHLOs, but
			// no separate connections for every TLS version and group.
			if r.smtp && !r.canUpgrade && c.q != play.QStartTLS {
				continue
			}
			// In memory each offer gets a fresh start on its initial turn.
			// Keep the same server for the later turns so that longer
			// sequences of connections can expose a change of behaviour.
			if start != nil {
				if err := ctx.Err(); err != nil {
					return err
				}
				dial, err := start(ctx)
				if err != nil {
					return err
				}
				r.dial = dial
				if pass > 0 {
					start = nil // retain this server for all the remaining offers
				}
			}
			replies := 0
			for range 4 {
				v := r.o[c.q]
				if r.remaining == 0 || replies == 2 || v.Yes+v.No+len(r.refusals[c.q]) >= 4 || v.Missing >= 16 {
					break
				}
				if err := ctx.Err(); err != nil {
					return err
				}
				// The pause and context timers can fire together. The
				// deadline still holds if cancellation has not run yet.
				if !time.Now().Before(deadline) {
					return context.DeadlineExceeded
				}
				r.remaining--
				a, trace := r.exchange(ctx, c)
				r.record(c.q, a, trace)
				if err := ctx.Err(); err != nil {
					return err
				}
				if a != NoAnswer {
					replies++
				} else if r.pause > 0 && r.remaining > 0 {
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-time.After(r.pause):
					}
				}
			}
		}
		if before == r.remaining {
			break
		}
		// Stagger the second pair of attempts. Starting each pass in the
		// same place can keep reaching the same machine in a rotating pool.
		mid := len(checks) / 2
		checks = slices.Concat(checks[mid:], checks[:mid])
	}
	return nil
}

func (r *run) exchange(ctx context.Context, c check) (Answer, string) {
	ctx, cancel := context.WithTimeout(ctx, maxExchange)
	defer cancel()
	conn, err := open(ctx, r.dial)
	if err != nil {
		return NoAnswer, err.Error()
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return NoAnswer, err.Error()
	}
	if r.smtp {
		ready, detail := startTLS(conn, r.sender)
		if ready != Yes {
			// Some receivers require a qualified sender. Remember a name
			// that reaches TLS for all subsequent handshake questions.
			if !r.canUpgrade {
				if r.sender == play.Host {
					r.sender = "sender.example"
				} else {
					r.sender = play.Host
				}
			}
			if c.q != play.QStartTLS {
				r.record(play.QStartTLS, ready, detail)
				return NoAnswer, detail
			}
			return ready, detail
		}
		r.canUpgrade = true
	}
	return c.ask(conn, r.o)
}

// Memory.Dial has no context argument. Close a late result if the caller
// stopped waiting. A dial function must eventually return.
func open(ctx context.Context, dial func() (net.Conn, error)) (net.Conn, error) {
	type result struct {
		conn net.Conn
		err  error
	}
	ch := make(chan result)
	go func() {
		conn, err := dial()
		select {
		case ch <- result{conn, err}:
		case <-ctx.Done():
			if conn != nil {
				conn.Close()
			}
		}
	}()
	select {
	case r := <-ch:
		return r.conn, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
