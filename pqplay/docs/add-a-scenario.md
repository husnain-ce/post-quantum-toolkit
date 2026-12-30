# Add a scenario

This example gives a client a certificate for `localhost` that is valid
today. It separates two checks that a tool might bundle together. The
client proves the name matches and that the certificate has **not** expired.

## Choose an id and a number

Run `./pqplay list --family config` and check the family's range in
`play.Families`. This worked example uses `config-name-and-date` and 199
in the TLS settings family. Check both are free before using them. Once a
scenario is published, keep its id and number. A number fixes the port
offset and an id ties past answers to the same server.

## Describe the behaviour

Put this in `scenarios/name_date.go`. The handler factory runs
once per scenario start. The caller owns the connection and closes it
when the handler returns.

```go
package scenarios

import (
	"crypto/tls"
	"net"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func nameAndDate() play.Scenario {
	return play.Scenario{
		Number: 199, ID: "config-name-and-date", Family: "config",
		Title:    "Check the name and the date separately",
		Protocol: play.TLS,
		Teaches:  "A tool may combine two certificate checks into one label. Separate answers tell the operator which setting to change.",
		Facts: []play.Fact{
			{Question: play.QCertName, Answer: play.Yes,
				Why: "The leaf certificate covers localhost."},
			{Question: play.QCertExpired, Answer: play.No,
				Why: "The leaf certificate expires after the time of the test."},
		},
		New: func(lab *play.Lab) (play.Handler, error) {
			cert, err := lab.Cert(play.CertSpec{})
			if err != nil {
				return nil, err
			}
			cfg := &tls.Config{Certificates: []tls.Certificate{cert}}
			return play.HandlerFunc(func(c net.Conn) {
				_ = tls.Server(c, cfg).Handshake()
			}), nil
		},
	}
}
```

In `scenarios/all.go`, insert `list = append(list, nameAndDate())` just
before `slices.SortFunc` inside `All()`. This keeps the two-fact exercise
separate from the full profiles in `tlsconfig.All()`. To contribute a full
profile, include the version, group and cipher checks that the family tests
expect and add its comparison row to `tlsconfig/pairs_test.go`.

## Prove the facts through a client

Put the following in `scenarios/name_date_test.go`. The client
uses the public test authority and reads the leaf offered on the connection.
A failed handshake is a test failure. Both a different certificate and a
mistake in a stated answer can fail the test.

```go
package scenarios

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func TestNameAndDate(t *testing.T) {
	s := nameAndDate()
	if errs := play.Check([]play.Scenario{s}); len(errs) != 0 {
		t.Fatal(errs)
	}
	lab, err := play.NewLab()
	if err != nil {
		t.Fatal(err)
	}
	h, err := s.New(lab)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	m := play.NewMemory()
	done := make(chan struct{})
	go func() {
		defer close(done)
		play.ServeListener(ctx, m, h)
	}()
	defer func() {
		cancel()
		<-done
	}()

	raw, err := m.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	c := tls.Client(raw, &tls.Config{ServerName: play.Host, RootCAs: lab.Pool()})
	if err := c.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	leaf := c.ConnectionState().PeerCertificates[0]
	observed := map[play.Question]bool{
		play.QCertName:    leaf.VerifyHostname(play.Host) == nil,
		play.QCertExpired: time.Now().After(leaf.NotAfter),
	}
	if len(s.Facts) != len(observed) {
		t.Fatal("the client must check every fact")
	}
	for _, f := range s.Facts {
		yes, ok := observed[f.Question]
		got := play.No
		if yes {
			got = play.Yes
		}
		if !ok || got != f.Answer {
			t.Errorf("%s: observed %s, stated %s", f.Question, got, f.Answer)
		}
	}
}
```

## Check and explain

```sh
gofmt -w scenarios/name_date*.go scenarios/all.go
go test -run TestNameAndDate ./scenarios
go test ./scenarios
make check
make
./pqplay show config-name-and-date
./pqplay verify
```

`make check` also compares the number of scenarios with the README and the table in
`cmd/pqplay/examples_test.go`. Raise both if it says so.

As a check on the test, temporarily change one stated answer and confirm
that the relevant assertion fails. Restore it before submitting.

Use questions from `./pqplay questions` only. For a fact of `unknown`, name
a twin with the opposite behaviour in the reason and demonstrate that
both give the same replies to the client. A lost connection alone proves
very little. See [the design](../DESIGN.md) for the connection and time
budgets, and keep any state inside the handler.

For twins, set each scenario's `Twin` field to the other ID. Both must
be available in the same protocol and family for a short run of that
family. The selector keeps both or neither. A comparison server whose
answer is visibly different, such as the ECDSA contrast to `config-mldsa`,
can stand alone. Run `./pqplay list --short` to see how the facts affect
the selection. Leave `Millis` at zero unless you have comparable times
for a whole scanner invocation across the protocol.
