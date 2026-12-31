// SPDX-License-Identifier: Apache-2.0 OR MIT

package verify

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func TestLocalFreshAndShared(t *testing.T) {
	lab := labFor(t)
	early := server(config(t, lab, play.CertSpec{}, tls.X25519, tls.CurveP256))
	later := server(config(t, lab, play.CertSpec{}, tls.X25519, tls.X25519MLKEM768))
	var total atomic.Int32
	o, err := ObserveLocal(t.Context(), lab, play.TLS, func(*play.Lab) (play.Handler, error) {
		var connections atomic.Int32
		return play.HandlerFunc(func(c net.Conn) {
			total.Add(1)
			if connections.Add(1) == 1 {
				early(c)
			} else {
				later(c)
			}
		}), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// The single-group P-256 offer must get its own opening connection.
	want(t, o, Yes, play.QP256, play.QX25519MLKEM)
	want(t, o, Mixed, play.QPQDefault)
	if total.Load() > 200 || o[play.QP256].No == 0 {
		t.Fatalf("%d connections, P-256 %+v", total.Load(), o[play.QP256])
	}
}

func TestCheckAll(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		broken := errors.New("factory unavailable")
		slowStart := func() func(*play.Lab) (play.Handler, error) {
			var once sync.Once
			return func(*play.Lab) (play.Handler, error) {
				once.Do(func() { time.Sleep(time.Second) })
				return play.HandlerFunc(func(c net.Conn) {
					io.WriteString(c, "220 ready\r\n")
					if _, err := bufio.NewReader(c).ReadString('\n'); err == nil {
						io.WriteString(c, "250 localhost\r\n")
					}
				}), nil
			}
		}
		list := []play.Scenario{
			{ID: "good", Protocol: play.SMTP, New: slowStart(), Facts: []play.Fact{{Question: play.QStartTLS, Answer: play.No}}},
			{ID: "error", Protocol: play.SMTP, New: func(*play.Lab) (play.Handler, error) { return nil, broken }},
			{ID: "bad", Protocol: play.SMTP, New: slowStart(), Facts: []play.Fact{{Question: play.QStartTLS, Answer: play.Yes}}},
		}
		begin := time.Now()
		got, err := CheckAll(t.Context(), list)
		if err != nil || len(got) != len(list) || time.Since(begin) != time.Second || got[0].Err != nil ||
			len(got[0].Differences) != 0 || !errors.Is(got[1].Err, broken) ||
			len(got[2].Differences) != 1 || got[2].Differences[0].Kind != Contradiction {
			t.Fatalf("elapsed %s, results %+v, error %v", time.Since(begin), got, err)
		}
		ctx, stop := context.WithCancel(t.Context())
		stop()
		if _, err := CheckAll(ctx, list); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled run: %v", err)
		}
	})
}
