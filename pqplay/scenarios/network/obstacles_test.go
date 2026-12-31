// SPDX-License-Identifier: Apache-2.0 OR MIT

package network

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestSequence(t *testing.T) {
	// Each letter is a browser handshake. H is hybrid, X is classical
	// and a dash is a connection that closes without a reply.
	block := strings.Repeat("X", 16) + strings.Repeat("H", 16)
	for _, tc := range []struct {
		id, sequence string
	}{
		{"net-opening-loss", "-HHHH"},
		{"net-third-loss", "XX-XX-XX-"},
		{"net-total", strings.Repeat("H", 40) + "---"},
		{"net-alternate", "XHXHXHXH"},
		{"net-runs", block + block + "X"},
		{"net-replaced", "XXXXXXXX" + strings.Repeat("H", 24)},
	} {
		t.Run(tc.id, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := byID(t, tc.id)
				c := start(t, s)
				want := map[byte]reply{'X': x, 'H': h, '-': closed}
				for i := range len(tc.sequence) {
					time.Sleep(time.Second)
					if got := c.connect(browser); got != want[tc.sequence[i]] {
						t.Fatalf("connection %d: got %s, want %s", i+1, got, want[tc.sequence[i]])
					}
				}
				if got := start(t, s).connect(browser); got != want[tc.sequence[0]] {
					t.Errorf("state leaked into another run: got %s", got)
				}
			})
		})
	}
}

func TestWindows(t *testing.T) {
	for _, tc := range []struct {
		id     string
		denied reply
		wait   time.Duration
	}{
		{"net-window-close", closed, 0},
		{"net-window-silent", closed, 500 * time.Millisecond},
		{"net-window-alert", internal, 0},
	} {
		t.Run(tc.id, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := start(t, byID(t, tc.id))
				for range 2 {
					begin := time.Now()
					for i := range 4 {
						if got := c.connect(xOnly); got != x {
							t.Fatalf("connection %d: %s", i+1, got)
						}
					}
					time.Sleep(250 * time.Millisecond)
					before := time.Now()
					if got := c.connect(xOnly); got != tc.denied || time.Since(before) != tc.wait {
						t.Fatalf("over limit: %s after %v", got, time.Since(before))
					}
					time.Sleep(time.Second - time.Since(begin))
				}
			})
		})
	}
}

// The same limit applies across simultaneous connections, even while
// admitted clients have not yet started their handshakes.
func TestConcurrentLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := start(t, byID(t, "net-window-close"))
		var wg sync.WaitGroup
		results := make(chan error, 12)
		for range cap(results) {
			raw := c.dial()
			wg.Go(func() {
				defer raw.Close()
				raw.SetReadDeadline(time.Now().Add(time.Millisecond))
				_, err := raw.Read(make([]byte, 1))
				results <- err
			})
		}
		wg.Wait()
		close(results)
		var cut int
		for err := range results {
			if err == io.EOF {
				cut++
			} else if e, ok := err.(net.Error); !ok || !e.Timeout() {
				t.Fatalf("unexpected read: %v", err)
			}
		}
		if cut != 8 {
			t.Fatalf("%d immediate closes, want 8", cut)
		}
	})
}

// Split the handshake header across records, and the records across
// writes. Each record fits comfortably under either size threshold.
type fragments struct {
	net.Conn
	sent bool
}

func (f *fragments) Write(p []byte) (int, error) {
	if f.sent || len(p) < 9 || p[0] != 22 || int(binary.BigEndian.Uint16(p[3:5])) != len(p)-5 {
		return f.Conn.Write(p)
	}
	f.sent = true
	body := p[5:]
	for _, part := range [][]byte{body[:2], body[2 : len(body)/2], body[len(body)/2:]} {
		r := record(part)
		if _, err := f.Conn.Write(r[:3]); err != nil {
			return 0, err
		}
		if _, err := f.Conn.Write(r[3:]); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func TestSizeAndDelay(t *testing.T) {
	for _, tc := range []struct {
		id           string
		small, large time.Duration
		largeReply   reply
	}{
		{"net-drop-hybrid", 0, 500 * time.Millisecond, closed},
		{"net-drop-classical", 0, 500 * time.Millisecond, closed},
		{"net-cut-hybrid", 0, 0, closed},
		{"net-cut-classical", 0, 0, closed},
		{"net-late-packet", 0, 400 * time.Millisecond, h},
		{"net-slow", 3 * time.Second, 3 * time.Second, h},
		{"net-busy-hybrid", 0, 0, internal},
		{"net-busy-classical", 0, 0, internal},
	} {
		t.Run(tc.id, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := start(t, byID(t, tc.id))
				for _, o := range []offer{xOnly, browser} {
					want, wait := x, tc.small
					if len(o.groups) > 1 {
						want, wait = tc.largeReply, tc.large
					} else if tc.largeReply == internal {
						want = internal
					}
					var f *fragments
					begin := time.Now()
					got := c.handshake(o, func(raw net.Conn) net.Conn {
						f = &fragments{Conn: raw}
						return f
					})
					if !f.sent || got != want || time.Since(begin) != wait {
						t.Errorf("%v: %s in %s, want %s in %s (fragmented %t)", o.groups, got, time.Since(begin), want, wait, f.sent)
					}
				}
			})
		})
	}
}

// Padding changes the size without changing the offered groups.
func TestExactLimits(t *testing.T) {
	for _, tc := range []struct {
		id        string
		max       int
		at, above reply
		wait      time.Duration
	}{
		{"net-drop-hybrid", 1280, x, closed, 500 * time.Millisecond},
		{"net-drop-classical", 1280, x, closed, 500 * time.Millisecond},
		{"net-cut-hybrid", 1280, x, closed, 0},
		{"net-cut-classical", 1280, x, closed, 0},
		{"net-late-packet", 1400, retry, retry, 400 * time.Millisecond},
	} {
		t.Run(tc.id, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := start(t, byID(t, tc.id))
				begin := time.Now()
				if got := c.listed(tc.max); got != tc.at || time.Since(begin) != 0 {
					t.Fatalf("at limit: %s after %s", got, time.Since(begin))
				}
				if got := c.listed(tc.max + 1); got != tc.above || time.Since(begin) != tc.wait {
					t.Fatalf("above limit: %s after %s", got, time.Since(begin))
				}
			})
		})
	}
}

// Lift the size and busy limits on the same six scenarios. The servers
// behind each obstacle must actually have opposite capabilities.
func TestOriginsWithoutObstacles(t *testing.T) {
	for _, s := range scenarios(conditions{maxHello: 65536, beforeBusy: 10}) {
		if s.Number > 303 && s.Number < 315 {
			continue
		}
		t.Run(s.ID, func(t *testing.T) {
			wantBrowser, wantHybrid, wantListed := x, refusal, x
			if strings.HasSuffix(s.ID, "-hybrid") {
				wantBrowser, wantHybrid = h, h
			}
			if s.ID == "net-busy-hybrid" {
				wantListed = retry
			}
			c := start(t, s)
			if got := c.connect(browser); got != wantBrowser {
				t.Errorf("browser: got %s, want %s", got, wantBrowser)
			}
			if got := c.connect(hybridOnly); got != wantHybrid {
				t.Errorf("hybrid only: got %s, want %s", got, wantHybrid)
			}
			if got := c.listed(0); got != wantListed {
				t.Errorf("hybrid listed: got %s, want %s", got, wantListed)
			}
		})
	}
}

func TestCloseDuringDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := start(t, byID(t, "net-slow"))
		raw := c.dial()
		if _, err := raw.Write(record(listedHello(t, 0))); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		begin := time.Now()
		raw.Close()
		c.stop()
		if time.Since(begin) != 0 {
			t.Fatal("shutdown waited for the delay")
		}
	})
}
