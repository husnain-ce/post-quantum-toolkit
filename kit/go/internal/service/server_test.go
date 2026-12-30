// SPDX-License-Identifier: Apache-2.0 OR MIT

//go:build darwin || linux

package service

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
)

// Pipes exercise net/http deadlines and shutdown without a listening socket.
type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
}

func (l *pipeListener) Addr() net.Addr { return &net.UnixAddr{Name: "memory", Net: "unix"} }

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error { close(l.closed); return nil }

func (l *pipeListener) connect(ctx context.Context, _, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case l.conns <- server:
		return client, nil
	case <-ctx.Done():
	case <-l.closed:
	}
	client.Close()
	server.Close()
	return nil, net.ErrClosed
}

type running struct {
	*pipeListener
	client *http.Client
	stop   context.CancelFunc
}

func start(t testing.TB, config Config) *running {
	t.Helper()
	l := &pipeListener{make(chan net.Conn), make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, l, config) }()
	r := &running{
		pipeListener: l,
		stop:         cancel,
		client:       &http.Client{Transport: &http.Transport{DialContext: l.connect}, Timeout: 15 * time.Second},
	}
	t.Cleanup(func() {
		r.client.CloseIdleConnections()
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return r
}

func (r *running) dial(t testing.TB) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c := ok[net.Conn](t)(r.connect(ctx, "", ""))
	if err := c.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return c
}

func (r *running) post(t testing.TB) (int, []byte) {
	t.Helper()
	response := ok[*http.Response](t)(r.client.Post("http://local/v0/seal?purpose=archive", contentType, nil))
	defer response.Body.Close()
	return response.StatusCode, ok[[]byte](t)(io.ReadAll(response.Body))
}

// raw sends bytes as they are and returns what comes back until the end.
func (r *running) raw(t *testing.T, text string) string {
	t.Helper()
	c := r.dial(t)
	defer c.Close()
	// A pipe has no buffer. The server can reply before the last chunk
	// has been read, so read its answer while the write is in progress.
	go func() { _, _ = io.WriteString(c, text) }()
	answer, _ := io.ReadAll(c)
	return string(answer)
}

// TestBodyLimitComesBeforeTheEnd sends too much and never finishes. An answer
// shows that the service did not wait for the rest.
func TestBodyLimitComesBeforeTheEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := start(t, fullConfig(t))
		head := "POST /v0/seal?purpose=archive HTTP/1.1\r\nHost: local\r\nContent-Type: application/octet-stream\r\n"
		for name, rest := range map[string]string{
			"length announced": "Content-Length: 100001\r\n\r\n",
			"length unknown":   fmt.Sprintf("Transfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n", 100_001, strings.Repeat("x", 100_001)),
		} {
			if got := r.raw(t, head+rest); !strings.HasPrefix(got, "HTTP/1.1 413 ") {
				t.Errorf("%s: got %.80q", name, got)
			}
		}
	})
}

// TestUnwantedBodyIsNotAwaited announces a body where none is needed. The two
// refusals come at once, and health gives up after its time.
func TestUnwantedBodyIsNotAwaited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := fullConfig(t)
		config.WaitTime, config.BodyTime = 100*time.Millisecond, 100*time.Millisecond
		r := start(t, config)
		for _, request := range []string{"POST /nothing", "POST /v0/health", "GET /v0/health"} {
			begin := time.Now()
			r.raw(t, request+" HTTP/1.1\r\nHost: local\r\nContent-Length: 5\r\n\r\n")
			if passed := time.Since(begin); passed > 5*time.Second {
				t.Errorf("%s held the connection for %v", request, passed)
			}
		}
	})
}

func TestSlowBodyIsCutOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := fullConfig(t)
		config.BodyTime = 100 * time.Millisecond
		r := start(t, config)
		got := r.raw(t, "POST /v0/seal?purpose=archive HTTP/1.1\r\nHost: local\r\nContent-Type: application/octet-stream\r\nContent-Length: 10\r\n\r\nabc")
		if !strings.HasPrefix(got, "HTTP/1.1 408 ") || !strings.Contains(got, `"timeout"`) {
			t.Errorf("got %q", got)
		}
	})
}

func TestSlowHeaderIsCutOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := start(t, fullConfig(t))
		begin := time.Now()
		got := r.raw(t, "GET /v0/health HTTP/1.1\r\nHost:")
		if strings.HasPrefix(got, "HTTP/1.1 200") || time.Since(begin) != headerTime {
			t.Errorf("got %q after %v", got, time.Since(begin))
		}
	})
}

// TestTurns fills every turn with a body that never ends, and checks that the
// next request is sent away and that health still answers.
func TestTurns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := fullConfig(t)
		config.WaitTime = 200 * time.Millisecond
		config.BodyTime = 10 * time.Second
		r := start(t, config)
		var held []net.Conn
		for range atOnce {
			c := r.dial(t)
			defer c.Close()
			held = append(held, c)
			// The server asks for the body only when the request has its turn.
			ok[int](t)(io.WriteString(c, "POST /v0/seal?purpose=archive HTTP/1.1\r\nHost: local\r\nContent-Type: application/octet-stream\r\nContent-Length: 1\r\nExpect: 100-continue\r\n\r\n"))
			line := ok[string](t)(bufio.NewReader(c).ReadString('\n'))
			if !strings.Contains(line, "100 Continue") {
				t.Fatalf("got %q", line)
			}
		}
		if status, body := r.post(t); status != http.StatusServiceUnavailable || !bytes.Contains(body, []byte(`"busy"`)) {
			t.Errorf("got %d %s", status, body)
		}
		response := ok[*http.Response](t)(r.client.Get("http://local/v0/health"))
		response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Errorf("health: %d", response.StatusCode)
		}
		// One finished request frees a turn.
		ok[int](t)(io.WriteString(held[0], "x"))
		ok[string](t)(bufio.NewReader(held[0]).ReadString('\n'))
		if status, body := r.post(t); status != http.StatusOK {
			t.Errorf("after a turn was free: %d %s", status, body)
		}
	})
}

// TestStopFinishesRunningRequests stops the service while a body is on its way.
func TestStopFinishesRunningRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := fullConfig(t)
		r := start(t, config)
		c := r.dial(t)
		defer c.Close()
		reader := bufio.NewReader(c)
		ok[int](t)(io.WriteString(c, "POST /v0/seal?purpose=archive HTTP/1.1\r\nHost: local\r\nContent-Type: application/octet-stream\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n"))
		ok[string](t)(reader.ReadString('\n'))
		ok[string](t)(reader.ReadString('\n'))
		r.stop()
		select {
		case <-r.closed:
		case <-time.After(5 * time.Second):
			t.Fatal("the listener is still open")
		}
		ok[int](t)(io.WriteString(c, "hello"))
		response := ok[*http.Response](t)(http.ReadResponse(reader, nil))
		defer response.Body.Close()
		file := ok[[]byte](t)(io.ReadAll(response.Body))
		if response.StatusCode != http.StatusOK {
			t.Errorf("got %d", response.StatusCode)
		}
		opened := ok[*hfc.Opened](t)(hfc.Open(file, hfc.OpenOptions{
			Policy: config.Policy, Purpose: "archive", Key: config.Key, Trust: config.Trust,
		}))
		if string(opened.Plaintext) != "hello" {
			t.Fatal("shutdown lost part of the request")
		}
	})
}

// Hold connections before they send headers, when the request limit cannot help.
func TestConnectionLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := start(t, Config{})
		var held []net.Conn
		for range 32 {
			c := r.dial(t)
			defer c.Close()
			held = append(held, c)
		}
		pending := make(chan net.Conn, 1)
		go func() {
			c, _ := r.connect(t.Context(), "", "")
			pending <- c
		}()
		synctest.Wait()
		select {
		case c := <-pending:
			if c != nil {
				c.Close()
			}
			t.Fatal("accepted a 33rd connection")
		default:
		}
		held[0].Close()
		synctest.Wait()
		select {
		case c := <-pending:
			if c == nil {
				t.Fatal("connection refused after a close")
			}
			defer c.Close()
		default:
			t.Fatal("close did not free a connection")
		}

		// With all places taken again, shutdown must wake the accept loop.
		r.stop()
		synctest.Wait()
		select {
		case <-r.closed:
		default:
			t.Fatal("shutdown is waiting for a free connection")
		}
	})
}
