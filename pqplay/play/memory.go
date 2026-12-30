// SPDX-License-Identifier: Apache-2.0 OR MIT

package play

import (
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// Memory is a listener without a network, for tests: Dial connects to it.
// Its connections hold what was written until it is read, as TCP does, and
// what was sent before Close still arrives.
type Memory struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

// NewMemory makes a listener.
func NewMemory() *Memory { return &Memory{ch: make(chan net.Conn), done: make(chan struct{})} }

// Dial opens a connection to the listener.
func (m *Memory) Dial() (net.Conn, error) {
	a, b := newBuffer(), newBuffer()
	client, server := &memConn{in: a, out: b}, &memConn{in: b, out: a}
	select {
	case m.ch <- server:
		return client, nil
	case <-m.done:
		return nil, net.ErrClosed
	}
}

// Accept waits for the next connection.
func (m *Memory) Accept() (net.Conn, error) {
	select {
	case c := <-m.ch:
		return c, nil
	case <-m.done:
		return nil, net.ErrClosed
	}
}

// Close ends the listener.
func (m *Memory) Close() error { m.once.Do(func() { close(m.done) }); return nil }

// Addr identifies the in-memory listener.
func (m *Memory) Addr() net.Addr { return memAddr{} }

type memAddr struct{}

func (memAddr) Network() string { return "memory" }
func (memAddr) String() string  { return "memory" }

type buffer struct {
	mu                          sync.Mutex
	cond                        *sync.Cond
	data                        []byte
	closed                      bool
	readDeadline, writeDeadline time.Time
	timer                       *time.Timer
}

func newBuffer() *buffer {
	b := &buffer{}
	b.cond = sync.NewCond(&b.mu)
	return b
}

func (b *buffer) read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for {
		switch {
		case !b.readDeadline.IsZero() && !time.Now().Before(b.readDeadline):
			return 0, os.ErrDeadlineExceeded
		case len(b.data) > 0:
			n := copy(p, b.data)
			b.data = b.data[n:]
			return n, nil
		case b.closed:
			return 0, io.EOF
		case len(p) == 0:
			return 0, nil
		}
		b.cond.Wait()
	}
}

func (b *buffer) write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return 0, io.ErrClosedPipe
	}
	if !b.writeDeadline.IsZero() && !time.Now().Before(b.writeDeadline) {
		return 0, os.ErrDeadlineExceeded
	}
	b.data = append(b.data, p...)
	b.cond.Broadcast()
	return len(p), nil
}

func (b *buffer) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	b.cond.Broadcast()
}

func (b *buffer) setReadDeadline(t time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.timer != nil {
		b.timer.Stop()
	}
	b.readDeadline = t
	if !t.IsZero() {
		b.timer = time.AfterFunc(time.Until(t), func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			b.cond.Broadcast()
		})
	}
	b.cond.Broadcast()
}

type memConn struct {
	in, out *buffer
	once    sync.Once
	mu      sync.Mutex
	closed  bool
}

func (c *memConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	return c.in.read(p)
}
func (c *memConn) Write(p []byte) (int, error) { return c.out.write(p) }
func (c *memConn) Close() error {
	c.once.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
		c.out.close()
		c.in.close()
	})
	return nil
}
func (c *memConn) LocalAddr() net.Addr  { return memAddr{} }
func (c *memConn) RemoteAddr() net.Addr { return memAddr{} }
func (c *memConn) SetDeadline(t time.Time) error {
	c.in.setReadDeadline(t)
	return c.SetWriteDeadline(t)
}
func (c *memConn) SetReadDeadline(t time.Time) error {
	c.in.setReadDeadline(t)
	return nil
}
func (c *memConn) SetWriteDeadline(t time.Time) error {
	// Writes never wait for a reader, so no wake-up timer is needed.
	c.out.mu.Lock()
	c.out.writeDeadline = t
	c.out.mu.Unlock()
	return nil
}
