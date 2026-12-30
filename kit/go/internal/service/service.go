// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package service is the local service behind "hfc serve": the public functions
// of the library as HTTP on a Unix socket. It holds the keys, and a caller sends
// only a purpose and bytes.
//
// It writes no log about requests. An operator who sees which purposes are used
// when, or which IDs occur, learns more than the service should tell.
package service

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
)

const (
	// atOnce bounds the memory: every request holds its whole body and the
	// whole answer.
	atOnce         = 4
	maxConnections = 32

	headerTime   = 5 * time.Second
	idleTime     = 30 * time.Second
	drainTime    = time.Second
	shutdownTime = 10 * time.Second
	maxHeader    = 8 << 10
)

// Config is what the service was started with. A zero limit or time stands for
// the default.
type Config struct {
	Policy *hfc.Policy
	Key    *hfc.DecryptionKey // nil if the service only seals
	Trust  []*hfc.VerificationKey
	To     []*hfc.EncryptionKey // empty if the service only opens
	Sign   *hfc.SigningKey

	MaxPlaintext int64
	// BodyTime limits the read after admission. The write deadline includes
	// WaitTime and two BodyTime periods, including processing.
	BodyTime time.Duration
	// WaitTime is how long a request waits for its turn.
	WaitTime time.Duration
}

func (c Config) withDefaults() Config {
	if c.MaxPlaintext == 0 {
		c.MaxPlaintext = hfc.DefaultMaxPlaintext
	}
	if c.BodyTime == 0 {
		c.BodyTime = 60 * time.Second
	}
	if c.WaitTime == 0 {
		c.WaitTime = 5 * time.Second
	}
	return c
}

// A slot covers one pending Accept or one open connection, including idle
// clients and those still sending headers. The count costs constant time
// and space. net/http reports exactly one terminal state per connection.
type limitedListener struct {
	net.Listener
	slots  chan struct{}
	closed chan struct{}
	once   sync.Once
}

func (l *limitedListener) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.closed:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
	}
	return c, err
}

func (l *limitedListener) state(_ net.Conn, state http.ConnState) {
	if state == http.StateClosed || state == http.StateHijacked {
		<-l.slots
	}
}

func (l *limitedListener) Close() error {
	// Shutdown must also wake an Accept waiting for a free slot.
	l.once.Do(func() { close(l.closed) })
	return l.Listener.Close()
}

// Serve answers requests on the listener until the context ends. Then it lets
// running requests finish for a short time.
func Serve(ctx context.Context, listener net.Listener, config Config) error {
	l := &limitedListener{Listener: listener, slots: make(chan struct{}, maxConnections), closed: make(chan struct{})}
	server := &http.Server{
		Handler:           newHandler(config),
		ConnState:         l.state,
		ReadHeaderTimeout: headerTime,
		IdleTimeout:       idleTime,
		MaxHeaderBytes:    maxHeader,
		// The server's own messages can quote what a client sent.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	stopped := make(chan error, 1)
	go func() { stopped <- server.Serve(l) }()

	select {
	case err := <-stopped:
		return err
	case <-ctx.Done():
	}
	limit, cancel := context.WithTimeout(context.Background(), shutdownTime)
	defer cancel()
	err := server.Shutdown(limit)
	if errors.Is(err, context.DeadlineExceeded) {
		return server.Close()
	}
	return err
}
