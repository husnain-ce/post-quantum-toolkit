// SPDX-License-Identifier: Apache-2.0 OR MIT

package mail

import (
	"bufio"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

type server struct {
	behaviour
	config        *tls.Config
	greetingDelay time.Duration
	deferred      atomic.Bool
}

func (b behaviour) server(lab *play.Lab) (play.Handler, error) {
	s := &server{behaviour: b}
	if b == slow {
		s.greetingDelay = 3 * time.Second
	}
	if b == plain || b == refused {
		return s, nil
	}

	var spec play.CertSpec
	if b == otherName {
		spec.Names = []string{"mx.other.test"}
	}
	cert, err := lab.Cert(spec)
	if err != nil {
		return nil, err
	}
	s.config = &tls.Config{
		Certificates:           []tls.Certificate{cert},
		MinVersion:             tls.VersionTLS12,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519, tls.CurveP256},
		SessionTicketsDisabled: true,
	}
	switch b {
	case tls12:
		s.config.MaxVersion = tls.VersionTLS12
	case classical:
		// Keep both versions but leave out the hybrid.
	case broken:
		s.config.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return nil, errors.New("mail: TLS unavailable")
		}
	default:
		s.config.CurvePreferences = append(s.config.CurvePreferences, tls.X25519MLKEM768)
	}
	return s, nil
}

const host = "mx.example.test"

func (s *server) Serve(c net.Conn) {
	if s.behaviour == temporary && !s.deferred.Swap(true) {
		io.WriteString(c, "421 "+host+" Please try again later\r\n")
		return
	}
	end := time.Now().Add(time.Minute)
	if s.greetingDelay > 0 {
		// Wait for silence. A close (or a sender speaking before the
		// greeting) ends the wait without keeping a sleeping handler.
		if c.SetReadDeadline(time.Now().Add(s.greetingDelay)) != nil {
			return
		}
		var b [1]byte
		if _, err := c.Read(b[:]); !errors.Is(err, os.ErrDeadlineExceeded) || c.SetReadDeadline(end) != nil {
			return
		}
	}
	banner := "220 " + host + " ESMTP ready\r\n"
	if s.behaviour == multiline {
		banner = "220-" + host + " ESMTP\r\n220-No mail accepted\r\n220 Ready\r\n"
	}
	if _, err := io.WriteString(c, banner); err != nil {
		return
	}
	if !s.commands(c, false, end) {
		return
	}
	var secure *tls.Conn
	if s.behaviour == noHybridRetry {
		secure = serverWithOfferedShares(c, s.config)
	} else {
		secure = tls.Server(c, s.config)
	}
	if secure.Handshake() != nil {
		return
	}
	defer secure.Close()
	// RFC 3207 section 4.2: forget all state and wait for a fresh hello.
	s.commands(secure, true, end)
}

func (s *server) ehlo(name string, encrypted bool) (reply string, offered bool) {
	literal := strings.HasPrefix(name, "[") && strings.HasSuffix(name, "]")
	offered = s.behaviour != plain && (!encrypted || s.behaviour == offerAgain) &&
		!(literal && s.behaviour == hideFromLiteral)
	reply = "250-" + host + "\r\n"
	if offered {
		keyword := "STARTTLS"
		if s.behaviour == lowercase {
			keyword = "starttls"
		}
		reply += "250-" + keyword + "\r\n"
	}
	return reply + "250 HELP", offered
}

// commands returns true only after a successful STARTTLS reply.
func (s *server) commands(c net.Conn, encrypted bool, end time.Time) bool {
	r := bufio.NewReaderSize(c, 512) // RFC 5321 command limit, including CRLF
	var greeted, extended, offered bool
	for {
		line, err := r.ReadSlice('\n')
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				io.WriteString(c, "500 Command too long\r\n")
			}
			return false
		}
		cmd, ok := strings.CutSuffix(string(line), "\r\n")
		if !ok || strings.ContainsRune(cmd, '\r') {
			io.WriteString(c, "500 Expected CRLF\r\n")
			return false
		}
		verb, arg, hasArg := strings.Cut(cmd, " ")
		verb = strings.ToUpper(verb)
		var reply string
		switch verb {
		case "HELO", "EHLO":
			if arg == "" || strings.ContainsAny(arg, " \t") {
				reply = "501 Expected a host name"
				break
			}
			greeted, extended, offered = true, verb == "EHLO", false
			reply = "250 " + host
			if extended {
				reply, offered = s.ehlo(arg, encrypted)
			}
		case "STARTTLS":
			if !encrypted && !discardEarlyInput(c, r, end) {
				return false
			}
			switch {
			case hasArg:
				reply = "501 STARTTLS takes no arguments"
			case encrypted:
				reply = "503 TLS already active"
			case !extended:
				reply = "503 Send EHLO before STARTTLS"
			case !offered:
				reply = "502 STARTTLS unavailable"
			case s.behaviour == refused:
				reply = "454 TLS temporarily unavailable"
			default:
				_, err := io.WriteString(c, "220 Ready to start TLS\r\n")
				return err == nil
			}
		case "MAIL":
			switch {
			case !greeted:
				reply = "503 Send HELO or EHLO before MAIL"
			case !strings.HasPrefix(strings.ToUpper(arg), "FROM:"):
				reply = "501 Expected MAIL FROM"
			default:
				reply = "550 Sorry, this server does not accept mail"
			}
		case "RCPT", "DATA":
			reply = "503 No mail transaction"
		case "RSET", "QUIT":
			if hasArg {
				reply = "501 " + verb + " takes no arguments"
			} else if verb == "QUIT" {
				io.WriteString(c, "221 "+host+" Closing connection\r\n")
				return false
			} else {
				reply = "250 OK"
			}
		case "NOOP":
			reply = "250 OK"
		case "HELP":
			reply = "214 This server does not accept mail"
		case "VRFY":
			reply = "550 No such user"
		default:
			reply = "500 Command unrecognised"
		}
		if _, err := io.WriteString(c, reply+"\r\n"); err != nil {
			return false
		}
	}
}

// The sender must wait for the STARTTLS reply, even on refusal. Drop both
// read-ahead and queued bytes before replying. Bound the drain by time and volume.
func discardEarlyInput(c net.Conn, r *bufio.Reader, end time.Time) bool {
	r.Reset(c)
	if c.SetReadDeadline(time.Now().Add(2*time.Millisecond)) != nil {
		return false
	}
	_, err := io.CopyN(io.Discard, c, 64<<10)
	return errors.Is(err, os.ErrDeadlineExceeded) && c.SetReadDeadline(end) == nil
}
