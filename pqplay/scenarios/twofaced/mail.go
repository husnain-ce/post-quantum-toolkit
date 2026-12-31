// SPDX-License-Identifier: Apache-2.0 OR MIT

package twofaced

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"strings"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

type mailServer struct {
	config    *tls.Config
	available bool
}

func mail(available, hybrid bool) factory {
	return func(lab *play.Lab) (play.Handler, error) {
		cfg, err := serverConfig(lab, "")
		if err != nil {
			return nil, err
		}
		if !hybrid {
			cfg = classical(cfg)
		}
		return mailServer{cfg, available}, nil
	}
}

func (s mailServer) Serve(c net.Conn) {
	reply := func(line string) error {
		_, err := io.WriteString(c, line+"\r\n")
		return err
	}
	if reply("220 localhost ESMTP") != nil {
		return
	}
	r := bufio.NewReaderSize(c, 512)
	var offered bool
	var secure *tls.Conn
	for range 32 {
		line, err := r.ReadSlice('\n')
		if err != nil || len(line) < 2 || line[len(line)-2] != '\r' {
			return
		}
		verb, arg, _ := strings.Cut(string(line[:len(line)-2]), " ")
		switch strings.ToUpper(verb) {
		case "EHLO":
			// Dotted host names qualify. Bare names and address literals do not.
			host, domain, dotted := strings.Cut(arg, ".")
			offered = secure == nil && dotted && host != "" && domain != "" && !strings.HasPrefix(arg, "[")
			if offered {
				err = reply("250-localhost\r\n250 STARTTLS")
			} else {
				err = reply("250 localhost")
			}
		case "HELO":
			offered = false
			err = reply("250 localhost")
		case "STARTTLS":
			switch {
			case arg != "":
				err = reply("501 STARTTLS takes no arguments")
			case !offered:
				err = reply("503 STARTTLS not offered")
			case !s.available:
				err = reply("454 TLS temporarily unavailable")
			default:
				if reply("220 Ready to start TLS") != nil {
					return
				}
				// Discard any buffered plaintext and forget the previous EHLO.
				secure = tls.Server(c, s.config)
				if secure.Handshake() != nil {
					return
				}
				defer secure.Close()
				c = secure
				r.Reset(c)
				offered = false
			}
		case "QUIT":
			if reply("221 Goodbye") == nil && secure != nil && secure.CloseWrite() == nil {
				// Allow the peer to return close_notify before closing the transport.
				r.ReadByte()
			}
			return
		case "NOOP", "RSET":
			err = reply("250 OK")
		case "MAIL":
			err = reply("550 Mail not accepted")
		default:
			err = reply("500 Command not recognised")
		}
		if err != nil {
			return
		}
	}
}
