// SPDX-License-Identifier: Apache-2.0 OR MIT

package verify

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"slices"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

const (
	sntrup       = "sntrup761x25519-sha512"
	sntrupVendor = sntrup + "@openssh.com"
)

func sshChecks() []check {
	return []check{
		sshCheck(play.QSSHPQFirst, ssh.SupportedAlgorithms().KeyExchanges),
		sshCheck(play.QSSHMLKEM, []string{ssh.KeyExchangeMLKEM768X25519}),
		sshCheck(play.QSSHSHA1, []string{ssh.InsecureKeyExchangeDH14SHA1, ssh.InsecureKeyExchangeDH1SHA1, ssh.InsecureKeyExchangeDHGEXSHA1}),
	}
}

func sshCheck(q play.Question, exchanges []string) check {
	return check{q, func(conn net.Conn, o Observations) (Answer, string) {
		c := &sshTransport{Conn: conn}
		cfg := &ssh.ClientConfig{
			Config:            ssh.Config{KeyExchanges: exchanges},
			HostKeyAlgorithms: ssh.SupportedAlgorithms().HostKeys,
			// These are transient lab keys. The library checks the signature
			// before calling us. Do not authenticate or open a channel.
			HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error {
				c.verified = true
				return nil
			},
		}
		if q != play.QSSHPQFirst {
			cfg.HostKeyAlgorithms = append(cfg.HostKeyAlgorithms, ssh.KeyAlgoRSA)
		}
		client, _, _, err := ssh.NewClientConn(c, play.Host, cfg)
		if client != nil {
			client.Close()
		}
		offer, failed, ok := c.offer()
		if !ok {
			return NoAnswer, "no complete SSH KEXINIT"
		}
		has := func(k string) bool { return slices.Contains(offer.Exchanges, k) }
		hasSntrup := has(sntrup) || has(sntrupVendor)
		offer.recordLists(o)
		if hasSntrup {
			o.add(play.QSSHSntrup, NoAnswer, "sntrup offered, exchange unavailable in this client")
		} else {
			o.add(play.QSSHSntrup, No, "neither sntrup name in KEXINIT")
		}

		// OpenSSH prefers ML-KEM, then the two sntrup names, then
		// classical exchanges. The library cannot perform sntrup.
		mlkem := has(ssh.KeyExchangeMLKEM768X25519)
		if q == play.QSSHPQFirst && !mlkem && hasSntrup {
			return NoAnswer, "OpenSSH would try sntrup before a classical exchange"
		}
		a, detail := NoAnswer, "key exchange did not finish"
		switch {
		case !slices.ContainsFunc(exchanges, has) && !(q == play.QSSHPQFirst && has("curve25519-sha256@libssh.org")):
			if q == play.QSSHPQFirst {
				return refused, "no matching exchange in KEXINIT"
			}
			a, detail = No, "no matching exchange in KEXINIT"
		case errors.Is(err, errTransportComplete):
			a, detail = Yes, "completed SSH key exchange"
			if q == play.QSSHPQFirst {
				a = answer(mlkem)
			}
			for _, k := range exchanges {
				if has(k) {
					detail += " with " + k
					break
				}
			}
		case failed:
			return refused, "server disconnected with SSH_DISCONNECT_KEY_EXCHANGE_FAILED"
		}
		return a, detail
	}}
}

// A name in either direction proves an offer. A negative needs both
// lists, even if the client selected a different cipher or MAC.
func (offer sshOffer) recordLists(o Observations) {
	record := func(q play.Question, name string, lists ...[]string) {
		complete := true
		for _, list := range lists {
			if slices.Contains(list, name) {
				o.add(q, Yes, "KEXINIT includes "+name)
				return
			}
			complete = complete && len(list) > 0
		}
		if complete {
			o.add(q, No, "KEXINIT omits "+name)
		} else {
			o.add(q, NoAnswer, "incomplete SSH algorithm lists")
		}
	}
	record(play.QSSHHostRSA1, ssh.KeyAlgoRSA, offer.HostKeys)
	record(play.QSSHAES128CBC, ssh.InsecureCipherAES128CBC, offer.EncryptOut, offer.EncryptIn)
	record(play.QSSHHostDSA, ssh.InsecureKeyAlgoDSA, offer.HostKeys)
	record(play.QSSHHMACSHA196, ssh.InsecureHMACSHA196, offer.MACOut, offer.MACIn)
	record(play.QSSHHostEd25519, ssh.KeyAlgoED25519, offer.HostKeys)
	record(play.QSSHGroup1, ssh.InsecureKeyExchangeDH1SHA1, offer.Exchanges)
}

func summariseSSH(o Observations) {
	// An advertised sntrup name cannot be ruled out by a different list
	// on another connection. This client cannot complete that exchange.
	s := o[play.QSSHSntrup]
	if s.Missing > 0 {
		s.Answer = NoAnswer
		o[play.QSSHSntrup] = s
	}
	v := o[play.QSSHMLKEM]
	if v.Yes == 0 {
		if ordinary := o[play.QSSHPQFirst]; ordinary.Yes > 0 {
			v = ordinary
			v.Answer = Yes
		} else if s.Answer == NoAnswer {
			v = s
		}
	}
	o[play.QSSHPQ] = v
}

// Keep a bounded copy of the public offer. It is the only way to see
// alternatives which x/crypto/ssh does not implement or did not select.
type sshTransport struct {
	net.Conn
	mu                 sync.Mutex
	prefix             []byte
	verified, sentKeys bool
}

func (c *sshTransport) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.prefix = append(c.prefix, p[:min(n, 65536-len(c.prefix))]...)
	c.mu.Unlock()
	return n, err
}

var errTransportComplete = errors.New("SSH transport completed")

func (c *sshTransport) Write(p []byte) (int, error) {
	// After signature verification the library flushes SSH_MSG_NEWKEYS,
	// waits for its peer's NEWKEYS, then writes a service request. Stop
	// before that request. A signature alone is insufficient evidence.
	if c.sentKeys {
		return 0, errTransportComplete
	}
	if c.verified && len(p) >= 6 && p[5] == 21 {
		c.sentKeys = true
	}
	return c.Conn.Write(p)
}

// RFC 4253 section 7.1, decoded by the library's message decoder.
type sshOffer struct {
	Cookie                                   [16]byte `sshtype:"20"`
	Exchanges, HostKeys                      []string
	EncryptOut, EncryptIn, MACOut, MACIn     []string
	CompressOut, CompressIn, LangOut, LangIn []string
	Guess                                    bool
	Reserved                                 uint32
}

func (c *sshTransport) offer() (offer sshOffer, failed, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.prefix
	for {
		line, rest, ok := bytes.Cut(p, []byte{'\n'})
		if !ok {
			return offer, false, false
		}
		p = rest
		if bytes.HasPrefix(line, []byte("SSH-")) {
			break
		}
	}
	payload, rest := sshPacket(p)
	if ssh.Unmarshal(payload, &offer) != nil {
		return offer, false, false
	}
	// RFC 4253 section 11.1. A complete plaintext disconnect with reason
	// 3 after the proposals is evidence of a failed exchange. Neither a
	// truncated packet nor a bare close supplies that evidence.
	var disconnect struct {
		Reason            uint32 `sshtype:"1"`
		Message, Language string
	}
	payload, _ = sshPacket(rest)
	failed = ssh.Unmarshal(payload, &disconnect) == nil && disconnect.Reason == 3
	return offer, failed, true
}

func sshPacket(p []byte) (payload, rest []byte) {
	if len(p) < 6 {
		return nil, nil
	}
	n := int(binary.BigEndian.Uint32(p[:4])) + 4
	pad := int(p[4])
	if n > len(p) || pad < 4 || n < pad+6 || n%8 != 0 {
		return nil, nil
	}
	return p[5 : n-pad], p[n:]
}
