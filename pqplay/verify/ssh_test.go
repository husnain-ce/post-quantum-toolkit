// SPDX-License-Identifier: Apache-2.0 OR MIT

package verify

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios/sshd"
)

func TestSSH(t *testing.T) {
	lab := labFor(t)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name          string
		kex           []string
		key           any
		pq, sha1, rsa Answer
	}{
		{"classical", []string{ssh.KeyExchangeCurve25519}, key, No, No, No},
		{"hybrid after classical", []string{ssh.KeyExchangeCurve25519, ssh.KeyExchangeMLKEM768X25519}, key, Yes, No, No},
		{"legacy and modern", []string{ssh.InsecureKeyExchangeDH14SHA1, ssh.KeyExchangeCurve25519}, rsaKey, No, Yes, Yes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signer, err := ssh.NewSignerFromKey(tc.key)
			if err != nil {
				t.Fatal(err)
			}
			cfg := &ssh.ServerConfig{Config: ssh.Config{KeyExchanges: tc.kex}, NoClientAuth: true}
			cfg.AddHostKey(signer)
			o := observe(t, lab, play.SSH, func(c net.Conn) {
				if s, _, _, err := ssh.NewServerConn(c, cfg); err == nil {
					s.Close()
					t.Error("client went beyond key exchange")
				}
			})
			want(t, o, tc.pq, play.QSSHPQ, play.QSSHPQFirst, play.QSSHMLKEM)
			want(t, o, tc.sha1, play.QSSHSHA1)
			want(t, o, tc.rsa, play.QSSHHostRSA1)
			want(t, o, No, play.QSSHSntrup)
		})
	}
}

func TestSSHOfferWithoutExchange(t *testing.T) {
	lab := labFor(t)
	for _, kex := range []string{"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", ssh.KeyExchangeMLKEM768X25519} {
		t.Run(kex, func(t *testing.T) {
			// Send only a public KEXINIT. There is no completed handshake.
			payload := ssh.Marshal(struct {
				Cookie                                     [16]byte `sshtype:"20"`
				Kex, Host, Out, In, MO, MI, CO, CI, LO, LI string
				Guess                                      bool
				Reserved                                   uint32
			}{Kex: kex, Host: "rsa-sha2-256", Out: "aes128-ctr", In: "aes128-ctr", MO: "hmac-sha2-256", MI: "hmac-sha2-256", CO: "none", CI: "none"})
			pad := 4 + (8-(5+len(payload)+4)%8)%8
			packet := binary.BigEndian.AppendUint32(nil, uint32(len(payload)+1+pad))
			packet = append(packet, byte(pad))
			packet = append(packet, payload...)
			packet = append(packet, make([]byte, pad)...)
			o := observe(t, lab, play.SSH, func(c net.Conn) {
				io.WriteString(c, "SSH-2.0-lab\r\n")
				var b [1]byte
				for b[0] != '\n' {
					if _, err := io.ReadFull(c, b[:]); err != nil {
						return
					}
				}
				if _, err := io.ReadFull(c, b[:]); err != nil {
					return
				}
				c.Write(packet)
			})
			want(t, o, No, play.QSSHHostRSA1, play.QSSHSHA1)
			want(t, o, NoAnswer, play.QSSHPQFirst, play.QSSHPQ)
			if kex == ssh.KeyExchangeMLKEM768X25519 {
				want(t, o, NoAnswer, play.QSSHMLKEM)
				want(t, o, No, play.QSSHSntrup)
			} else {
				want(t, o, NoAnswer, play.QSSHSntrup)
				want(t, o, No, play.QSSHMLKEM)
			}
		})
	}
}

func TestSSHDisconnect(t *testing.T) {
	packet := func(payload []byte) []byte {
		padding := 4 + (8-(5+len(payload)+4)%8)%8
		p := binary.BigEndian.AppendUint32(nil, uint32(len(payload)+1+padding))
		p = append(p, byte(padding))
		p = append(p, payload...)
		return append(p, make([]byte, padding)...)
	}
	kex := packet(ssh.Marshal(&sshOffer{Exchanges: []string{ssh.KeyExchangeMLKEM768X25519}}))
	for _, tc := range []struct {
		reason uint32
		cut    int
		want   bool
	}{{3, 0, true}, {3, 1, false}, {11, 0, false}} {
		end := packet(ssh.Marshal(&struct {
			Reason            uint32 `sshtype:"1"`
			Message, Language string
		}{tc.reason, "failure", "en"}))
		p := append([]byte("SSH-2.0-test\r\n"), kex...)
		c := &sshTransport{prefix: append(p, end[:len(end)-tc.cut]...)}
		if _, failed, ok := c.offer(); !ok || failed != tc.want {
			t.Errorf("reason %d cut %d, got offer %t, failed %t", tc.reason, tc.cut, ok, failed)
		}
	}
}

func TestSSHOfferPairs(t *testing.T) {
	lab := labFor(t)
	var count int
	for _, s := range sshd.All() {
		if s.Number < 515 || s.Number > 524 {
			continue
		}
		count++
		t.Run(s.ID, func(t *testing.T) {
			o, err := ObserveLocal(t.Context(), lab, s.Protocol, s.New)
			if err != nil {
				t.Fatal(err)
			}
			if diff := Compare(s, o); len(diff) != 0 {
				t.Error(diff)
			}
			// Even the group 1 offer ends in a disconnect.
			want(t, o, No, play.QSSHSHA1, play.QSSHPQFirst)
			if o[play.QSSHPQFirst].Missing != 0 {
				t.Error("lost disconnect", o[play.QSSHPQFirst])
			}
			wrong := s
			wrong.Facts = slices.Clone(s.Facts)
			if wrong.Facts[0].Answer == play.Yes {
				wrong.Facts[0].Answer = play.No
			} else {
				wrong.Facts[0].Answer = play.Yes
			}
			if diff := Compare(wrong, o); len(diff) != 1 || diff[0].Kind != Contradiction {
				t.Error("opposite offer was not contradicted", diff)
			}
		})
	}
	if count != 10 {
		t.Fatalf("got %d SSH offer scenarios", count)
	}
}

func TestSSHOfferDirections(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		msg := sshOffer{
			EncryptOut: []string{"aes128-ctr", "aes128-cbc"}, EncryptIn: []string{"aes128-ctr"},
			MACOut: []string{"hmac-sha2-256"}, MACIn: []string{"hmac-sha1-96"},
			Exchanges: []string{"diffie-hellman-group14-sha1"},
		}
		if reverse {
			msg.EncryptIn, msg.EncryptOut = msg.EncryptOut, msg.EncryptIn
			msg.MACIn, msg.MACOut = msg.MACOut, msg.MACIn
		}
		o := Observations{}
		msg.recordLists(o)
		want(t, o, Yes, play.QSSHAES128CBC, play.QSSHHMACSHA196)
		want(t, o, No, play.QSSHGroup1)
		want(t, o, NoAnswer, play.QSSHHostDSA, play.QSSHHostEd25519)
	}
	o := Observations{}
	sshOffer{EncryptOut: []string{"aes128-ctr"}, MACIn: []string{"hmac-sha2-256"}}.recordLists(o)
	want(t, o, NoAnswer, play.QSSHAES128CBC, play.QSSHHMACSHA196)
}
