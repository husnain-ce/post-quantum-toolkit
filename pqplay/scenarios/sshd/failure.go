// SPDX-License-Identifier: Apache-2.0 OR MIT

package sshd

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"

	"golang.org/x/crypto/ssh"
)

// SSH_MSG_KEXINIT, RFC 4253 section 7.1. Each pair is in client-to-server,
// server-to-client order.
type proposal struct {
	Cookie                       [16]byte `sshtype:"20"`
	Exchanges, HostKeys          []string
	CipherCS, CipherSC           []string
	MACCS, MACSC                 []string
	CompressionCS, CompressionSC []string
	LanguageCS, LanguageSC       []string
	Guess                        bool
	Reserved                     uint32
}

// These servers stop before computing a shared secret or sending NEWKEYS.
func failedExchange(exchanges ...string) proposal {
	return proposal{
		Exchanges: exchanges, HostKeys: []string{ssh.KeyAlgoED25519},
		CipherCS: []string{ssh.CipherAES128CTR}, CipherSC: []string{ssh.CipherAES128CTR},
		MACCS: []string{ssh.HMACSHA256}, MACSC: []string{ssh.HMACSHA256},
		CompressionCS: []string{"none"}, CompressionSC: []string{"none"},
	}
}

// Use a value receiver so each connection has its own random cookie.
func (msg proposal) Serve(c net.Conn) {
	if _, err := io.WriteString(c, "SSH-2.0-pqplay\r\n"); err != nil {
		return
	}
	r := bufio.NewReaderSize(c, 255)
	line, err := r.ReadSlice('\n')
	if err != nil || !bytes.HasPrefix(line, []byte("SSH-2.0-")) {
		return
	}

	rand.Read(msg.Cookie[:])
	if err := writePacket(c, ssh.Marshal(&msg)); err != nil || !consumePacket(r, 20) {
		return
	}
	// The sntrup cases end at the proposals. For the other cases let
	// a matching client finish its initial write so the disconnect is
	// readable even on an unbuffered transport. All use message 30.
	if (msg.Exchanges[0] == mlkem || msg.Exchanges[0] == curve) && !consumePacket(r, 30) {
		return
	}
	disconnect := struct {
		Reason   uint32 `sshtype:"1"`
		Message  string
		Language string
	}{Reason: 3, Message: "Key exchange failed", Language: "en"}
	writePacket(c, ssh.Marshal(&disconnect))
}

// RFC 4253 section 6. Before encryption, packets align to eight bytes
// and include at least four bytes of random padding.
func writePacket(w io.Writer, payload []byte) error {
	padding := 4 + (8-(5+len(payload)+4)%8)%8
	packet := make([]byte, 5+len(payload)+padding)
	binary.BigEndian.PutUint32(packet, uint32(len(packet)-4))
	packet[4] = byte(padding)
	copy(packet[5:], payload)
	rand.Read(packet[5+len(payload):])
	_, err := w.Write(packet)
	return err
}

// Bound the packet before discarding its contents, including any key share.
func consumePacket(r io.Reader, want byte) bool {
	var header [6]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return false
	}
	size := binary.BigEndian.Uint32(header[:])
	padding := uint32(header[4])
	if size < 12 || size > 35000-4 || (size+4)%8 != 0 || padding < 4 || padding+2 > size || header[5] != want {
		return false
	}
	_, err := io.CopyN(io.Discard, r, int64(size)-2)
	return err == nil
}
