// SPDX-License-Identifier: Apache-2.0 OR MIT

package sshd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// OpenSSH_10.6p1, independent of the server configurations.
var openSSH = []string{
	"mlkem768x25519-sha256",
	"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
	"curve25519-sha256", "curve25519-sha256@libssh.org",
	"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
	"diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512",
	"diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256",
}

func TestCatalogue(t *testing.T) {
	ids := []string{
		"ssh-mlkem", "ssh-sntrup", "ssh-sntrup-openssh", "ssh-classical",
		"ssh-mlkem-last", "ssh-sha1-mixed", "ssh-sha1-only", "ssh-rsa-mixed",
		"ssh-rsa-sha2", "ssh-notice", "ssh-old-version", "ssh-modern-version",
		"ssh-mlkem-fails", "ssh-slow-banner", "ssh-early-drops",
		"ssh-cbc", "ssh-no-cbc", "ssh-dsa", "ssh-no-dsa",
		"ssh-short-mac", "ssh-no-short-mac", "ssh-ed25519", "ssh-rsa-only",
		"ssh-group1", "ssh-no-group1",
	}
	list := All()
	for _, err := range play.Check(list) {
		t.Error(err)
	}
	if len(list) != len(ids) {
		t.Fatalf("got %d scenarios, want %d", len(list), len(ids))
	}
	for i, s := range list {
		if s.ID != ids[i] || s.Number != 500+i || s.Family != "ssh" || s.Protocol != play.SSH {
			t.Errorf("want SSH scenario %d %s, got %d %s (%s, %s)", 500+i, ids[i], s.Number, s.ID, s.Family, s.Protocol)
		}
	}
}

func serve(t *testing.T, lab *play.Lab, s play.Scenario) *play.Memory {
	t.Helper()
	h, err := s.New(lab)
	if err != nil {
		t.Fatal(err)
	}
	m := play.NewMemory()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		play.ServeListener(ctx, m, h)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return m
}

func dial(t *testing.T, m *play.Memory) net.Conn {
	t.Helper()
	c, err := m.Dial()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return c
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

type client struct {
	listener *play.Memory
	retry    bool
	key      ssh.Signer
}

// Retry only a clean close before any bytes, and only in the drop scenario.
func (cl client) connect(t *testing.T) net.Conn {
	t.Helper()
	for range 20 {
		c := dial(t, cl.listener)
		if !cl.retry {
			return c
		}
		r := bufio.NewReader(c)
		if _, err := r.Peek(1); err == nil {
			return bufferedConn{c, r}
		} else if err != io.EOF {
			t.Fatal(err)
		}
		c.Close()
	}
	t.Fatal("all connections dropped")
	return nil
}

// Decode the server's unencrypted packets independently of its packet writer.
func readPacket(t *testing.T, r io.Reader) []byte {
	t.Helper()
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		t.Fatal(err)
	}
	if n < 12 || n > 34996 || (n+4)%8 != 0 {
		t.Fatalf("invalid SSH packet length %d", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		t.Fatal(err)
	}
	pad := int(b[0])
	if pad < 4 || pad+2 > len(b) {
		t.Fatalf("invalid padding length %d", pad)
	}
	return b[1 : len(b)-pad]
}

type kexInit struct {
	Cookie                                                                  [16]byte `sshtype:"20"`
	Kex, Host, EncOut, EncIn, MACOut, MACIn, ZipOut, ZipIn, LangOut, LangIn []string
	Follows                                                                 bool
	Reserved                                                                uint32
}

func (cl client) proposal(t *testing.T, number int, offer []string) kexInit {
	t.Helper()
	start := time.Now()
	c := cl.connect(t)
	defer c.Close()
	if _, err := io.WriteString(c, "SSH-2.0-client\r\n"); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(c)
	if number == 509 {
		for _, want := range []string{"Welcome to the test service.\r\n", "Logins are disabled.\r\n"} {
			if line, err := r.ReadString('\n'); err != nil || line != want {
				t.Fatalf("notice %q, %v", line, err)
			}
		}
	}
	line, err := r.ReadString('\n')
	if number == 513 && time.Since(start) != 2*time.Second {
		t.Errorf("waited %s for the banner", time.Since(start))
	}
	if err != nil || !strings.HasPrefix(line, "SSH-2.0-") || !strings.HasSuffix(line, "\r\n") {
		t.Fatalf("version %q, %v", line, err)
	}
	if number == 510 && line != "SSH-2.0-OpenSSH_7.6p1\r\n" || number == 511 && line != "SSH-2.0-OpenSSH_10.6p1\r\n" {
		t.Errorf("wrong OpenSSH version %q", line)
	}
	var msg kexInit
	if err := ssh.Unmarshal(readPacket(t, r), &msg); err != nil {
		t.Fatal(err)
	}
	if msg.Follows || msg.Reserved != 0 {
		t.Fatalf("unexpected guess or reserved bits in KEXINIT")
	}
	if offer == nil {
		return msg
	}

	// x/crypto cannot offer sntrup. Make a matching proposal, then require
	// an explicit key exchange failure before either side sends a key share.
	ours := kexInit{
		Kex: offer, Host: []string{"ssh-ed25519"},
		EncOut: []string{"aes128-ctr"}, EncIn: []string{"aes128-ctr"},
		MACOut: []string{"hmac-sha2-256"}, MACIn: []string{"hmac-sha2-256"},
		ZipOut: []string{"none"}, ZipIn: []string{"none"},
	}
	rand.Read(ours.Cookie[:])
	if err := writePacket(c, ssh.Marshal(&ours)); err != nil {
		t.Fatal(err)
	}
	var end struct {
		Code           uint32 `sshtype:"1"`
		Text, Language string
	}
	if err := ssh.Unmarshal(readPacket(t, r), &end); err != nil || end.Code != 3 || end.Text == "" {
		t.Fatalf("want SSH_DISCONNECT_KEY_EXCHANGE_FAILED, got %+v, %v", end, err)
	}
	if _, err := r.ReadByte(); err != io.EOF {
		t.Fatalf("want close after disconnect, got %v", err)
	}
	return msg
}

type result struct {
	ssh.NegotiatedAlgorithms
	publicKey  []byte
	disconnect bool
}

// Reaching the authentication callback proves that both sides have
// installed keys and exchanged encrypted messages. Check the login refusal
// separately so it cannot be mistaken for a failed exchange.
func (cl client) exchange(t *testing.T, kex []string, host string) result {
	t.Helper()
	var got result
	var tried []string
	conf := &ssh.ClientConfig{
		Config: ssh.Config{KeyExchanges: kex},
		User:   "test",
		Auth:   []ssh.AuthMethod{ssh.PublicKeys(cl.key)},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got.publicKey = key.Marshal()
			return nil
		},
		AuthCallback: func(ctx *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
			got.NegotiatedAlgorithms = ctx.Algorithms
			tried = ctx.TriedMethods
			return nil, nil
		},
	}
	if host != "" {
		conf.HostKeyAlgorithms = []string{host}
	}
	conn, _, _, err := ssh.NewClientConn(cl.connect(t), play.Host, conf)
	if err == nil {
		conn.Close()
		t.Fatal("login succeeded")
	}
	var mismatch *ssh.AlgorithmNegotiationError
	if errors.As(err, &mismatch) && mismatch.What == "key exchange" {
		return result{}
	}
	if strings.Contains(err.Error(), "ssh: disconnect, reason 3:") {
		if got.KeyExchange != "" || got.publicKey != nil {
			t.Fatal("key exchange failure after receiving host key")
		}
		return result{disconnect: true}
	}
	if !strings.Contains(err.Error(), "unable to authenticate") || !slices.Equal(tried, []string{"none", "publickey"}) ||
		got.KeyExchange == "" || got.publicKey == nil {
		t.Fatalf("exchange %v, host %q, methods %v: %v", kex, host, tried, err)
	}
	if host != "" && got.HostKey != host {
		t.Fatalf("got %s signature, wanted %s", got.HostKey, host)
	}
	return got
}

// Check the complete advertised lists, including the Curve25519 alias
// and server-side strict KEX extension added by x/crypto.
func checkLists(t *testing.T, number int, msg kexInit) {
	t.Helper()
	const (
		kem    = "mlkem768x25519-sha256"
		curves = "curve25519-sha256,curve25519-sha256@libssh.org"
		dh     = "diffie-hellman-group14-sha1"
		strict = ",kex-strict-s-v00@openssh.com"
	)
	kex := kem + "," + curves + strict
	host := "ssh-ed25519"
	switch number {
	case 501:
		kex = "sntrup761x25519-sha512"
	case 502:
		kex = "sntrup761x25519-sha512@openssh.com"
	case 503:
		kex = curves + strict
	case 504:
		kex = curves + "," + kem + strict
	case 505:
		kex = kem + "," + curves + "," + dh + strict
	case 506:
		kex = dh + strict
	case 507:
		host = "rsa-sha2-256,rsa-sha2-512,ssh-rsa"
	case 508:
		host = "rsa-sha2-256,rsa-sha2-512"
	case 511:
		kex = "diffie-hellman-group14-sha256," + dh + strict
	case 512:
		kex = kem
	}
	if strings.Join(msg.Kex, ",") != kex || strings.Join(msg.Host, ",") != host {
		t.Fatalf("got %v and %v, want %s and %s", msg.Kex, msg.Host, kex, host)
	}
	if !slices.Contains(msg.EncOut, "aes128-ctr") || !slices.Contains(msg.EncIn, "aes128-ctr") ||
		!slices.Contains(msg.MACOut, "hmac-sha2-256") || !slices.Contains(msg.MACIn, "hmac-sha2-256") ||
		!slices.Contains(msg.ZipOut, "none") || !slices.Contains(msg.ZipIn, "none") {
		t.Fatal("no matching transport for the test client")
	}
}

func TestFacts(t *testing.T) {
	lab, err := play.NewLab()
	if err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range All() {
		t.Run(s.ID, func(t *testing.T) {
			run := func(t *testing.T) {
				cl := client{listener: serve(t, lab, s), retry: s.Number == 514, key: key}
				if s.Number >= 515 {
					checkOfferPair(t, cl, s)
					return
				}
				msg := cl.proposal(t, s.Number, nil)
				checkLists(t, s.Number, msg)
				cl.checkFacts(t, s, msg)
			}
			if s.Number == 513 {
				synctest.Test(t, run)
			} else {
				run(t)
			}
		})
	}
}

func (cl client) checkFacts(t *testing.T, s play.Scenario, msg kexInit) {
	t.Helper()
	const kem = "mlkem768x25519-sha256"
	// Test each available exchange in isolation. Only a matching offer
	// followed by a completed exchange counts as support.
	accepts := func(name string) bool {
		t.Helper()
		got := cl.exchange(t, []string{name}, "")
		fails := s.Number == 512 && name == kem
		offered := slices.Contains(msg.Kex, name)
		if got.disconnect != fails || (got.KeyExchange == name) != (offered && !fails) {
			t.Fatalf("exchange %s: offered %t, negotiated %q, disconnect %t", name, offered, got.KeyExchange, got.disconnect)
		}
		return got.KeyExchange == name
	}
	ml := accepts(kem)
	sha1 := false
	for _, name := range []string{"diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1"} {
		if accepts(name) {
			sha1 = true
		}
	}
	if slices.Contains(msg.Kex, "curve25519-sha256") {
		accepts("curve25519-sha256")
	}

	var selected string
	for _, name := range openSSH {
		if slices.Contains(msg.Kex, name) {
			selected = name
			break
		}
	}
	var negotiated string
	if strings.HasPrefix(selected, "sntrup") {
		// Each spelling occurs alone. Test it alone and in client order.
		for _, offer := range [][]string{{selected}, openSSH} {
			checkLists(t, s.Number, cl.proposal(t, s.Number, offer))
		}
	} else {
		// x/crypto filters unsupported names from openSSH, none of
		// which overlap this server's list.
		got := cl.exchange(t, openSSH, "")
		negotiated = got.KeyExchange
		if s.Number == 512 {
			if !got.disconnect {
				t.Fatal("expected a key exchange disconnect")
			}
		} else if negotiated != selected {
			t.Fatalf("OpenSSH order: got %q, want %q", negotiated, selected)
		}
	}

	if slices.Contains(msg.Host, "rsa-sha2-256") {
		var key []byte
		for _, algo := range msg.Host {
			got := cl.exchange(t, []string{kem}, algo)
			if got.HostKey != algo || key != nil && !bytes.Equal(key, got.publicKey) {
				t.Fatalf("signature %s did not use the same RSA key", algo)
			}
			key = got.publicKey
		}
		pub, err := ssh.ParsePublicKey(key)
		if err != nil || pub.Type() != "ssh-rsa" {
			t.Fatalf("expected an RSA public key, got %v, %v", pub, err)
		}
	}

	// sntrup is either absent from the complete list or was refused
	// above, so ML-KEM is the only possible successful hybrid.
	observed := map[play.Question]bool{
		play.QSSHPQ: ml, play.QSSHPQFirst: negotiated == kem,
		play.QSSHMLKEM: ml, play.QSSHSntrup: false,
		play.QSSHSHA1: sha1, play.QSSHHostRSA1: slices.Contains(msg.Host, "ssh-rsa"),
	}
	for _, fact := range s.Facts {
		yes, ok := observed[fact.Question]
		want := play.No
		if yes {
			want = play.Yes
		}
		if !ok || fact.Answer != want {
			t.Errorf("%s: fact %s, observed %s", fact.Question, fact.Answer, want)
		}
		delete(observed, fact.Question)
	}
	if len(observed) != 0 {
		t.Errorf("missing facts: %v", observed)
	}
}

func TestDropsRepeatPerHandler(t *testing.T) {
	lab, err := play.NewLab()
	if err != nil {
		t.Fatal(err)
	}
	sequence := func() string {
		m := serve(t, lab, All()[14])
		var sequence strings.Builder
		for range 32 {
			c := dial(t, m)
			line, err := bufio.NewReader(c).ReadString('\n')
			c.Close()
			switch {
			case err == io.EOF && line == "":
				sequence.WriteByte('-')
			case err == nil && strings.HasPrefix(line, "SSH-2.0-"):
				sequence.WriteByte('+')
			default:
				t.Fatalf("unexpected version %q, %v", line, err)
			}
		}
		return sequence.String()
	}
	if a, b := sequence(), sequence(); a != b || !strings.Contains(a, "-") || !strings.Contains(a, "+") {
		t.Errorf("expected the same mix of drops and replies, got %q and %q", a, b)
	}
}

// Read each list before attempting an exchange. On another connection,
// confirm that even a matching client gets a disconnect before NEWKEYS.
func checkOfferPair(t *testing.T, cl client, s play.Scenario) {
	t.Helper()
	m := cl.proposal(t, s.Number, nil)
	if !cl.exchange(t, []string{"curve25519-sha256"}, "").disconnect {
		t.Fatal("expected a disconnect before the exchange finished")
	}
	kex, host, cipher, mac := "curve25519-sha256,diffie-hellman-group14-sha256", "ssh-ed25519", "aes128-ctr", "hmac-sha2-256"
	var question play.Question
	switch s.Number {
	case 515, 516:
		question = "ssh.cipher.aes128-cbc"
		if s.Number == 515 {
			cipher += ",aes128-cbc"
		}
	case 517, 518:
		question = "ssh.hostkey.ssh-dss"
		if s.Number == 517 {
			host += ",ssh-dss"
		}
	case 519, 520:
		question = "ssh.mac.hmac-sha1-96"
		if s.Number == 519 {
			mac += ",hmac-sha1-96"
		}
	case 521, 522:
		question = "ssh.hostkey.ssh-ed25519"
		host = "rsa-sha2-256,rsa-sha2-512"
		if s.Number == 521 {
			host += ",ssh-ed25519"
		}
	case 523, 524:
		question = "ssh.kex.group1-sha1"
		if s.Number == 523 {
			kex += ",diffie-hellman-group1-sha1"
		}
	default:
		t.Fatal("unrecognised pair", s.Number)
	}
	if strings.Join(m.Kex, ",") != kex || strings.Join(m.Host, ",") != host ||
		strings.Join(m.EncIn, ",") != cipher || strings.Join(m.EncOut, ",") != cipher ||
		strings.Join(m.MACIn, ",") != mac || strings.Join(m.MACOut, ",") != mac {
		t.Fatalf("unexpected offer %+v", m)
	}
	info, ok := play.Lookup(question)
	if !ok || !strings.Contains(info.Text, "offer") || strings.Contains(info.Text, "accept") ||
		!slices.Equal(info.Protocols, []play.Protocol{play.SSH}) {
		t.Errorf("expected an SSH offer question for %s, got %+v", question, info)
	}
	want := play.No
	if s.Number%2 == 1 {
		want = play.Yes
	}
	if len(s.Facts) != 1 || s.Facts[0].Question != question || s.Facts[0].Answer != want {
		t.Errorf("want %s = %s, got %+v", question, want, s.Facts)
	}
}
