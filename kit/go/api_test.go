// SPDX-License-Identifier: Apache-2.0 OR MIT

package hfc

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// With milliseconds, a file from the future would look old.
func TestOpenRefusesMilliseconds(t *testing.T) {
	s := newSetup(t, HybridX25519, false, 1)
	file, err := Seal([]byte("hello"), s.seal)
	if err != nil {
		t.Fatal(err)
	}
	s.open.Now = time.Unix(time.Now().UnixMilli(), 0)
	if _, err := Open(file, s.open); KindOf(err) != BadArgument {
		t.Error(err)
	}
}

func TestSealRefusesWrongCalls(t *testing.T) {
	plain := newSetup(t, HybridX25519, false, 1)
	signed := newSetup(t, HybridX25519, true, 1)
	other := newSetup(t, Pure1024, true, 1)
	crowd := newSetup(t, HybridX25519, false, 65)
	cases := []struct {
		name string
		from setup
		edit func(*SealOptions)
		want Kind
	}{
		{"no policy", plain, func(o *SealOptions) { o.Policy = nil }, BadArgument},
		{"unknown purpose", plain, func(o *SealOptions) { o.Purpose = "other" }, NotAllowed},
		{"no recipient", plain, func(o *SealOptions) { o.To = nil }, BadArgument},
		{"nil recipient", plain, func(o *SealOptions) { o.To = []*EncryptionKey{nil} }, BadArgument},
		{"empty recipient", plain, func(o *SealOptions) { o.To = []*EncryptionKey{{}} }, BadArgument},
		{"recipient twice", plain, func(o *SealOptions) { o.To = append(o.To, o.To[0]) }, BadArgument},
		{"65 recipients", crowd, func(*SealOptions) {}, BadArgument},
		{"recipient of another suite", plain, func(o *SealOptions) { o.To = other.seal.To }, BadArgument},
		{"signer missing", signed, func(o *SealOptions) { o.Sign = nil }, BadArgument},
		{"signer empty", signed, func(o *SealOptions) { o.Sign = &SigningKey{} }, BadArgument},
		{"signer not wanted", plain, func(o *SealOptions) { o.Sign = signed.seal.Sign }, BadArgument},
		{"signer of another suite", signed, func(o *SealOptions) { o.Sign = other.seal.Sign }, BadArgument},
		{"over the limit", plain, func(o *SealOptions) { o.MaxPlaintext = 4 }, TooLarge},
		{"limit below zero", plain, func(o *SealOptions) { o.MaxPlaintext = -1 }, BadArgument},
		{"limit over 4 GiB", plain, func(o *SealOptions) { o.MaxPlaintext = 1<<32 + 1 }, BadArgument},
		{"time before 1970", plain, func(o *SealOptions) { o.Now = time.Unix(-5, 0) }, BadArgument},
		{"time 0", plain, func(o *SealOptions) { o.Now = time.Unix(0, 0) }, BadArgument},
		{"last second", plain, func(o *SealOptions) { o.Now = time.Unix(253402300799, 0) }, ""},
		{"time after the year 9999", plain, func(o *SealOptions) { o.Now = time.Unix(253402300800, 0) }, BadArgument},
		{"time 2^53", plain, func(o *SealOptions) { o.Now = time.Unix(1<<53, 0) }, BadArgument},
		{"nothing wrong", signed, func(o *SealOptions) { o.MaxPlaintext = 5 }, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := c.from.seal
			c.edit(&o)
			file, err := Seal([]byte("hello"), o)
			if KindOf(err) != c.want || (err == nil) != (c.want == "") || (file == nil) != (err != nil) {
				t.Errorf("got %v, want kind %q", err, c.want)
			}
		})
	}
}

func TestOpenRefusesWrongCalls(t *testing.T) {
	s := newSetup(t, HybridX25519, true, 1)
	file := check[[]byte](t)(Seal([]byte("hello"), s.seal))
	for name, edit := range map[string]func(*OpenOptions){
		"no policy":    func(o *OpenOptions) { o.Policy = nil },
		"no key":       func(o *OpenOptions) { o.Key = nil },
		"empty key":    func(o *OpenOptions) { o.Key = &DecryptionKey{} },
		"nil signer":   func(o *OpenOptions) { o.Trust = []*VerificationKey{nil} },
		"wrong limit":  func(o *OpenOptions) { o.MaxPlaintext = -1 },
		"time of zero": func(o *OpenOptions) { o.Now = time.Unix(0, 0) },
	} {
		o := s.open
		edit(&o)
		if got, err := Open(file, o); KindOf(err) != BadArgument || got != nil {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestInspectNeedsNoKey(t *testing.T) {
	s := newSetup(t, HybridP384, true, 2)
	s.seal.Now = time.Unix(1_800_000_000, 0)
	file := check[[]byte](t)(Seal(nil, s.seal))
	h := check[*UnverifiedHeader](t)(Inspect(file))
	if h.Suite != HybridP384 || h.Purpose != "archive" || !h.Time.Equal(s.seal.Now) || h.PolicyVersion != 1 ||
		h.Signer != s.seal.Sign.Public().ID() || len(h.Recipients) != 2 {
		t.Errorf("wrong header: %+v", h)
	}
	if _, err := Inspect(file[:40]); KindOf(err) != BadFile {
		t.Errorf("got %v", err)
	}
}

// TestSecretsStayHidden prints a key in every way we could think of, also as a
// field that fmt reaches only through reflection.
func TestSecretsStayHidden(t *testing.T) {
	for _, suite := range suiteNames {
		dec := check[*DecryptionKey](t)(GenerateDecryptionKey(suite))
		sig := check[*SigningKey](t)(GenerateSigningKey(suite))
		type holder struct {
			d *DecryptionKey
			s SigningKey
			D *DecryptionKey
		}
		h := holder{dec, *sig, dec}
		var out strings.Builder
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			fmt.Fprintf(&out, strings.Repeat(verb+"\n", 7), dec, sig, *dec, *sig, h, *dec.key, *sig.key)
		}
		text, err := json.Marshal([]any{dec, sig, *dec, *sig, h})
		if err != nil {
			t.Fatal(err)
		}
		out.Write(text)
		_, err = ParseSigningKey(dec.SecretText())
		fmt.Fprintf(&out, "%v %+v", err, err)
		_, err = ParseDecryptionKey(dec.SecretText()[:40])
		fmt.Fprintf(&out, "%v %+v", err, err)

		for name, secret := range map[string]string{"decryption": dec.SecretText(), "signing": sig.SecretText()} {
			data := secret[strings.LastIndex(secret, ".")+1:]
			raw, err := base64.RawURLEncoding.DecodeString(data)
			if err != nil {
				t.Fatal(err)
			}
			decimal := strings.Trim(fmt.Sprint(raw[:8]), "[]")
			for _, form := range []string{data[:12], hex.EncodeToString(raw[:8]), strings.ToUpper(hex.EncodeToString(raw[:8])), decimal, string(raw[:8]), fmt.Sprintf("%#v", raw[:4])[7:]} {
				if strings.Contains(out.String(), strings.TrimSuffix(form, "}")) {
					t.Errorf("%s: the %s key shows up when printed", suite, name)
				}
			}
		}
	}
}

func TestKeyTextComesBack(t *testing.T) {
	for _, suite := range suiteNames {
		dec := check[*DecryptionKey](t)(GenerateDecryptionKey(suite))
		sig := check[*SigningKey](t)(GenerateSigningKey(suite))
		if again := check[*DecryptionKey](t)(ParseDecryptionKey(dec.SecretText())); again.SecretText() != dec.SecretText() || again.Public().ID() != dec.Public().ID() {
			t.Error("another decryption key came back")
		}
		if again := check[*SigningKey](t)(ParseSigningKey(sig.SecretText())); again.SecretText() != sig.SecretText() || again.Public().ID() != sig.Public().ID() {
			t.Error("another signing key came back")
		}
	}
	if _, err := GenerateSigningKey("rsa"); KindOf(err) != BadArgument {
		t.Errorf("got %v", err)
	}
}

func TestNewPolicy(t *testing.T) {
	p := check[*Policy](t)(NewPolicy("archive", Pure1024, true))
	q := check[*Policy](t)(NewPolicy("archive", Pure1024, false))
	if !p.SignsAny() || q.SignsAny() {
		t.Error("the policy says the wrong thing about signatures")
	}
	if q.ID() == p.ID() {
		t.Error("two policies have the same ID")
	}
	if _, err := NewPolicy("Not a name", Pure1024, true); KindOf(err) != BadArgument {
		t.Errorf("got %v", err)
	}
}

// TestZeroX25519Key uses a public key that passes every check on its form, but
// whose exchange always gives zero.
func TestZeroX25519Key(t *testing.T) {
	s := newSetup(t, HybridX25519, false, 1)
	key := bytes.Clone(s.seal.To[0].key.Bytes)
	clear(key[len(key)-32:])
	const front = "hfc0.public-encryption.hybrid-x25519."
	sum := sha256.Sum256(append([]byte(front), key...))
	s.seal.To = []*EncryptionKey{check[*EncryptionKey](t)(ParseEncryptionKey(front + base64.RawURLEncoding.EncodeToString(append(key, sum[:4]...))))}
	if file, err := Seal(nil, s.seal); KindOf(err) != Failed || file != nil {
		t.Errorf("got %v", err)
	}
}

// TestFreshVectors runs the generator and all checks on its output, so that the
// committed file can always be made again.
func TestFreshVectors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vectors.json")
	if out, err := exec.Command("go", "run", "./internal/vectorgen", "-out", path).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	v := loadVectors(t, path)
	t.Run("keys", v.checkKeys)
	t.Run("policies", v.checkPolicies)
	t.Run("files", v.checkFiles)
}

func TestMaxFileMatchesOpen(t *testing.T) {
	if got, want := MaxFile(0), DefaultMaxPlaintext+28*4096+131072; got != want {
		t.Errorf("default file limit = %d, want %d", got, want)
	}
	for _, n := range []int64{-1, 1<<32 + 1, 1<<63 - 1} {
		if got := MaxFile(n); got != 0 {
			t.Errorf("invalid plaintext limit %d gave file limit %d", n, got)
		}
	}
}

func TestInvalidUTF8InComments(t *testing.T) {
	s := newSetup(t, HybridX25519, false, 1)
	const comment = "# \xff\n"
	if _, err := ParsePolicy(comment + s.open.Policy.String()); KindOf(err) != BadPolicy {
		t.Errorf("policy: %v", err)
	}
	if _, err := ParseDecryptionKey(comment + s.open.Key.SecretText()); KindOf(err) != BadKey {
		t.Errorf("key: %v", err)
	}
}

func TestRequiresSignature(t *testing.T) {
	p := check[*Policy](t)(NewPolicy("archive", HybridX25519, true))
	p = check[*Policy](t)(ParsePolicy(p.String() + "purpose mail write=pure-1024 read=pure-1024 signed=no min-version=1\n"))
	for _, c := range []struct {
		policy *Policy
		name   string
		signed bool
		kind   Kind
	}{
		{p, "archive", true, ""},
		{p, "mail", false, ""},
		{p, "missing", false, NotAllowed},
		{nil, "archive", false, BadArgument},
		{&Policy{}, "mail", false, BadArgument},
	} {
		signed, err := c.policy.RequiresSignature(c.name)
		if signed != c.signed || KindOf(err) != c.kind || (err == nil) != (c.kind == "") {
			t.Errorf("%q: signed=%t, err=%v", c.name, signed, err)
		}
	}
}

func TestEmptySecretKeyLogging(t *testing.T) {
	for _, key := range []any{&SigningKey{}, &DecryptionKey{}} {
		b, err := json.Marshal(key)
		if err != nil || string(b) != `"[empty key]"` || fmt.Sprint(key) != "[empty key]" {
			t.Errorf("%T: got %s, %v", key, b, err)
		}
	}
}

func TestOpenedPrintsNoPlaintext(t *testing.T) {
	s := newSetup(t, Pure1024, false, 1)
	plain := []byte("private content for printing test")
	file := check[[]byte](t)(Seal(plain, s.seal))
	result := check[*Opened](t)(Open(file, s.open))
	if !bytes.Equal(result.Plaintext, plain) {
		t.Fatal("explicit access did not return the content")
	}
	doc := check[[]byte](t)(xml.Marshal(result))
	if bytes.Contains(doc, []byte("Plaintext")) || bytes.Contains(doc, plain) {
		t.Error("XML included the plaintext")
	}
	for _, value := range []any{result, *result, struct{ Result Opened }{*result}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x"} {
			if !strings.Contains(fmt.Sprintf(verb, value), "plaintext hidden") {
				t.Errorf("%s did not hide the content of %T", verb, value)
			}
		}
		encoded := check[[]byte](t)(json.Marshal(value))
		if bytes.Contains(encoded, []byte("Plaintext")) || bytes.Contains(encoded, []byte(base64.StdEncoding.EncodeToString(plain))) {
			t.Error("JSON included the plaintext")
		}
	}
}
