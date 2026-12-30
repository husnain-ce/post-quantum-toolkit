// SPDX-License-Identifier: Apache-2.0 OR MIT

package suites

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/rules"
)

type hexBytes []byte

func (h *hexBytes) UnmarshalText(text []byte) (err error) {
	*h, err = hex.DecodeString(string(text))
	return err
}

type deriveCase struct {
	ID, Kind, Suite, Key  string
	Header, Tag           hexBytes
	Enc, Wrapped, Message hexBytes
	FileKey               hexBytes `json:"file_key"`
	HeaderKey             hexBytes `json:"header_key"`
	PayloadKey            hexBytes `json:"payload_key"`
	BodySHA512            hexBytes `json:"body_sha512"`
}

func TestVectorDerivations(t *testing.T) {
	path := os.Getenv("HFC_VECTORS")
	if path == "" {
		path = "../../../vectors/vectors.json"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Keys  map[string]string
		Cases []deriveCase `json:"derive_cases"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) != 9 {
		t.Fatalf("%d cases, want 9", len(file.Cases))
	}
	for _, c := range file.Cases {
		t.Run(c.ID, func(t *testing.T) {
			s, ok := ByName(c.Suite)
			if !ok {
				t.Fatal("no such suite")
			}
			switch c.Kind {
			case "file-keys":
				checkFileKeys(t, s, c)
			case "unwrap":
				checkUnwrap(t, s, c, file.Keys[c.Key])
			case "signed-message":
				checkMessage(t, s, c)
			default:
				t.Fatalf("unknown kind %q", c.Kind)
			}
		})
	}
}

func checkFileKeys(t *testing.T, s Suite, c deriveCase) {
	h := partsOf(s).schedule
	headerKey, err := hkdf.Key(h.hash, c.FileKey, nil, rules.Version+" header", 32)
	if err != nil || !bytes.Equal(headerKey, c.HeaderKey) {
		t.Errorf("header key %x, %v", headerKey, err)
	}
	tag, payloadKey, err := h.keys(c.FileKey, c.Header)
	if err != nil || !bytes.Equal(tag, c.Tag) || !bytes.Equal(payloadKey, c.PayloadKey) {
		t.Errorf("tag %x, payload key %x, %v", tag, payloadKey, err)
	}
}

func checkUnwrap(t *testing.T, s Suite, c deriveCase, key string) {
	data, err := base64.RawURLEncoding.DecodeString(key[strings.LastIndex(key, ".")+1:])
	if err != nil {
		t.Fatal(err)
	}
	seed := data[:len(data)-4]
	public, err := s.PublicKey(Encryption, seed)
	if err != nil {
		t.Fatal(err)
	}
	number := []byte{0, byte(s.Number())}
	id := Fingerprint([]byte(rules.Version+" recipient"), number, public)
	info := append([]byte(rules.Version+" recipient"), number...)
	got, err := s.Unwrap(seed, append(info, id[:]...), c.Enc, c.Wrapped)
	if err != nil || !bytes.Equal(got, c.FileKey) {
		t.Errorf("file key %x, %v", got, err)
	}
}

// checkMessage swaps the digest of a known body for the one in the vector,
// because the vector gives only the hash of its body.
func checkMessage(t *testing.T, s Suite, c deriveCase) {
	body := []byte("a body")
	var message []byte
	switch g := partsOf(s).signing.(type) {
	case composite:
		message = g.message(body)
	case alone:
		message = g.message(body)
	}
	digest := sha512.Sum512(body)
	front, ok := bytes.CutSuffix(message, digest[:])
	if !ok {
		t.Fatal("the message does not end with the digest")
	}
	if got := append(bytes.Clone(front), c.BodySHA512...); !bytes.Equal(got, c.Message) {
		t.Errorf("message %x, want %x", got, c.Message)
	}
}

func partsOf(s Suite) base {
	switch s := s.(type) {
	case *hybridX25519:
		return s.base
	case *hybridP384:
		return s.base
	case *pure1024:
		return s.base
	}
	panic("a suite without parts")
}
