// SPDX-License-Identifier: Apache-2.0 OR MIT

// Command walkthrough prints only after Open and the replay agree on the
// published plaintext. Reading the vector collection costs O(v) time and
// space for v JSON bytes. Replaying the selected file costs O(n) of each
// for n file bytes, with one recipient and one signer.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) != 0 {
		return errors.New("walkthrough takes no arguments")
	}
	v, err := load()
	if err != nil {
		return err
	}
	output, err := v.walk()
	if err != nil {
		return err
	}
	_, err = io.WriteString(out, output)
	return err
}

type vector struct {
	ID, Key, Policy, Purpose, Result string
	Signers                          []string
	File                             []byte
	Now                              int64
	Length                           int    `json:"plaintext_length"`
	Digest                           string `json:"plaintext_sha256"`

	keys       map[string]string
	policyText string
}

func load() (*vector, error) {
	data, err := os.ReadFile("../../vectors/vectors.json")
	if errors.Is(err, os.ErrNotExist) {
		// Also allow go run ./walkthrough from kit/examples.
		data, err = os.ReadFile("../vectors/vectors.json")
	}
	if err != nil {
		return nil, err
	}
	var book struct {
		Keys, Policies map[string]string
		Cases          []vector `json:"open_cases"`
	}
	if err := json.Unmarshal(data, &book); err != nil {
		return nil, err
	}
	for _, c := range book.Cases {
		if c.ID == "s1-signed-65537" {
			c.keys, c.policyText = book.Keys, book.Policies[c.Policy]
			return &c, nil
		}
	}
	return nil, errors.New("missing vector s1-signed-65537")
}

func (v *vector) walk() (string, error) {
	if v.Result != "ok" || len(v.Signers) != 1 {
		return "", errors.New("expected a successful case with one signer")
	}
	secret, public := v.keys[v.Key], v.keys[v.Signers[0]]
	// Pin the two published key files before parsing either one. A local
	// replacement of vectors.json must never turn this into a general reader.
	const published = "e23bdf7b99300eac5b9267875f44bfaf9d6d81bf50cfe10e542226381bfc3f65"
	if fmt.Sprintf("%x", sha256.Sum256([]byte(secret+"\n"+public))) != published {
		return "", errors.New("expected the published test keys")
	}
	policy, err := hfc.ParsePolicy(v.policyText)
	if err != nil {
		return "", err
	}
	key, err := hfc.ParseDecryptionKey(secret)
	if err != nil {
		return "", err
	}
	signer, err := hfc.ParseVerificationKey(public)
	if err != nil {
		return "", err
	}
	h, err := hfc.Inspect(v.File)
	if err != nil {
		return "", err
	}
	if !h.Signed || h.Suite != hfc.HybridX25519 || len(h.Recipients) != 1 {
		return "", errors.New("expected a signed suite 1 file for one recipient")
	}
	// The case supplies the policy, purpose, trusted signer and clock.
	// Nothing in the unverified header gets to decide what to accept.
	opened, err := hfc.Open(v.File, hfc.OpenOptions{
		Policy: policy, Purpose: v.Purpose, Key: key,
		Trust: []*hfc.VerificationKey{signer}, Now: time.Unix(v.Now, 0),
	})
	if err != nil {
		return "", err
	}
	if len(opened.Plaintext) != v.Length || fmt.Sprintf("%x", sha256.Sum256(opened.Plaintext)) != v.Digest {
		return "", errors.New("Open disagrees with the published length or digest")
	}
	t := trace{file: v.File}
	fmt.Fprintf(&t, "Case `%s` has %d bytes. `hfc.Inspect` reports unverified fields.\n", v.ID, len(v.File))
	fmt.Fprintf(&t, "`hfc.Open` accepts the test policy, purpose `%s`, signer and recipient.\n\n", v.Purpose)
	plain, err := t.replay(secret, public, opened.Header)
	if err != nil {
		return "", err
	}
	if !bytes.Equal(plain, opened.Plaintext) {
		return "", errors.New("record bytes disagree with Open")
	}
	fmt.Fprintf(&t, "The replay matches all %d bytes from `Open` and the published SHA-256 digest.\n", len(plain))
	return t.String(), nil
}

// Only called on the canonical text of keys already checked by the kit.
// The final four bytes check transcription and are outside the key.
func keyBytes(text string) ([]byte, error) {
	data, err := base64.RawURLEncoding.Strict().DecodeString(text[strings.LastIndexByte(text, '.')+1:])
	if err != nil || len(data) < 4 {
		return nil, errors.New("cannot decode the test key")
	}
	return data[:len(data)-4], nil
}
