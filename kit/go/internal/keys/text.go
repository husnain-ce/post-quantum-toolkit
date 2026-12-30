// SPDX-License-Identifier: Apache-2.0 OR MIT

package keys

import (
	"bytes"
	"encoding/base64"
	"strings"
	"unicode/utf8"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/rules"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/suites"
)

const checkSize = 4

var encoding = base64.RawURLEncoding.Strict()

// Text is the text form of the public key.
func (p *Public) Text() string { return encode(publicWord(p.Use), p.Suite, p.Bytes) }

// Text is the text form of the secret key, with the secret in it.
func (s *Secret) Text() string { return encode(secretWord(s.Public.Use), s.Public.Suite, s.Seed()) }

// Hidden names the key without showing anything secret.
func (s *Secret) Hidden() string {
	if s == nil {
		return "[empty key]"
	}
	return "hfc0." + secretWord(s.Public.Use) + "." + s.Public.Suite.Name() + ".[hidden]"
}

func prefix(word string, suite suites.Suite) string {
	return "hfc0." + word + "." + suite.Name() + "."
}

func check(word string, suite suites.Suite, key []byte) []byte {
	sum := suites.Fingerprint([]byte(prefix(word, suite)), key)
	return sum[:checkSize]
}

func encode(word string, suite suites.Suite, key []byte) string {
	data := append(bytes.Clone(key), check(word, suite, key)...)
	return prefix(word, suite) + encoding.EncodeToString(data)
}

// ParsePublic reads a key file that holds a public key for this use.
func ParsePublic(text string, use suites.Use) (*Public, error) {
	suite, key, err := decode(text, publicWord(use))
	if err != nil {
		return nil, err
	}
	if suite.CheckPublicKey(use, key) != nil {
		return nil, badKey("The public key is not valid.")
	}
	return &Public{Suite: suite, Use: use, ID: identifier(suite, use, key), Bytes: key}, nil
}

// ParseSecret reads a key file that holds a secret key for this use.
func ParseSecret(text string, use suites.Use) (*Secret, error) {
	suite, seed, err := decode(text, secretWord(use))
	if err != nil {
		return nil, err
	}
	public, err := suite.PublicKey(use, seed)
	if err != nil {
		return nil, badKey("The secret key is not valid.")
	}
	return newSecret(suite, use, seed, public), nil
}

// decode returns the suite and the bytes of the one key in a key file. No error
// repeats any part of the text, because a secret key may be in the wrong place.
func decode(text, word string) (suites.Suite, []byte, error) {
	line, err := onlyLine(text)
	if err != nil {
		return nil, nil, err
	}
	parts := strings.SplitN(line, ".", 5)
	if len(parts) != 4 || parts[0] != "hfc0" {
		return nil, nil, badKey("The text is not a key of this format.")
	}
	if parts[1] != word {
		return nil, nil, badKey("The key is of another kind. Needed here: " + word + ".")
	}
	suite, ok := suites.ByName(parts[2])
	if !ok {
		return nil, nil, badKey("The key names a suite that does not exist.")
	}
	// Check the length before the decoder allocates space for the input.
	sizes := suite.Sizes()
	var want int
	switch word {
	case publicEncryption:
		want = sizes.EncryptionKey
	case publicVerification:
		want = sizes.VerificationKey
	case secretDecryption:
		want = sizes.DecryptionSeed
	case secretSigning:
		want = sizes.SigningSeed
	}
	if len(parts[3]) != encoding.EncodedLen(want+checkSize) {
		return nil, nil, badKey("The key has the wrong length for its suite.")
	}
	// The decoder skips CR and LF without an error. onlyLine has made sure that
	// there are none.
	data, decodeErr := encoding.DecodeString(parts[3])
	if decodeErr != nil || len(data) != want+checkSize {
		return nil, nil, badKey("The key is not in base64url form without padding.")
	}
	key, sum := data[:want], data[want:]
	if !bytes.Equal(sum, check(word, suite, key)) {
		return nil, nil, badKey("The check at the end of the key does not match. Copy the key again.")
	}
	return suite, key, nil
}

// onlyLine finds the line with the key and allows nothing else but comments
// and empty lines.
func onlyLine(text string) (string, error) {
	if !utf8.ValidString(text) {
		return "", badKey("The key file is not UTF-8 text.")
	}
	found := ""
	for len(text) > 0 {
		line, rest, ended := strings.Cut(text, "\n")
		text = rest
		if ended {
			line = strings.TrimSuffix(line, "\r")
		}
		if strings.Contains(line, "\r") {
			return "", badKey("The key file has a CR that does not end a line.")
		}
		if line == "" || line[0] == '#' {
			continue
		}
		if found != "" {
			return "", badKey("The key file holds more than one key.")
		}
		found = line
	}
	if found == "" {
		return "", badKey("The key file holds no key.")
	}
	return found, nil
}

func badKey(message string) error { return rules.Errorf(rules.BadKey, "%s", message) }
