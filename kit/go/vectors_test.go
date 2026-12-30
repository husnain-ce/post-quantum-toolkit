// SPDX-License-Identifier: Apache-2.0 OR MIT

package hfc

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"
)

type vectors struct {
	Keys     map[string]string
	Policies map[string]string
	KeyCases []struct {
		ID, Text, Kind, Suite, Public string
		Valid                         bool
		KeyID                         string `json:"key_id"`
	} `json:"key_cases"`
	PolicyCases []struct {
		ID, Text string
		Valid    bool
	} `json:"policy_cases"`
	OpenCases []struct {
		ID                           string
		File                         []byte
		Key, Policy, Purpose, Result string
		Signers                      []string
		Now                          int64
		MaxPlaintext                 int64  `json:"max_plaintext"`
		PlaintextLength              int    `json:"plaintext_length"`
		PlaintextSHA256              string `json:"plaintext_sha256"`
	} `json:"open_cases"`
}

func loadVectors(t *testing.T, path string) *vectors {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	v := &vectors{}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatal(err)
	}
	if len(v.KeyCases) == 0 || len(v.PolicyCases) == 0 || len(v.OpenCases) == 0 {
		t.Fatal("the vector file lacks a group of cases")
	}
	return v
}

func TestVectors(t *testing.T) {
	path := os.Getenv("HFC_VECTORS")
	if path == "" {
		path = "../vectors/vectors.json"
	}
	v := loadVectors(t, path)
	t.Run("keys", v.checkKeys)
	t.Run("policies", v.checkPolicies)
	t.Run("files", v.checkFiles)
}

// parsed is what the four parsers have in common for the vectors.
type parsed struct {
	suite, id, public string
}

var parsers = map[string]func(string) (parsed, error){
	"public-encryption": func(text string) (parsed, error) {
		k, err := ParseEncryptionKey(text)
		if err != nil {
			return parsed{}, err
		}
		return parsed{k.Suite(), k.ID().String(), ""}, nil
	},
	"public-verification": func(text string) (parsed, error) {
		k, err := ParseVerificationKey(text)
		if err != nil {
			return parsed{}, err
		}
		return parsed{k.Suite(), k.ID().String(), ""}, nil
	},
	"secret-decryption": func(text string) (parsed, error) {
		k, err := ParseDecryptionKey(text)
		if err != nil {
			return parsed{}, err
		}
		return parsed{k.Public().Suite(), k.Public().ID().String(), k.Public().String()}, nil
	},
	"secret-signing": func(text string) (parsed, error) {
		k, err := ParseSigningKey(text)
		if err != nil {
			return parsed{}, err
		}
		return parsed{k.Public().Suite(), k.Public().ID().String(), k.Public().String()}, nil
	},
}

func (v *vectors) checkKeys(t *testing.T) {
	for _, c := range v.KeyCases {
		t.Run(c.ID, func(t *testing.T) {
			for kind, parse := range parsers {
				got, err := parse(c.Text)
				if !c.Valid || kind != c.Kind {
					if KindOf(err) != BadKey {
						t.Errorf("as %s: got %v, want an error of kind bad-key", kind, err)
					}
					continue
				}
				if err != nil {
					t.Fatalf("as %s: %v", kind, err)
				}
				if want := (parsed{c.Suite, c.KeyID, c.Public}); got != want {
					t.Errorf("got %+v, want %+v", got, want)
				}
			}
		})
	}
}

func (v *vectors) checkPolicies(t *testing.T) {
	for _, c := range v.PolicyCases {
		t.Run(c.ID, func(t *testing.T) {
			p, err := ParsePolicy(c.Text)
			if !c.Valid {
				if KindOf(err) != BadPolicy {
					t.Fatalf("got %v, want an error of kind bad-policy", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			again, err := ParsePolicy(p.String())
			if err != nil || again.String() != p.String() {
				t.Fatalf("the printed policy does not come back: %v", err)
			}
		})
	}
}

func (v *vectors) checkFiles(t *testing.T) {
	for _, c := range v.OpenCases {
		t.Run(c.ID, func(t *testing.T) {
			t.Parallel()
			o := OpenOptions{Purpose: c.Purpose, MaxPlaintext: c.MaxPlaintext, Now: time.Unix(c.Now, 0)}
			var err error
			if o.Policy, err = ParsePolicy(v.Policies[c.Policy]); err != nil {
				t.Fatal(err)
			}
			text, ok := v.Keys[c.Key]
			if !ok {
				t.Fatalf("missing decryption key %q", c.Key)
			}
			o.Key, err = ParseDecryptionKey(text)
			if c.Result == string(BadKey) {
				if KindOf(err) != BadKey || o.Key != nil {
					t.Fatalf("decryption key: got %v, want bad-key and no key", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range c.Signers {
				k, err := ParseVerificationKey(v.Keys[name])
				if err != nil {
					t.Fatal(err)
				}
				o.Trust = append(o.Trust, k)
			}
			got, err := Open(c.File, o)
			if c.Result != "ok" {
				if string(KindOf(err)) != c.Result || got != nil {
					t.Fatalf("got %v, want %s and no plaintext", err, c.Result)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(got.Plaintext)
			if len(got.Plaintext) != c.PlaintextLength || hex.EncodeToString(sum[:]) != c.PlaintextSHA256 {
				t.Fatal("the plaintext is not the expected one")
			}
		})
	}
}
