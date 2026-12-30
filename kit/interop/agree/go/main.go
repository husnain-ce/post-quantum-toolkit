// SPDX-License-Identifier: Apache-2.0 OR MIT

// Each request is independent. Only the current file and its reply need space.
package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
)

type request struct {
	Op, Text, Public    string
	Policy, Purpose     string
	File                []byte
	Key                 string
	Signers, Recipients []string
	Sign                string
	Now, Limit          int64
}

func checkKey(r request) (string, error) {
	// The input need not have a readable kind. Give each typed parser a turn.
	if k, err := hfc.ParseEncryptionKey(r.Text); err == nil {
		return "ok public-encryption " + k.Suite() + " " + k.ID().String(), nil
	} else if hfc.KindOf(err) != hfc.BadKey {
		return "", err
	}
	if k, err := hfc.ParseVerificationKey(r.Text); err == nil {
		return "ok public-verification " + k.Suite() + " " + k.ID().String(), nil
	} else if hfc.KindOf(err) != hfc.BadKey {
		return "", err
	}
	if k, err := hfc.ParseDecryptionKey(r.Text); err == nil {
		if k.Public().String() != r.Public {
			return "ok different-public", nil
		}
		return "ok secret-decryption " + k.Public().Suite() + " " + k.Public().ID().String(), nil
	} else if hfc.KindOf(err) != hfc.BadKey {
		return "", err
	}
	k, err := hfc.ParseSigningKey(r.Text)
	if err != nil {
		return "", err
	}
	if k.Public().String() != r.Public {
		return "ok different-public", nil
	}
	return "ok secret-signing " + k.Public().Suite() + " " + k.Public().ID().String(), nil
}

func run(r request) (string, error) {
	if r.Op == "key" {
		return checkKey(r)
	}
	if r.Op == "policy" {
		_, err := hfc.ParsePolicy(r.Text)
		return "ok", err
	}
	p, err := hfc.ParsePolicy(r.Policy)
	if err != nil {
		return "", err
	}
	now := time.Unix(r.Now, 0)
	switch r.Op {
	case "seal":
		opts := hfc.SealOptions{Policy: p, Purpose: r.Purpose, Now: now}
		for _, text := range r.Recipients {
			k, err := hfc.ParseEncryptionKey(text)
			if err != nil {
				return "", err
			}
			opts.To = append(opts.To, k)
		}
		if r.Sign != "" {
			opts.Sign, err = hfc.ParseSigningKey(r.Sign)
			if err != nil {
				return "", err
			}
		}
		file, err := hfc.Seal(r.File, opts)
		return "sealed " + base64.StdEncoding.EncodeToString(file), err
	case "open":
		key, err := hfc.ParseDecryptionKey(r.Key)
		if err != nil {
			return "", err
		}
		opts := hfc.OpenOptions{Policy: p, Purpose: r.Purpose, Now: now, Key: key, MaxPlaintext: r.Limit}
		for _, text := range r.Signers {
			k, err := hfc.ParseVerificationKey(text)
			if err != nil {
				return "", err
			}
			opts.Trust = append(opts.Trust, k)
		}
		opened, err := hfc.Open(r.File, opts)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("ok %d %x", len(opened.Plaintext), sha256.Sum256(opened.Plaintext)), nil
	default:
		return "", fmt.Errorf("unknown request")
	}
}

func main() {
	in := json.NewDecoder(os.Stdin)
	for {
		var r request
		if err := in.Decode(&r); err == io.EOF {
			return
		} else if err != nil {
			os.Exit(2)
		}
		result, err := run(r)
		if err != nil {
			result = string(hfc.KindOf(err))
			if result == "" {
				os.Exit(2)
			}
		}
		fmt.Println(result)
	}
}
