// SPDX-License-Identifier: Apache-2.0 OR MIT

// Cache immutable arguments once per batch. Each call still runs Open.
// Space is linear in the batch and time in the total bytes processed.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
)

type call struct {
	File, Policy        int
	Purpose, Key, Trust string
	Now, Limit          int64
}

type batch struct {
	Files           [][]byte
	Policies        []string
	Decrypt, Verify map[string]string
	Calls           []call
}

func result(opened *hfc.Opened, err error) string {
	if err != nil {
		if opened != nil {
			return "partial-result"
		}
		if hfc.KindOf(err) == hfc.Failed {
			return fmt.Sprintf("failed %x", sha256.Sum256([]byte(err.Error())))
		}
		return string(hfc.KindOf(err))
	}
	h := opened.Header
	signer := "-"
	if h.Signed {
		signer = h.Signer.String()
	} else if h.Signer != (hfc.ID{}) {
		return "unexpected-signer"
	}
	var recipients []string
	for _, id := range h.Recipients {
		recipients = append(recipients, id.String())
	}
	return fmt.Sprintf("ok %d %x %s %s %d %d %s %s %s",
		len(opened.Plaintext), sha256.Sum256(opened.Plaintext), h.Suite, h.PolicyID,
		h.PolicyVersion, h.Time.Unix(), h.Purpose, signer, strings.Join(recipients, ","))
}

func run(in io.Reader, out io.Writer) error {
	var b batch
	if err := json.NewDecoder(in).Decode(&b); err != nil {
		return err
	}
	var policies []*hfc.Policy
	for _, text := range b.Policies {
		p, err := hfc.ParsePolicy(text)
		if err != nil {
			return err
		}
		policies = append(policies, p)
	}
	keys := make(map[string]*hfc.DecryptionKey)
	for name, text := range b.Decrypt {
		k, err := hfc.ParseDecryptionKey(text)
		if err != nil {
			return err
		}
		keys[name] = k
	}
	trusted := make(map[string]*hfc.VerificationKey)
	for name, text := range b.Verify {
		k, err := hfc.ParseVerificationKey(text)
		if err != nil {
			return err
		}
		trusted[name] = k
	}
	for _, c := range b.Calls {
		o := hfc.OpenOptions{Policy: policies[c.Policy], Purpose: c.Purpose,
			Key: keys[c.Key], Now: time.Unix(c.Now, 0), MaxPlaintext: c.Limit}
		if c.Trust != "" {
			o.Trust = []*hfc.VerificationKey{trusted[c.Trust]}
		}
		if _, err := fmt.Fprintln(out, result(hfc.Open(b.Files[c.File], o))); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	out := bufio.NewWriter(os.Stdout)
	if err := run(os.Stdin, out); err != nil {
		panic(err)
	}
	if err := out.Flush(); err != nil {
		panic(err)
	}
}
