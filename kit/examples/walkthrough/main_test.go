// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func guide(t *testing.T) string {
	t.Helper()
	doc, err := os.ReadFile("../../docs/algorithms/README.md")
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(doc), "\r\n", "\n")
}

func TestPublishedWalkthrough(t *testing.T) {
	var out bytes.Buffer
	if err := run(nil, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"s1-signed-65537", "ML-DSA-65", "Ed25519", "HPKE", "HMAC",
		"index 0, last 0", "index 1, last 1", "65537 bytes",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q from the trace", want)
		}
	}
	if !strings.Contains(guide(t), out.String()) {
		t.Error("the guide must contain the entire output of go run .")
	}
}

func TestNoKeyArgument(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"--key", "ignored"}, &out); err == nil || out.Len() != 0 {
		t.Fatal("expected a refusal without any output")
	}
}

func TestOnlyPublishedKeysAndExpectedResult(t *testing.T) {
	v, err := load()
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Signers) != 1 {
		t.Fatal("expected one signer")
	}
	for _, name := range []string{v.Key, v.Signers[0]} {
		saved := v.keys[name]
		// A leading comment still parses as the same key. The walkthrough
		// accepts only the exact published text.
		v.keys[name] = "# changed\n" + saved
		if output, err := v.walk(); err == nil || output != "" {
			t.Fatal("accepted a replacement key file")
		}
		v.keys[name] = saved
	}
	for _, change := range []func(*vector){
		func(c *vector) { c.Signers = nil },
		func(c *vector) { c.Result = "failed" },
		func(c *vector) { c.Length-- },
		func(c *vector) { c.Digest = "" },
		func(c *vector) { c.Purpose = "plain.1" },
		func(c *vector) { c.policyText = "" },
		func(c *vector) { c.File = c.File[:1] },
		func(c *vector) { c.File[len(c.File)-1] ^= 1 },
	} {
		c := *v
		c.File = bytes.Clone(v.File)
		change(&c)
		if output, err := c.walk(); err == nil || output != "" {
			t.Error("printed or accepted an inconsistent example")
		}
	}
}

// A changed file stops at Open, before the replay. Check the replay's
// own comparisons separately at the boundaries printed in the guide.
func TestReplayChecks(t *testing.T) {
	v, err := load()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.walk(); err != nil {
		t.Fatal(err)
	}
	signer := v.keys[v.Signers[0]]
	body, signature := v.File[:66923], v.File[66923:]
	if err := verify(signer, body, signature); err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{0, len(signature) - 1} {
		changed := bytes.Clone(signature)
		changed[i] ^= 1
		if err := verify(signer, body, changed); err == nil {
			t.Errorf("missed a change at signature byte %d", i)
		}
	}

	info := append([]byte(version+" recipient"), v.File[4:6]...)
	info = append(info, v.File[98:130]...)
	entry, header, tag := v.File[130:1298], v.File[:1298], bytes.Clone(v.File[1298:1330])
	if _, err := payloadCipher(v.keys[v.Key], info, entry, header, tag); err != nil {
		t.Fatal(err)
	}
	tag[0] ^= 1
	if _, err := payloadCipher(v.keys[v.Key], info, entry, header, tag); err == nil {
		t.Fatal("missed a change to the header tag")
	}
}
