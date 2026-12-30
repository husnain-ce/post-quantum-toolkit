// SPDX-License-Identifier: Apache-2.0 OR MIT

// Command vectorgen writes kit/vectors/vectors.json. It builds the files from
// the specification with its own code where it can, because a vector made only
// by the library under test would repeat that library's mistakes. Every run
// draws fresh keys, and every run must pass the same checks.
//
//	go run ./internal/vectorgen -out ../vectors/vectors.json
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
)

type document struct {
	Format      string            `json:"format"`
	Keys        map[string]string `json:"keys"`
	Policies    map[string]string `json:"policies"`
	KeyCases    []keyCase         `json:"key_cases"`
	PolicyCases []policyCase      `json:"policy_cases"`
	DeriveCases []deriveCase      `json:"derive_cases"`
	OpenCases   []openCase        `json:"open_cases"`
}

type keyCase struct {
	ID     string `json:"id"`
	Text   string `json:"text"`
	Valid  bool   `json:"valid"`
	Kind   string `json:"kind,omitempty"`
	Suite  string `json:"suite,omitempty"`
	KeyID  string `json:"key_id,omitempty"`
	Public string `json:"public,omitempty"`
}

type policyCase struct {
	ID    string `json:"id"`
	Text  string `json:"text"`
	Valid bool   `json:"valid"`
}

type deriveCase struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	Suite      string `json:"suite"`
	FileKey    string `json:"file_key,omitempty"`
	Header     string `json:"header,omitempty"`
	HeaderKey  string `json:"header_key,omitempty"`
	Tag        string `json:"tag,omitempty"`
	PayloadKey string `json:"payload_key,omitempty"`
	Key        string `json:"key,omitempty"`
	Enc        string `json:"enc,omitempty"`
	Wrapped    string `json:"wrapped,omitempty"`
	BodySHA512 string `json:"body_sha512,omitempty"`
	Message    string `json:"message,omitempty"`
}

type openCase struct {
	ID              string   `json:"id"`
	File            []byte   `json:"file"`
	Key             string   `json:"key"`
	Policy          string   `json:"policy"`
	Purpose         string   `json:"purpose"`
	Signers         []string `json:"signers"`
	Now             uint64   `json:"now"`
	MaxPlaintext    int64    `json:"max_plaintext,omitempty"`
	Result          string   `json:"result"`
	PlaintextLength *int     `json:"plaintext_length,omitempty"`
	PlaintextSHA256 string   `json:"plaintext_sha256,omitempty"`
}

func main() {
	out := flag.String("out", "", "the file to write")
	flag.Parse()
	if *out == "" || flag.NArg() > 0 {
		flag.Usage()
		os.Exit(2)
	}
	text, err := encode(generate())
	if err == nil {
		err = os.WriteFile(*out, text, 0o644)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func generate() document {
	w := newWorld()
	return document{
		Format:      "hybrid-file-crypto/v0 vectors",
		Keys:        w.texts,
		Policies:    w.policies,
		KeyCases:    keyCases(w),
		PolicyCases: policyCases(),
		DeriveCases: deriveCases(w),
		OpenCases:   openCases(w),
	}
}

func encode(d document) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", " ")
	err := e.Encode(d)
	return b.Bytes(), err
}

// must stops the generator. Nothing it checks can fail unless the generator
// itself is wrong.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
