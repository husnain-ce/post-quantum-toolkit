// SPDX-License-Identifier: Apache-2.0 OR MIT

// Only a complete signed file gets an output name. Work and space are
// linear in one bounded record, independent of previous batches.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "Usage: send OUTPUT < record")
		os.Exit(2)
	}
	if err := send(os.Stdin, os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, report(err))
		os.Exit(1)
	}
}

type invalidRecord struct{}

func (invalidRecord) Error() string { return "invalid record" }

func send(input io.Reader, path string) error {
	const limit = 38 // Two positive decimal numbers, a space and LF.
	record, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil {
		return err
	}
	if len(record) > limit {
		return &hfc.Error{Kind: hfc.TooLarge}
	}
	if !regexp.MustCompile(`^[1-9][0-9]{0,17} [1-9][0-9]{0,17}\n$`).Match(record) {
		return invalidRecord{}
	}
	policy, err := load("policy", hfc.ParsePolicy)
	if err != nil {
		return err
	}
	signer, err := load("sign", hfc.ParseSigningKey)
	if err != nil {
		return err
	}
	to, err := load("decrypt.pub", hfc.ParseEncryptionKey)
	if err != nil {
		return err
	}
	sealed, err := hfc.Seal(record, hfc.SealOptions{
		Policy: policy, Purpose: "payroll", Sign: signer,
		To: []*hfc.EncryptionKey{to}, MaxPlaintext: limit,
	})
	if err != nil {
		return err
	}
	return publish(path, sealed, func(string) {})
}

func load[T any](path string, parse func(string) (T, error)) (T, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		var zero T
		return zero, err
	}
	return parse(string(data))
}

// Link publishes the completed file only if the name is still free.
func publish(path string, data []byte, step func(string)) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".payroll-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	step("create")
	// Split the write so the crash test can stop with half a file.
	for i, part := range [][]byte{data[:len(data)/2], data[len(data)/2:]} {
		if _, err := tmp.Write(part); err != nil {
			tmp.Close()
			return err
		}
		step([]string{"partial", "written"}[i])
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	step("close")
	if err := os.Link(tmp.Name(), path); err != nil {
		return err
	}
	step("link")
	return nil
}

func report(err error) string {
	if errors.Is(err, invalidRecord{}) {
		return "invalid Give a positive batch number and total cents."
	}
	kind := hfc.KindOf(err)
	action := map[hfc.Kind]string{
		hfc.BadKey:      "Restore the configured keys.",
		hfc.BadPolicy:   "Restore the policy from its owner.",
		hfc.BadArgument: "Check the signing rule and key suites.",
		hfc.NotAllowed:  "Ask the policy owner about payroll.",
		hfc.TooLarge:    "Check the record length.",
		hfc.Failed:      "Stop signing and contact the key owner.",
		hfc.BadFile:     "Report an unexpected reader error.",
		hfc.NoKey:       "Report an unexpected reader error.",
	}[kind]
	if action == "" {
		return "storage Check local files and choose an unused output name."
	}
	return string(kind) + " " + action
}
