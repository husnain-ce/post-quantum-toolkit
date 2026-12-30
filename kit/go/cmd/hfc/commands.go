// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
)

func keygen(args []string, stdout, _ io.Writer) error {
	if helpOnly(args) {
		return flag.ErrHelp
	}
	if len(args) == 0 {
		return wrongUse("Say which key: hfc keygen encryption, or hfc keygen signing.")
	}
	o := newOptions("keygen")
	suite, out := o.must("suite"), o.must("out")
	if err := o.parse(args[1:]); err != nil {
		return err
	}
	var secret, public, id string
	switch args[0] {
	case "encryption":
		k, err := hfc.GenerateDecryptionKey(*suite)
		if err != nil {
			return err
		}
		secret, public, id = k.SecretText(), k.Public().String(), k.Public().ID().String()
	case "signing":
		k, err := hfc.GenerateSigningKey(*suite)
		if err != nil {
			return err
		}
		secret, public, id = k.SecretText(), k.Public().String(), k.Public().ID().String()
	default:
		return wrongUse("Say which key: hfc keygen encryption, or hfc keygen signing.")
	}
	if err := checkNew(*out + ".pub"); err != nil {
		return err
	}
	if err := writeOutputs(os.Link, output{*out, []byte(secret + "\n")}, output{*out + ".pub", []byte(public + "\n")}); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s is secret. Give away only %s.pub.\nid %s\n", *out, *out, id)
	return nil
}

func makePolicy(args []string, _, _ io.Writer) error {
	o := newOptions("policy")
	purpose, suite, out := o.must("purpose"), o.must("suite"), o.must("out")
	// A second --signed=false must not silently undo --signed.
	var signed, specified bool
	o.set.BoolFunc("signed", "", func(value string) error {
		if specified {
			return wrongUse("Give --signed only once.")
		}
		var err error
		signed, err = strconv.ParseBool(value)
		specified = true
		return err
	})
	if err := o.parse(args); err != nil {
		return err
	}
	p, err := hfc.NewPolicy(*purpose, *suite, signed)
	if err != nil {
		return err
	}
	return writeNew(*out, []byte(p.String()))
}

func seal(args []string, _, stderr io.Writer) error {
	o := newOptions("seal")
	policyFile, purpose, in, out := o.must("policy"), o.must("purpose"), o.must("in"), o.must("out")
	to, signFile := o.many("to"), o.may("sign")
	o.required = append(o.required, "to")
	if err := o.parse(args); err != nil {
		return err
	}
	if err := checkNew(*out); err != nil {
		return err
	}
	options := hfc.SealOptions{Purpose: *purpose}
	var err error
	if options.Policy, err = load(*policyFile, hfc.ParsePolicy); err != nil {
		return err
	}
	if options.To, err = loadAll(*to, hfc.ParseEncryptionKey); err != nil {
		return err
	}
	if options.Sign, err = loadOptional(*signFile, hfc.ParseSigningKey); err != nil {
		return err
	}
	warnReadable(stderr, "--sign", *signFile)
	plaintext, err := readFile(*in, hfc.DefaultMaxPlaintext)
	if err != nil {
		return err
	}
	file, err := hfc.Seal(plaintext, options)
	if err != nil {
		return err
	}
	return writeNew(*out, file)
}

func open(args []string, _, stderr io.Writer) error {
	o := newOptions("open")
	policyFile, purpose, in, out := o.must("policy"), o.must("purpose"), o.must("in"), o.must("out")
	keyFile, trust := o.must("key"), o.many("trust")
	if err := o.parse(args); err != nil {
		return err
	}
	if err := checkNew(*out); err != nil {
		return err
	}
	options := hfc.OpenOptions{Purpose: *purpose}
	var err error
	if options.Policy, err = load(*policyFile, hfc.ParsePolicy); err != nil {
		return err
	}
	if options.Key, err = load(*keyFile, hfc.ParseDecryptionKey); err != nil {
		return err
	}
	warnReadable(stderr, "--key", *keyFile)
	if options.Trust, err = loadAll(*trust, hfc.ParseVerificationKey); err != nil {
		return err
	}
	file, err := readFile(*in, hfc.MaxFile(hfc.DefaultMaxPlaintext))
	if err != nil {
		return err
	}
	opened, err := hfc.Open(file, options)
	if err != nil {
		return err
	}
	return writeNew(*out, opened.Plaintext)
}

func inspect(args []string, stdout, _ io.Writer) error {
	o := newOptions("inspect")
	if err := o.set.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return err
		}
		return wrongUse(err.Error())
	}
	if o.set.NArg() != 1 || o.set.Arg(0) == "" {
		return wrongUse("Give one file: hfc inspect FILE.")
	}
	file, err := readFile(o.set.Arg(0), hfc.MaxFile(hfc.DefaultMaxPlaintext))
	if err != nil {
		return err
	}
	h, err := hfc.Inspect(file)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, "Not verified. Anybody could have written these fields.")
	fmt.Fprintf(stdout, "suite %s\npurpose %s\ntime %s\n", h.Suite, h.Purpose, h.Time.Format(time.RFC3339))
	fmt.Fprintf(stdout, "policy %s\npolicy-version %d\n", h.PolicyID, h.PolicyVersion)
	if h.Signed {
		fmt.Fprintf(stdout, "signer %s\n", h.Signer)
	} else {
		fmt.Fprintln(stdout, "signer none")
	}
	for _, id := range h.Recipients {
		fmt.Fprintf(stdout, "recipient %s\n", id)
	}
	return nil
}
