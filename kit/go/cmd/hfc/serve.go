// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/service"
)

func serve(args []string, _, stderr io.Writer) error {
	o := newOptions("serve")
	socket, policyFile := o.must("socket"), o.must("policy")
	keyFile, trust := o.may("key"), o.many("trust")
	to, signFile := o.many("to"), o.may("sign")
	if err := o.parse(args); err != nil {
		return err
	}
	if *keyFile == "" && len(*to) == 0 {
		return wrongUse("Give --key to open files, --to to seal files, or both.")
	}
	var config service.Config
	var err error
	if config.Policy, err = load(*policyFile, hfc.ParsePolicy); err != nil {
		return err
	}
	if !config.Policy.SignsAny() && (len(*trust) > 0 || *signFile != "") {
		return wrongUse("The policy signs no purpose. Leave --trust and --sign out.")
	}
	if config.Key, err = loadOptional(*keyFile, hfc.ParseDecryptionKey); err != nil {
		return err
	}
	if config.Trust, err = loadAll(*trust, hfc.ParseVerificationKey); err != nil {
		return err
	}
	if config.To, err = loadAll(*to, hfc.ParseEncryptionKey); err != nil {
		return err
	}
	if config.Sign, err = loadOptional(*signFile, hfc.ParseSigningKey); err != nil {
		return err
	}
	warnReadable(stderr, "--key", *keyFile)
	warnReadable(stderr, "--sign", *signFile)

	// Catch the signals before the socket exists, so that a stop in between
	// does not leave it behind.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	listener, err := service.Listen(*socket)
	if err != nil {
		return err
	}
	fmt.Fprintf(stderr, "hfc: ready on %s\n", *socket)
	return service.Serve(ctx, listener, config)
}
