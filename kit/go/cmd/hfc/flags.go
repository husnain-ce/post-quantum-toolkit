// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"errors"
	"flag"
	"io"
	"strings"
)

// list is a flag that can be given more than once.
type list []string

func (l *list) String() string { return strings.Join(*l, ", ") }

func (l *list) Set(value string) error {
	if value == "" {
		return errors.New("give a nonempty value")
	}
	*l = append(*l, value)
	return nil
}

// A second file name could silently change which key or policy is used.
type single string

func (v *single) String() string { return string(*v) }

func (v *single) Set(value string) error {
	if *v != "" {
		return errors.New("give this option only once")
	}
	if value == "" {
		return errors.New("give a nonempty value")
	}
	*v = single(value)
	return nil
}

// options reads the flags of one command and remembers which are required.
type options struct {
	set      *flag.FlagSet
	required []string
}

func newOptions(name string) *options {
	set := flag.NewFlagSet(name, flag.ContinueOnError)
	set.SetOutput(io.Discard) // the caller prints the error
	return &options{set: set}
}

func (o *options) must(name string) *string {
	o.required = append(o.required, name)
	return o.may(name)
}

func (o *options) may(name string) *string {
	var v single
	o.set.Var(&v, name, "")
	return (*string)(&v)
}

func (o *options) many(name string) *list {
	l := &list{}
	o.set.Var(l, name, "")
	return l
}

func (o *options) parse(args []string) error {
	if err := o.set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return wrongUse(err.Error())
	}
	if o.set.NArg() > 0 {
		return wrongUse("There is an argument too many. Run hfc help.")
	}
	for _, name := range o.required {
		if o.set.Lookup(name).Value.String() == "" {
			return wrongUse("--" + name + " is missing. Run hfc help.")
		}
	}
	return nil
}
