// SPDX-License-Identifier: Apache-2.0 OR MIT

package adapters

import (
	"bytes"
	"errors"
	"slices"
	"strings"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/answers"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// NewGeneric takes the executable followed by its arguments. The executable
// is literal. Substitutions in arguments are made once, without a shell.
func NewGeneric(argv []string) (Adapter, error) {
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return nil, errors.New("generic needs a program")
	}
	for _, arg := range argv {
		if strings.IndexByte(arg, 0) >= 0 {
			return nil, errors.New("generic argument contains a zero byte")
		}
	}
	return generic(slices.Clone(argv)), nil
}

func generic(argv []string) adapter {
	return adapter{
		name: "generic", protocols: []play.Protocol{play.TLS, play.SMTP, play.SSH, play.DNS},
		template: func(play.Protocol, bool) []string { return slices.Clone(argv) },
		parse:    parseGeneric,
	}
}

func parseGeneric(t Target, stdout, _ []byte) (findings, error) {
	run, err := answers.ReadOne(bytes.NewReader(stdout))
	if err != nil {
		return nil, err
	}
	if run.Scenario != t.ID {
		return nil, errors.New("answers for a different scenario")
	}
	if run.Error != "" {
		return nil, errors.New("tool reported a failed run")
	}
	for id := range run.Answers {
		q, _ := play.Lookup(id)
		if !slices.Contains(q.Protocols, t.Protocol) {
			return nil, errors.New("inapplicable question")
		}
	}
	return run.Answers, nil
}
