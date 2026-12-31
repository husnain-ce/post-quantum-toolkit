// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package scenarios collects every family.
package scenarios

import (
	"slices"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios/dns"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios/mail"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios/network"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios/sshd"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios/tlsconfig"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios/tlswire"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios/twofaced"
)

// All returns every scenario, by number.
func All() []play.Scenario {
	list := slices.Concat(tlsconfig.All(), tlswire.All(), network.All(), mail.All(), sshd.All(), twofaced.All(), dns.All())
	slices.SortFunc(list, func(a, b play.Scenario) int { return a.Number - b.Number })
	return list
}
