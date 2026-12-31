// SPDX-License-Identifier: Apache-2.0 OR MIT

package tlswire

import (
	"crypto/tls"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func pureScenarios() []play.Scenario {
	supported := yes(play.QPQ, "A client offering pure MLKEM1024 completes the handshake.")
	pure := yes(play.QMLKEM1024, "MLKEM1024 works on its own.")
	retry := yes(play.QPQRetry, "With just an X25519 share the server asks for MLKEM1024 if it is listed.")
	return []play.Scenario{
		wire(214, "pure-fallback", "Pure ML-KEM beside X25519",
			"Testing only hybrids misses pure MLKEM1024. The default offer falls back to X25519.",
			server{groups: []tls.CurveID{tls.MLKEM1024, tls.X25519}},
			supported, defaultX, retry, acceptsClassical, pure, noHybrid, acceptsX),

		wire(215, "pure-only", "Only pure ML-KEM works",
			"The default offer fails because it lacks MLKEM1024. A failed connection can mean that the server requires a post-quantum exchange.",
			server{groups: []tls.CurveID{tls.MLKEM1024}},
			supported, no(play.QPQDefault, "The default offer lacks MLKEM1024 and receives a fatal alert."), retry,
			yes(play.QPQOnly, "Clients without MLKEM1024 cannot complete the handshake."),
			pure, noHybrid, no(play.QX25519, "X25519 alone gets a fatal alert.")),
	}
}
