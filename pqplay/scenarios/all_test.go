// SPDX-License-Identifier: AGPL-3.0-only

package scenarios

import (
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func TestScenariosAreWellFormed(t *testing.T) {
	for _, err := range play.Check(All()) {
		t.Error(err)
	}
}
