// SPDX-License-Identifier: Apache-2.0 OR MIT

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
