// SPDX-License-Identifier: Apache-2.0 OR MIT

package adapters

import (
	"encoding/json"
	"errors"
	"strconv"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// Single-server JSON as the source of ssh-audit 3.3.0, 3.9.0 and 4.0.0
// writes it. The sample is made up and no version was run. Only 4.0.0 has
// a version flag, so the version comes from the help text. Each offer
// needs its exact section and algorithm. Linear time and space in the
// bounded report.
func sshAuditCommand(play.Protocol, bool) []string {
	return []string{"ssh-audit", "-j", "-p", "{port}", loopback}
}

func parseSSHAudit(t Target, stdout, _ []byte) (findings, error) {
	// Maps keep field names case sensitive. Recommendations can quote
	// the same names as the offers, sometimes for the opposite reason.
	var report map[string]json.RawMessage
	if !validJSON(stdout) || json.Unmarshal(stdout, &report) != nil || report["error"] != nil {
		return nil, errors.New("expected one complete ssh-audit JSON result")
	}
	var target string
	if json.Unmarshal(report["target"], &target) != nil || target != loopback+":"+strconv.Itoa(t.Port) {
		return nil, errors.New("ssh-audit target mismatch")
	}
	// An exchange can fail after the server sends its lists. Group 1
	// is the only exchange question here that just asks about an offer.
	offers := map[string]map[string]play.Question{
		"key": {"ssh-rsa": play.QSSHHostRSA1, "ssh-dss": play.QSSHHostDSA, "ssh-ed25519": play.QSSHHostEd25519},
		"kex": {"diffie-hellman-group1-sha1": play.QSSHGroup1},
		"enc": {"aes128-cbc": play.QSSHAES128CBC},
		"mac": {"hmac-sha1-96": play.QSSHHMACSHA196},
	}
	out := findings{}
	found := false
	for section, names := range offers {
		data, ok := report[section]
		if !ok {
			continue
		}
		var rows []map[string]json.RawMessage
		// JSON null decodes without an error, but is not an empty list.
		if json.Unmarshal(data, &rows) != nil || rows == nil {
			return nil, errors.New("invalid ssh-audit algorithm list")
		}
		found = true
		for _, row := range rows {
			if row == nil {
				return nil, errors.New("invalid ssh-audit algorithm row")
			}
			var name string
			if json.Unmarshal(row["algorithm"], &name) == nil {
				if q := names[name]; q != "" {
					out[q] = play.Yes
				}
			}
		}
	}
	if !found {
		return nil, errors.New("missing ssh-audit results")
	}
	return out, nil
}
