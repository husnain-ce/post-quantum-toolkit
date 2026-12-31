// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"os"
	"testing"
)

func TestWindowsNames(t *testing.T) {
	data, err := os.ReadFile("../../../vectors/windows-names.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct {
		Message       string
		Refuse, Allow []string
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	for _, path := range cases.Refuse {
		if err := checkWindowsName(path); err == nil || err.Error() != cases.Message {
			t.Errorf("expected refusal for %q, got %v", path, err)
		}
	}
	for _, path := range cases.Allow {
		if err := checkWindowsName(path); err != nil {
			t.Errorf("%q: %v", path, err)
		}
	}
}
