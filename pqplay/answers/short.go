// SPDX-License-Identifier: Apache-2.0 OR MIT

package answers

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// ShortScope records the input to selection, including protocols the
// runner might never reach if interrupted. The file supplies no proof.
type ShortScope struct {
	Protocols []play.Protocol `json:"protocols"`
	Family    string          `json:"family,omitempty"`
}

func (s *ShortScope) read(d *json.Decoder) error {
	err := object(d, func(name string) error {
		switch name {
		case "family":
			if err := scalar(d, &s.Family); err != nil {
				return err
			}
			if s.Family == "" {
				return errors.New("empty family")
			}
			return nil
		case "protocols":
			return d.Decode(&s.Protocols)
		default:
			return errors.New("unknown field")
		}
	})
	if err != nil {
		return err
	}
	return s.check()
}

func (s ShortScope) check() error {
	if s.Family != "" && !slices.ContainsFunc(play.Families, func(f play.Family) bool { return f.Name == s.Family }) {
		return fmt.Errorf("unknown short selection family %q", s.Family)
	}
	if len(s.Protocols) == 0 {
		return errors.New("short selection needs protocols")
	}
	for i, p := range s.Protocols {
		if slices.Contains(s.Protocols[:i], p) || !slices.ContainsFunc(play.Questions, func(q play.QuestionInfo) bool { return slices.Contains(q.Protocols, p) }) {
			return fmt.Errorf("unknown or repeated short selection protocol %q", p)
		}
	}
	return nil
}

// ShortReport describes distinct attempts, regardless of repeats or
// failures. The verdicts still count every fact on every recorded run.
type ShortReport struct {
	Summary        string            `json:"summary"`
	ProvedSmallest bool              `json:"proved_smallest"`
	Omitted        []OmittedScenario `json:"omitted"`
}

// OmittedScenario explains what another server exercises without adding
// any unplayed facts to the verdicts.
type OmittedScenario struct {
	ID       string        `json:"id"`
	Protocol play.Protocol `json:"protocol"`
	Title    string        `json:"title"`
}

func (s ShortScope) report(list []play.Scenario, attempts map[string][]int) (*ShortReport, error) {
	if err := s.check(); err != nil {
		return nil, err
	}
	var eligible []play.Scenario
	protocols := make([]string, len(s.Protocols))
	for i, p := range s.Protocols {
		protocols[i] = string(p)
	}
	scope := strings.Join(protocols, ", ")
	if s.Family != "" {
		scope += " in family " + s.Family
	}
	omitted := []OmittedScenario{}
	for _, item := range list {
		if (s.Family == "" || item.Family == s.Family) && slices.Contains(s.Protocols, item.Protocol) {
			eligible = append(eligible, item)
			if len(attempts[item.ID]) == 0 {
				omitted = append(omitted, OmittedScenario{item.ID, item.Protocol, item.Title})
			}
		} else if len(attempts[item.ID]) != 0 {
			return nil, fmt.Errorf("%s outside short selection", item.ID)
		}
	}
	plan, err := play.Short(eligible)
	if err != nil {
		return nil, err
	}
	match := len(plan.Scenarios) == len(attempts) && !slices.ContainsFunc(plan.Scenarios, func(item play.Scenario) bool { return len(attempts[item.ID]) == 0 })
	summary := plan.Summary()
	if !match {
		summary = fmt.Sprintf("Short selection differs from the current plan. Minimum unproved. A full run adds %d of the %d eligible scenarios.", len(omitted), len(eligible))
	}
	summary += " Scope covers " + scope + ". Coverage counts attempts, including failures. Other scenarios can expose different behaviour. Use a full run before comparing tools."
	return &ShortReport{Summary: summary, ProvedSmallest: match, Omitted: omitted}, nil
}
