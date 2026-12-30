// SPDX-License-Identifier: Apache-2.0 OR MIT

package adapters

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// MaxOutput is the combined byte limit for one invocation. The caller
// should enforce it while collecting the streams, before calling Parse.
const MaxOutput = 1 << 20

// ReportFile is an argument for a tool that writes its report to a file.
// The caller replaces it with a path that does not exist yet, and passes
// what the tool wrote there to Parse in place of stderr.
const ReportFile = "{report}"

const loopback = "127.0.0.1"

type findings = map[play.Question]play.Answer

type adapter struct {
	name      string
	protocols []play.Protocol
	version   string
	template  func(play.Protocol, bool) []string
	parse     func(Target, []byte, []byte) (findings, error)
}

// All lists the available formats. The generic entry can parse answers.
// Use NewGeneric to give it a command.
func All() []Adapter {
	return []Adapter{
		adapter{"testssl.sh", []play.Protocol{play.TLS, play.SMTP}, "--version", testsslCommand, parseTestSSL},
		adapter{"nmap", []play.Protocol{play.TLS, play.SSH}, "--version", nmapCommand, parseNmap},
		adapter{"openssl", []play.Protocol{play.TLS, play.SMTP}, "version", opensslCommand, parseOpenSSL},
		adapter{"dig", []play.Protocol{play.DNS}, "-v", digCommand, parseDig},
		adapter{"sslscan", []play.Protocol{play.TLS, play.SMTP}, "--version", sslscanCommand, parseSSLScan},
		adapter{"ssh-audit", []play.Protocol{play.SSH}, "-h", sshAuditCommand, parseSSHAudit},
		generic(nil),
	}
}

// ByName looks up an exact name from All.
func ByName(name string) (Adapter, bool) {
	for _, a := range All() {
		if a.Name() == name {
			return a, true
		}
	}
	return nil, false
}

func (a adapter) Name() string { return a.name }

func (a adapter) Protocols() []play.Protocol { return slices.Clone(a.protocols) }

func (a adapter) Command(t Target, caFile string) (program string, args, template []string) {
	// A DNS target names the zone to ask about. The others name the server.
	host := play.Host
	if t.Protocol == play.DNS {
		host = play.DNSName
	}
	if t.Host != host || t.Port < 1 || t.Port > 65535 || !slices.Contains(a.protocols, t.Protocol) {
		return "", nil, nil
	}
	template = a.template(t.Protocol, caFile != "")
	if len(template) == 0 {
		return "", nil, nil
	}
	// Expand only the arguments, once. Values can contain tokens or
	// coincide with literal text elsewhere in the original vector.
	r := strings.NewReplacer("{host}", t.Host, "{port}", strconv.Itoa(t.Port),
		"{mailport}", strconv.Itoa(t.MailPort), "{ca}", caFile, "{scenario}", t.ID, "{protocol}", string(t.Protocol))
	args = make([]string, len(template)-1)
	for i, arg := range template[1:] {
		args[i] = r.Replace(arg)
	}
	return template[0], args, template
}

func (a adapter) VersionCommand() (string, []string) {
	if a.version == "" {
		return "", nil
	}
	return a.name, []string{a.version}
}

func (a adapter) Parse(t Target, stdout, stderr []byte, exitCode int) (findings, error) {
	if len(stdout) > MaxOutput || len(stderr) > MaxOutput-len(stdout) {
		return nil, errors.New("scanner output exceeds 1 MiB")
	}
	if !slices.Contains(a.protocols, t.Protocol) {
		return nil, errors.New("unsupported scenario protocol")
	}
	// Some tools encode findings in the status. In either case we
	// still need a complete report for this attempt.
	switch {
	case exitCode == 0:
	case a.name == "testssl.sh" && exitCode > 0 && exitCode < 242: // 3.2.1 sums results in lets_roll
	case a.name == "ssh-audit" && (exitCode == 2 || exitCode == 3): // a warning or a failure among the findings
	default:
		return nil, fmt.Errorf("%s exited with status %d", a.name, exitCode)
	}
	return a.parse(t, stdout, stderr)
}
