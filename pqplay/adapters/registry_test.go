// SPDX-License-Identifier: Apache-2.0 OR MIT

package adapters

import (
	"bytes"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/answers"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func target(p play.Protocol) Target {
	return Target{Host: play.Host, Port: 20443, ID: "config-example", Protocol: p}
}

func tool(t *testing.T, name string) Adapter {
	t.Helper()
	a, ok := ByName(name)
	if !ok || a.Name() != name {
		t.Fatalf("missing %s", name)
	}
	return a
}

func sample(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type result = map[play.Question]play.Answer

func check(t *testing.T, a Adapter, p play.Protocol, stdout, stderr string, code int, want result) {
	t.Helper()
	got, err := a.Parse(target(p), []byte(stdout), []byte(stderr), code)
	if want == nil {
		if err == nil || got != nil {
			t.Fatalf("wanted a failure without answers, got %v, %v", got, err)
		}
	} else if err != nil || got == nil || !maps.Equal(got, want) {
		t.Fatalf("got %v, %v, want %v", got, err, want)
	}
}

func TestRegistry(t *testing.T) {
	var names []string
	for _, a := range All() {
		names = append(names, a.Name())
		protocols := a.Protocols()
		protocols[0] = "changed"
		if slices.Contains(a.Protocols(), play.Protocol("changed")) {
			t.Fatal("protocols shared with caller")
		}
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"dig", "generic", "nmap", "openssl", "ssh-audit", "sslscan", "testssl.sh"}) {
		t.Fatal(names)
	}
	if a, ok := ByName("unrecognised"); ok || a != nil {
		t.Fatal("unknown tool selected")
	}
}

func TestCommands(t *testing.T) {
	const ca = "/lab files/test.pem"
	for _, tc := range []struct {
		name     string
		protocol play.Protocol
		args     []string
		version  string
	}{
		{"nmap", play.TLS, []string{"-n", "-Pn", "-sT", "-p", "20443", "--script", "+ssl-enum-ciphers", "--script-args", "tls.servername=localhost", "-oX", "-", "127.0.0.1"}, "--version"},
		{"nmap", play.SSH, []string{"-n", "-Pn", "-sT", "-p", "20443", "--script", "+ssh2-enum-algos", "-oX", "-", "127.0.0.1"}, "--version"},
		{"testssl.sh", play.TLS, []string{"--warnings", "off", "--nodns", "none", "--ip", "127.0.0.1", "--protocols", "--fs", "--server-defaults", "--server-preference", "--mapping", "iana", "--jsonfile-pretty", "{report}", "--add-ca", ca, "localhost:20443"}, "--version"},
		{"testssl.sh", play.SMTP, []string{"--warnings", "off", "--nodns", "none", "--ip", "127.0.0.1", "--protocols", "--fs", "--server-defaults", "--server-preference", "--mapping", "iana", "--jsonfile-pretty", "{report}", "--add-ca", ca, "--starttls", "smtp", "localhost:20443"}, "--version"},
		{"openssl", play.TLS, []string{"s_client", "-status", "-no_ign_eof", "-connect", "127.0.0.1:20443", "-servername", "localhost", "-verify_hostname", "localhost", "-CAfile", ca}, "version"},
		{"openssl", play.SMTP, []string{"s_client", "-status", "-no_ign_eof", "-connect", "127.0.0.1:20443", "-servername", "localhost", "-verify_hostname", "localhost", "-CAfile", ca, "-starttls", "smtp"}, "version"},
		{"sslscan", play.TLS, []string{"--xml=-", "--sni-name=localhost", "127.0.0.1:20443"}, "--version"},
		{"sslscan", play.SMTP, []string{"--xml=-", "--sni-name=localhost", "--starttls-smtp", "127.0.0.1:20443"}, "--version"},
		{"ssh-audit", play.SSH, []string{"-j", "-p", "20443", "127.0.0.1"}, "-h"},
	} {
		t.Run(tc.name+"-"+string(tc.protocol), func(t *testing.T) {
			a := tool(t, tc.name)
			if !slices.Contains(a.Protocols(), tc.protocol) {
				t.Fatal("missing protocol")
			}
			name, args, template := a.Command(target(tc.protocol), ca)
			if len(template) == 0 || template[0] != name || slices.Contains(template, ca) ||
				!strings.Contains(strings.Join(template, " "), "{port}") || slices.Contains(template, "{ca}") != slices.Contains(tc.args, ca) {
				t.Errorf("wrong template %q", template)
			}
			if name != tc.name || !slices.Equal(args, tc.args) {
				t.Fatal(name, args)
			}
			name, args = a.VersionCommand()
			if name != tc.name || !slices.Equal(args, []string{tc.version}) {
				t.Fatal(name, args)
			}
			args[0] = "changed"
			_, next := a.VersionCommand()
			if next[0] != tc.version {
				t.Fatal("version arguments shared")
			}
		})
	}
}

func TestCommandLimits(t *testing.T) {
	for _, a := range All() {
		if a.Name() == "generic" {
			continue
		}
		valid := target(a.Protocols()[0])
		if valid.Protocol == play.DNS {
			valid.Host = play.DNSName
		}
		for _, bad := range []Target{
			{Protocol: valid.Protocol, Host: "other.invalid", Port: 20443},
			{Protocol: valid.Protocol, Host: valid.Host, Port: 0},
			{Protocol: valid.Protocol, Host: valid.Host, Port: 65536},
			target("unsupported"),
		} {
			if name, args, _ := a.Command(bad, ""); name != "" || args != nil {
				t.Errorf("invalid target for %s", a.Name())
			}
		}
		if _, args, _ := a.Command(valid, ""); slices.Contains(args, "-CAfile") || slices.Contains(args, "--add-ca") {
			t.Fatal(args)
		}
	}
}

func TestUnreadableOutput(t *testing.T) {
	large := bytes.Repeat([]byte(" "), 1<<20)
	for _, tc := range []struct{ name, file string }{
		{"nmap", "nmap-tls.xml"}, {"generic", "generic.json"}, {"openssl", "openssl.txt"}, {"testssl.sh", "testssl.json"},
		{"sslscan", "sslscan-made-up.xml"}, {"ssh-audit", "ssh-audit-made-up.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := tool(t, tc.name)
			p := a.Protocols()[0]
			data := sample(t, tc.file)
			for _, s := range []string{"", "   ", "broken", data[:len(data)/4], data + data} {
				check(t, a, p, s, "", 0, nil)
				check(t, a, p, "", s, 0, nil)
			}
			check(t, a, p, data, "", -1, nil)
			check(t, a, p, data, "", 255, nil)
			for _, pair := range [][2][]byte{
				{append([]byte(data), large...), nil}, {nil, append([]byte(data), large...)},
				{large, []byte(data)}, {[]byte(data), large},
			} {
				if got, err := a.Parse(target(p), pair[0], pair[1], 0); err == nil || got != nil {
					t.Fatal("oversize", got, err)
				}
			}
			check(t, a, "unsupported", data, "", 0, nil)
		})
	}
}

// Failed attempts go into the same answers file as successful ones.
// Repeating one long bad field must not crowd out earlier results.
func TestDiagnosticLength(t *testing.T) {
	long := strings.Repeat("x", MaxOutput/2)
	generic := tool(t, "generic")
	for _, reply := range []string{
		`{"` + long + `":"no"}`,
		`{"scenario":"config-example","answers":{"` + long + `":"no"}}`,
		`{"scenario":"config-example","answers":{"tls.1.3":"` + long + `"}}`,
		`{"scenario":"config-example","millis":1` + strings.Repeat("0", MaxOutput/2) + `,"answers":{}}`,
	} {
		_, err := generic.Parse(target(play.TLS), []byte(reply), nil, 0)
		if err == nil || len(err.Error()) > 1024 {
			t.Error("expected a short failure for malformed output")
		}
	}
	if err := CheckVersion(tool(t, "openssl"), "LibreSSL "+long); err == nil || len(err.Error()) > 1024 {
		t.Error("expected a short version diagnostic")
	}
}

func TestGenericArguments(t *testing.T) {
	for _, argv := range [][]string{nil, {""}, {"   "}, {"command", "bad\x00argument"}} {
		if _, err := NewGeneric(argv); err == nil {
			t.Fatal("accepted invalid arguments")
		}
	}
	argv := []string{"./my tool", "{host}:{port}", "--file={ca}", "{scenario}", "{protocol}", "$(echo hi)", "", "{host}"}
	a, err := NewGeneric(argv)
	if err != nil {
		t.Fatal(err)
	}
	argv[0] = "changed"
	argv[1] = "also changed"
	want := []string{"localhost:20443", "--file=a file {host}", "config-example", "ssh", "$(echo hi)", "", "localhost"}
	for range 2 {
		prog, args, _ := a.Command(target(play.SSH), "a file {host}")
		if prog != "./my tool" || !slices.Equal(args, want) {
			t.Fatal(prog, args)
		}
		args[0] = "changed"
	}
	if prog, _ := a.VersionCommand(); prog != "" {
		t.Fatal("inferred a version command")
	}
	if prog, _, _ := tool(t, "generic").Command(target(play.SSH), ""); prog != "" {
		t.Fatal("unconfigured generic tool")
	}
}

func TestGenericAnswers(t *testing.T) {
	a := tool(t, "generic")
	data := sample(t, "generic.json")
	check(t, a, play.TLS, data, "diagnostic", 0, result{play.QTLS12: play.No, play.QTLS13: play.Yes, play.QPQ: play.Unknown})
	check(t, a, play.SSH, `{"scenario":"config-example","answers":{"ssh.kex.sha1":"unknown"}}`, "", 0, result{play.QSSHSHA1: play.Unknown})
	check(t, a, play.SMTP, `{"scenario":"config-example","answers":{}}`, "", 0, result{})
	check(t, a, play.TLS, data, "", 1, nil)
	check(t, a, play.SSH, data, "", 0, nil)
	for _, bad := range []string{
		"{}", "null", data + "!", data + "{}", strings.Repeat("[", 100) + strings.Repeat("]", 100),
		strings.Replace(data, "config-example", "other-example", 1),
		strings.Replace(data, "tls.1.2", "bogus", 1),
		strings.Replace(data, "unknown", "maybe", 1),
		strings.Replace(data, `"no"`, `"no", "tls.1.\u0032":"yes"`, 1),
		strings.Replace(data, `"version"`, `"other"`, 1),
		strings.Replace(data, `"answers"`, `"Answers":{}, "answers"`, 1),
		`{"scenario":"config-example","answers":null}`,
		`{"scenario":"config-example","answers":{},"error":"failed"}`,
		`{"tool":"a","version":"1","runs":[{"scenario":"config-example","answers":{}},{}]}`,
	} {
		check(t, a, play.TLS, bad, "", 0, nil)
	}
}

// A conversion between these structs only compiles when the fields
// match exactly. Clearing the answers on a full scenario would still
// leave the title, lesson and server factory available to an adapter.
func TestAdapterBoundary(t *testing.T) {
	type public struct {
		Host           string
		Port, MailPort int
		Protocol       play.Protocol
		ID             string
	}
	in := Target(public{play.DNSName, 20700, 20999, play.DNS, "dns-example"})
	a, err := NewGeneric([]string{"tool", "{host}", "{port}", "{mailport}", "{protocol}", "{scenario}"})
	if err != nil {
		t.Fatal(err)
	}
	if _, args, _ := a.Command(in, ""); !slices.Equal(args, []string{play.DNSName, "20700", "20999", "dns", "dns-example"}) {
		t.Fatal(args)
	}
	if _, err := a.Parse(in, []byte(`{"scenario":"dns-example","answers":{}}`), nil, 0); err != nil {
		t.Fatal(err)
	}
}

func TestGenericAndFileAgree(t *testing.T) {
	a := tool(t, "generic")
	const run = `{"millis":5,"answers":{"tls.1.3":"yes"},"scenario":"config-example"}`
	file := func(r string) string { return `{"runs":[` + r + `],"tool":"sample","version":"1"}` }
	for _, bad := range []string{
		strings.Replace(run, "answers", "Answers", 1),
		strings.Replace(run, "5", "null", 1),
		strings.Replace(run, `"millis":5`, `"error":null`, 1),
		strings.Replace(run, `"millis":5`, `"error":"\ud800"`, 1),
		strings.Replace(run, "5", `5,"milli\u0073":2`, 1),
		run + " {}",
	} {
		if _, err := answers.Read(strings.NewReader(file(bad))); err == nil {
			t.Errorf("file accepted %q", bad)
		}
		check(t, a, play.TLS, bad, "", 0, nil)
		check(t, a, play.TLS, file(bad), "", 0, nil)
	}
	check(t, a, play.TLS, strings.Replace(file(run), "sample", `sample\ud800`, 1), "", 0, nil)
	check(t, a, play.TLS, file(run+","+run), "", 0, nil)
	check(t, a, play.TLS, file(run), "", 0, result{play.QTLS13: play.Yes})
	check(t, a, play.TLS, run, "", 0, result{play.QTLS13: play.Yes})
}
