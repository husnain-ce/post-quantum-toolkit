# How the samples were made

Except where a row says recorded, these are small, hand-written extracts for
an invented lab run on port 20443. Their values, combinations and timings are
illustrative, and they omit unrelated fields.

| Files | Local evidence and construction |
| --- | --- |
| `testssl.json`, `testssl-smtp.json` | Followed testssl.sh 3.2.1's `fileout_pretty_json_banner`, `fileout_json_finding`, `fileout_json_section` and `fileout_json_footer`. Chose findings from `run_protocols`, `run_fs`, `ciphers_by_strength`, `cipher_pref_check` and the certificate output. Used the bundled curve and cipher mappings. The SMTP example pairs a qualified result with a warning for the same version. |
| `nmap-tls.xml` | Used Nmap 7.98's `nmap.dtd`, `nse_main.lua` XML writer and the `ssl-enum-ciphers.nse` XML example and `try_protocol`. Chose cipher names and group spellings from `nselib/tls.lua`, including its TLS 1.3 `AKE` name. The retry group is deliberately present. |
| `nmap-ssh.xml` | Used the same XML envelope and the `ssh2-enum-algos.nse` XML example. Its `output` function splits the lists from `nselib/ssh2.lua`. Included RSA with two signature algorithms and a hybrid KEX name from the Go SSH library to distinguish offers from completed exchanges. |
| `sslscan-made-up.xml` | Made up for the XML format in the source of sslscan 2.2.5. Includes explicit protocol results, two accepted suites and a group name that must not supply a default. No tool was run. |
| `ssh-audit-made-up.json` | Made up for the JSON format in the source of ssh-audit 3.3.0 to 4.0.0. Names in offers, notes and recommendations deliberately differ. No tool was run. |
| `openssl*.txt` | Recorded from OpenSSL 4.1.1 `s_client -status` against the lab: standard output, and standard error in the `-stderr` files. Certificate bodies, session secrets, session tickets, signature bytes and the lines after the session block were removed. The names are those of the lab's test authorities. |
| `dig-*.txt` | Recorded from DiG 9.10.6 against the lab's DNS scenarios, unedited. The name says which scenario. |
| `generic.json` | Filled in an `answers.File` containing a single `answers.Run` for a fictional tool and scenario. |

The Go tests change individual fields, remove parts, repeat results and
construct oversized inputs in memory. Expected maps include every answer
the parser should give, so an extra claim also fails the test.
