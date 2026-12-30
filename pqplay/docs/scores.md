# Scores of four real programs

Recorded on 30 December 2026 on one Apple silicon Mac, one attempt for each server, with the commands in
the [adapters](../adapters/README.md). The answers are in the linked files, so you can score them again.

| Program | Right | Wrong | Overclaim | Abstained | Silent | Failed | Attempts that failed |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [testssl.sh 3.2.1](scores/testssl.json) | 583 | 2 | 0 | 0 | 498 | 19 | 5 of 97 |
| [Nmap 7.98](scores/nmap.json) | 115 | 0 | 0 | 0 | 862 | 75 | 8 of 106 |
| [`openssl s_client` 4.1.1](scores/openssl.json) | 272 | 0 | 0 | 0 | 720 | 110 | 17 of 97 |
| [DiG 9.10.6](scores/dig.json) | 42 | 0 | 0 | 0 | 4 | 0 | 0 of 24 |

A fact is **right** when the answer matches it, **wrong** when it says the opposite, an **overclaim** when
nobody outside could know, **abstained** when the program said "unknown" but the answer could be found, and
**silent** when it gave no answer. When an attempt gives no usable report, all its facts count as **failed**.

## How to read this

- **This is not a ranking.** The programs have different jobs and answered different questions.
  `openssl s_client` and `dig` are not scanners. Nmap ran only the two scripts that its adapter asks for.
- **Silent is not wrong.** The program may not look at the question, may not say, or may say it in a part of
  its report that our adapter does not read.
- **Failed can be the correct behaviour.** Many of these servers refuse, drop or break connections on purpose.
- **The reading is ours.** Commands, options and adapters can hold our mistakes. Our first recording of
  testssl.sh counted 16 failed attempts, and 11 of them were our fault. If you maintain one of these
  programs and a line looks wrong, please open an issue. We will correct it and record it again.
- **The versions are those that were installed here.** Others may answer more.
- We have no connection to these programs.

## What testssl.sh got wrong

`two-silent-a` and `two-silent-b` accept `tls.1.2`. Both go silent when an offer contains one old cipher suite,
`TLS_RSA_WITH_AES_128_GCM_SHA256`, as a filter in front of a server might do. testssl.sh had that suite in its
offers, got no reply and reported "TLS 1.2 not offered". The same offer without that suite gets a TLS 1.2 answer.
testssl.sh did try other lists without it, but those held no suite that the server knows. Further down, its report
names signature algorithms for TLS 1.2, so a careful reader can see that something does not fit.
[A film of 40 seconds](video/README.md) shows the case.

## Attempts that failed

- **testssl.sh** stopped with an error on five mail servers. On `mail-plain`, `mail-454`, `two-mail-a` and
  `two-mail-b` nobody can start TLS, so an error is a fair answer. `mail-lowercase` does offer
  it, but writes `starttls` in lower case, which SMTP allows. testssl.sh said "No STARTTLS found in handshake".
- **Nmap** gave no script result on eight servers. Four accept nothing but a post-quantum or hybrid key
  exchange, two are always busy, one splits its records in an unusual way, and one sends
  text before its SSH greeting.
- **`openssl s_client`** makes one connection with its usual offer and does not try again. A server that drops
  or refuses that one gives it nothing to report.

## How stable the numbers are

We ran testssl.sh twice, first one server at a time with the older settings, and then several at once with the
settings recorded here. On all 81 servers where both runs gave a report, the answers were the same. For the
other three programs we keep one recorded run each.

## Do it again

In the `pqplay` folder, after building it as the [README](../README.md) shows:

```sh
./pqplay score docs/scores/testssl.json docs/scores/nmap.json
./pqplay run --tool testssl.sh --timeout 10m -o testssl.json
```

The second command starts one local server after another and took about 45 minutes here. Nmap took one minute,
the other two a few seconds.
