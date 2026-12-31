<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Checking a download

The programs are on the [releases page](https://github.com/husnain-ce/post-quantum-toolkit/releases).

Choose **hfc** to seal and open files or **pqplay** to list scenarios and
score saved answers. Get the archive and `SHA256SUMS` from the same release.
You need no Go installation to run the commands. These are the Go programs.
The Python, TypeScript and Rust versions are used from the source.

| Computer | hfc | pqplay |
| --- | --- | --- |
| Linux x86_64 | hfc-linux-amd64.tar.gz | pqplay-linux-amd64.tar.gz |
| Linux aarch64 | hfc-linux-arm64.tar.gz | pqplay-linux-arm64.tar.gz |
| Mac with an Intel processor | hfc-darwin-amd64.tar.gz | pqplay-darwin-amd64.tar.gz |
| Mac with Apple silicon | hfc-darwin-arm64.tar.gz | pqplay-darwin-arm64.tar.gz |
| Windows x64 | hfc-windows-amd64.zip | pqplay-windows-amd64.zip |
| Windows ARM64 | hfc-windows-arm64.zip | pqplay-windows-arm64.zip |
| Solaris x86, 64 bit | hfc-solaris-amd64.tar.gz | pqplay-solaris-amd64.tar.gz |

The tests run on Linux x86_64, Apple silicon Macs, Windows x64 and Solaris.
The programs for the other processors are cross-compiled and have not been run. See [systems and processors](../kit/docs/systems.md)
for what has been tried. The [file format](../kit/SPEC.md) is a draft.
Only its authors have reviewed it. Try disposable data first.

## Check before opening

A matching SHA-256 digest catches a damaged download or a file that
differs from the listed copy. The sums come from the same place as the
archives. Someone who can replace both can make this check pass.

[A workflow](../.github/workflows/release.yml) on GitHub's machines builds
each release on Linux and on macOS and stops unless both give the same bytes.
GitHub then signs a statement that names the commit and the workflow
for each file. With the [GitHub command](https://cli.github.com) signed in you can check it:

```text
gh attestation verify hfc-linux-amd64.tar.gz --repo husnain-ce/post-quantum-toolkit
```

This says where the file was built. It does not say that the code is good.
To depend on neither GitHub nor us, build the programs from source you have
read and compare them, as described below.

Expect warnings on macOS and Windows. There is no signature of a publisher
on either program and the Mac files are not notarised. A local signature
added by the Go linker on Apple silicon identifies no publisher.

Run the check in the download folder. Use the name from the table in
place of the example. **Stop** on a missing entry, a mismatch, an error
or no output. Look for the exact filename and `OK`.

### Linux

```sh
file=hfc-linux-amd64.tar.gz
hash=$(awk -v f="$file" '
  $2 == f { sums[++n] = $1 }
  END {
    if (n != 1 || sums[1] !~ /^[0-9a-f]{64}$/) exit 1
    print sums[1]
  }' SHA256SUMS) &&
  printf '%s  %s\n' "$hash" "$file" | sha256sum -c -
```

### macOS

```sh
file=hfc-darwin-arm64.tar.gz
hash=$(awk -v f="$file" '
  $2 == f { sums[++n] = $1 }
  END {
    if (n != 1 || sums[1] !~ /^[0-9a-f]{64}$/) exit 1
    print sums[1]
  }' SHA256SUMS) &&
  printf '%s  %s\n' "$hash" "$file" | shasum -a 256 -c -
```

### Windows PowerShell

```powershell
$file = 'hfc-windows-amd64.zip'
$pattern = '^[0-9a-f]{64}  ' + [regex]::Escape($file) + '$'
$lines = @(Get-Content -LiteralPath .\SHA256SUMS -ErrorAction Stop |
    Where-Object { $_ -cmatch $pattern })
if ($lines.Count -ne 1) { throw 'Expected one checksum for this file' }
$actual = (Get-FileHash -LiteralPath $file -Algorithm SHA256 -ErrorAction Stop).Hash
if ($actual -ne $lines[0].Substring(0, 64)) { throw 'Checksum mismatch' }
"$file OK"
```

If you have **all 14 archives**, `sha256sum -c SHA256SUMS` on Linux
or `shasum -a 256 -c SHA256SUMS` on macOS checks them together.

Extract each checked file into its own empty, private folder. For example,
on Linux or macOS run `mkdir trial` and then `tar -xzf "$file" -C trial`.
On Windows use **Extract All**. Read `README.txt` in that folder for a
short example. Both licences and the dependency notices travel with
the program. The pqplay archive includes two fictional answers files.

## Rebuild and compare

Use a clean Git checkout of the matching commit. A source ZIP lacks
the Git information the [builder](build.py) needs. On a Mac or Linux
build host use Git, Python 3.12 and exactly Go 1.27.5 on `PATH`. The
`go.mod` files accept an older patch version, but a release needs the
repairs of the later ones. A different patch version changes the program. Start at the repository root.

The builder works offline. It reads the cached ZIPs for the dependencies
in `pqplay/go.sum` from `GOMODCACHE`, normally `$HOME/go/pkg/mod`.
If they are missing, prepare the cache on a connected machine first
with `GOTOOLCHAIN=local GOWORK=off go -C pqplay mod download`.
Keep the downloaded release files outside the checkout, here in
`../downloads`. Choose an empty or absent output folder in a private
parent directory.

```sh
python3.12 -IB release/build.py --root . --out ../rebuilt
cmp ../downloads/SHA256SUMS ../rebuilt/SHA256SUMS
cmp ../downloads/hfc-darwin-arm64.tar.gz ../rebuilt/hfc-darwin-arm64.tar.gz
```

Use your archive name on the last line. Each `cmp` should exit with
status zero and print nothing. The first compares all listed digests.
The second compares every byte of your archive.

The module folders default to `pqplay` and `kit/go`. You can select
other folders under the same root with `--pqplay` and `--hfc`.
The builder reads committed bytes directly, so Git's local line ending
settings and ignored files stay out of the result. It checks module ZIPs
with Go and ignores local Go flags and workspaces. Each run uses fresh caches.
The archive entries have fixed names, order, modes, owners and times.
Stored blocks cost more space but remove differences between compressors.
One directory rename makes the finished set visible. If a process is
killed, a hidden `.release-` folder may remain beside the destination.
Leave it alone until you know the process has stopped.
