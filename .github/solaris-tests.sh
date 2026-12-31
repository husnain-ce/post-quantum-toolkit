#!/bin/sh
# SPDX-License-Identifier: Apache-2.0 OR MIT
# Run the Go tests of both projects inside the virtual machine. See solaris.yml.
set -eu

PATH=/usr/xpg4/bin:$PWD/.toolchain/go/bin:/usr/bin:/usr/sbin
GOTOOLCHAIN=local GOPROXY=off GOFLAGS=-buildvcs=false CGO_ENABLED=0
GOCACHE=$PWD/.toolchain/cache
export PATH GOTOOLCHAIN GOPROXY GOFLAGS CGO_ENABLED GOCACHE

uname -a
go version

go -C kit/go vet ./...
go -C kit/go test -count=1 ./...
go -C pqplay vet ./...
go -C pqplay test -count=1 ./...

# One file through the command, from key to opened copy.
work=$(mktemp -d)
go -C kit/go build -o "$work/hfc" ./cmd/hfc
cd "$work"
echo "Annual report" > report.txt
./hfc keygen encryption --suite hybrid-x25519 --out team.key
./hfc keygen signing --suite hybrid-x25519 --out office
./hfc policy --purpose archive --suite hybrid-x25519 --signed --out policy.txt
./hfc seal --policy policy.txt --purpose archive --to team.key.pub --sign office --in report.txt --out report.hfc
./hfc open --policy policy.txt --purpose archive --key team.key --trust office.pub --in report.hfc --out copy.txt
cmp report.txt copy.txt
ls -l
echo "a signed file was sealed and opened"
