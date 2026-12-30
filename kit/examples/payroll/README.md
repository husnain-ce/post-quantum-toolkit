# Send a payroll total

A payroll office sends one line to the program that pays: a batch number and a total.
The line must come from the office, nobody else may read it, and it must not be paid
twice when the same file arrives twice. The office uses Go and the receiver Python.

Start in `kit/examples` with Go 1.27, and Python 3.11 or later with `cryptography` 49.

```sh
here=$PWD
export PYTHONPATH="$here/../python/src"
work=$(mktemp -d)
go build -o "$work/send" ./payroll
go build -o "$work/hfc" github.com/husnain-ce/post-quantum-toolkit/kit/go/cmd/hfc
cd "$work"
mkdir office receiver
./hfc keygen signing --suite hybrid-x25519 --out office/sign
./hfc keygen encryption --suite hybrid-x25519 --out receiver/decrypt
./hfc policy --purpose payroll --signed --suite hybrid-x25519 --out policy
cp policy receiver/decrypt.pub office/
cp policy office/sign.pub receiver/
(cd office && printf '17 900\n' | ../send ../batch.hfc)
cd receiver
python3.12 "$here/payroll/receive.py" --init-ledger
python3.12 "$here/payroll/receive.py" < ../batch.hfc
python3.12 "$here/payroll/receive.py" < ../batch.hfc
```

The first delivery prints `accepted`. The second prints `replay` and exits with 1.

The two folders stand for two computers. In real use, the office and the receiver
exchange their public keys and the policy in advance, over a channel they trust.

## How it works

A signature proves who made a file. It does not prove that the file is new:
[an old one still opens](../../SPEC.md#8-what-a-file-does-and-does-not-prove). So the
batch number is part of the signed content, and the receiver keeps a ledger of the
numbers it has accepted. The number is the ledger's primary key. Writing the payment
and marking it as seen are therefore one step, even with two receivers at once.

Initialization publishes a complete database under an unused name. If interrupted
before that point, retry initialization. After an interrupted delivery, retry
with the same batch number and check the ledger if the receiver reports a replay.
An interrupted run can leave `.init-*` or `.payroll-*` scratch files.

Both programs also show how to turn each kind of error into something a person can do.

## What it does not do

- It moves no money and does not check that the batches arrive in order.
- The ledger is not encrypted. If somebody restores an old copy of it, old batches
  are accepted again.
- The office must use the same number when it sends a batch again, also after a
  change of key.
