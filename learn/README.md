# Which keys fall, and which stay

RSA, X25519 and P-384 rest on problems that take an ordinary computer longer than
anyone can wait. In 1994 Peter Shor showed that a quantum computer could solve
them quickly. This folder runs his method on a key so small that a laptop can
imitate the quantum computer.

In this folder:

```sh
python3 shor.py        # factor 15
python3 shor.py 21     # factor 21, with runs that fail and are repeated
python3 grover.py      # search 64 keys for the right one
python3 test_shor.py && python3 test_grover.py   # check the mathematics
```

Python 3 is enough. Nothing has to be installed.

## What you see

Take a number, such as 7, and write down its powers modulo 15: 7, 4, 13, 1, and
then the same four again. Whoever knows the length of that cycle can work out that
15 is 3 × 5. For 15 you can count the cycle by hand. For a real RSA key it is
hundreds of digits long.

A quantum computer does not count. It prepares all the powers at once and then
applies a transform, a relative of the one that finds the notes in a chord. The
answers that do not fit the cycle cancel each other out, and the ones that do fit
remain. The bars show how likely each reading is. One reading and a little school
arithmetic give the length, and with it the factors.

Some readings say nothing useful. The program shows those too, and tries again.

## What it does not show

- **It breaks no real key.** A simulation has to store 2^n numbers for n qubits.
  Factoring 21 takes 15 qubits here. A real key needs thousands of them.
- **Nobody has built the machine.** The qubits of today make errors, and correcting
  the errors takes many physical qubits for each dependable one. Published
  estimates of the size needed have come down over the years and still differ
  widely. Nobody can give you a date.
- **It is not about AES.** Shor's method does not apply to AES-256 or to SHA-2.

## Why AES-256 stays

`grover.py` runs the other famous quantum method, published by Lov Grover in 1996.
It searches for one right key among many. Where trying them one by one takes half of
all keys on average, it needs about the square root of their number. The bars show
the chance of reading the right key growing with every step, and shrinking again if
you go on for too long.

That halves the length of a key in bits, at most. A 256-bit key would still take
about 2^127.7 steps, one after another. This is why `hybrid-file-crypto` encrypts
content with AES-256 and replaces only the key exchange and the signature.

## Why act before the machine exists

Somebody can copy an encrypted file today and keep it. If it still matters when the
machine arrives, it can be read then.
[`hybrid-file-crypto`](../kit/README.md) runs on ordinary computers and uses ML-KEM
and ML-DSA, which rest on a different problem that Shor's method does not solve. It
combines them with the older methods, because the new ones have been studied for a
shorter time. What that does and does not promise is in the
[threat model](../kit/docs/threat-model.md).
