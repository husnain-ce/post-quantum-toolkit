# File size, time and memory

How much larger does a file get, how long does it take, and how much memory does it
need? We measured the Go, Python and TypeScript libraries on one laptop on 30 December 2026,
and all four commands [next to other programs](#next-to-other-programs) on 31 December.

For one reader, allow about 1.3 to 1.9 KB plus 28 bytes per started 64 KiB.
Signing adds about 3.4 to 4.8 KB. With one reader and `hybrid-x25519`,
unsigned 64 MiB calls had medians from 13 to 58 ms.

## Size

Start with the content length. Add the purpose name in bytes and the
following costs from the [specification](../SPEC.md).

| Part | `hybrid-x25519` | `hybrid-p384` | `pure-1024` |
| --- | ---: | ---: | ---: |
| Fixed header fields and check value | 90 | 106 | 106 |
| Each reader | 1,200 | 1,745 | 1,648 |
| Signer ID and signature | 3,405 | 4,755 | 4,659 |
| Each started 64 KiB of content | 28 | 28 | 28 |

Empty content counts as one piece. An unsigned 1 MiB file for one
`hybrid-x25519` reader with purpose `archive` grows by 1,745 bytes
(`7 + 90 + 1200 + 16 × 28`). The program checks every file it makes.

## Time

Milliseconds to **seal / open** a file for one reader with `hybrid-x25519`, the middle
value of nine rounds. For comparison, the last column is AES-256-GCM alone, called
once for the whole content. Each open immediately follows its seal.

| | 1 KiB | 1 MiB | 8 MiB | 64 MiB | 64 MiB, signed | 64 MiB, only AES |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Go | 0.1 / 0.1 | 0.3 / 0.3 | 1.8 / 1.7 | 13 / 13 | 58 / 55 | 16 / 14 |
| Python | 0.5 / 0.8 | 0.7 / 1.0 | 2.8 / 2.6 | 20 / 15 | 66 / 56 | 13 / 12 |
| TypeScript | 0.7 / 0.5 | 1.3 / 1.0 | 7.2 / 9.1 | 58 / 47 | 98 / 86 | 20 / 26 |

Signing includes hashing the whole file. These timings do not isolate that cost.

Sealing wraps the file key once per reader. Here are the unsigned 1 KiB
medians for 64 readers.

| | Go | Python | TypeScript |
| --- | ---: | ---: | ---: |
| `hybrid-x25519` | 6.0 / 0.2 | 24 / 0.9 | 11 / 0.8 |
| `hybrid-p384` | 26 / 0.5 | 123 / 3.0 | 120 / 2.7 |
| `pure-1024` | 4.3 / 0.2 | 12 / 0.9 | 5.3 / 0.7 |

Opening hardly depends on the number of readers, because a reader finds their own entry
by its ID.

## Memory

Median of five fresh processes' peak resident memory in MiB to **seal / open**
one unsigned `hybrid-x25519` file for one reader. This includes startup,
keys, input and runtime. Growth compares 64 MiB with empty input.

| | Empty | 1 MiB | 8 MiB | 64 MiB | Growth for each MiB of content |
| --- | ---: | ---: | ---: | ---: | ---: |
| Go | 5 / 6 | 8 / 8 | 23 / 23 | 135 / 135 | 2.0 |
| Python | 28 / 28 | 30 / 30 | 44 / 44 | 156 / 156 | 2.0 |
| TypeScript | 57 / 57 | 62 / 62 | 99 / 97 | 397 / 381 | 5.3 / 5.1 |

All of them hold the whole file in memory until it has been checked. The
process totals include any copies made by the runtime and the library.

## Next to other programs

![Time and memory of our four commands, age, rage and OpenSSL](compare.svg)

These are whole programs, started once per file, as from a terminal. Milliseconds to **seal / open** a
file for one reader, then the larger peak of memory of the two. All of them use ML-KEM-768 with X25519,
except OpenSSL, which uses ML-KEM-768 alone. Only our signed row signs.

<!-- compare_picture.py prints this table -->
| | 1 KiB | 1 MiB | 64 MiB | 256 MiB |
| --- | ---: | ---: | ---: | ---: |
| hfc, Go | 11 / 11 ms, 10 MiB | 12 / 11 ms, 14 MiB | 69 / 66 ms, 234 MiB | 223 / 217 ms, 586 MiB |
| hfc, Go, signed | 12 / 11 ms, 11 MiB | 14 / 12 ms, 15 MiB | 112 / 108 ms, 234 MiB | 377 / 372 ms, 586 MiB |
| hfc, Rust | 7.6 / 7.8 ms, 2 MiB | 9.3 / 9.0 ms, 4 MiB | 79 / 90 ms, 130 MiB | 280 / 335 ms, 514 MiB |
| hfc, Python | 65 / 64 ms, 29 MiB | 67 / 64 ms, 31 MiB | 105 / 100 ms, 159 MiB | 212 / 190 ms, 543 MiB |
| hfc, TypeScript | 43 / 42 ms, 57 MiB | 45 / 45 ms, 63 MiB | 148 / 135 ms, 328 MiB | 398 / 368 ms, 1,092 MiB |
| age | 5.3 / 5.2 ms, 10 MiB | 6.5 / 6.4 ms, 10 MiB | 71 / 78 ms, 10 MiB | 278 / 283 ms, 10 MiB |
| rage | 8.0 / 7.5 ms, 8 MiB | 9.3 / 8.9 ms, 9 MiB | 110 / 131 ms, 9 MiB | 412 / 482 ms, 9 MiB |
| OpenSSL cms | 6.2 / 5.8 ms, 5 MiB | 7.0 / 7.6 ms, 8 MiB | 75 / 130 ms, 373 MiB | 285 / 504 ms, 1,536 MiB |

What to read from it:

- **age and rage need about 10 MiB for any file.** They stream. We hold the whole file, so ours grows with it.
  Only for small files does our Rust command need less than they do.
- **age is the quickest up to 1 MiB.** At 64 MiB our Go command, age and OpenSSL take about the same time to
  seal. At 256 MiB our Go command took 223 ms, against 278 for age and 285 for OpenSSL.
- **Python and TypeScript start slowly.** Most of their time for small files is the start of the runtime. A
  program that uses the library pays it once.
- **Our commands wait until the disk has the file** ([output files](../docs/output.md)). We did not look at
  how the other programs handle this, and it can explain a part of the difference for small files.
- **The order changes with the size.** Differences of a few milliseconds can be chance. Do not choose by these numbers. Every program here is fast enough
  for most work, and [other differences](../../COMPARISON.md) matter more.

Bytes added to a file of 1 KiB: ours 1,319, or 4,724 with a signature, OpenSSL 1,344, age 1,659, rage 1,700
to 1,800. For large files ours adds 28 bytes for each 64 KiB, age and rage 16.

We used age 1.4.0, rage 0.13.0 and OpenSSL 4.1.1. rage adds a random unused entry to its header,
so its size changes from file to file.
The programs take turns in a random order, 11 rounds for each size. Every opened file is compared with the original.
[compare.json](compare.json) has every single time. To repeat it, name the programs you have:

```sh
AGE=age AGE_KEYGEN=age-keygen RAGE=rage RAGE_KEYGEN=rage-keygen OPENSSL=openssl \
  HFC_RUST=kit/rust/target/release/hfc python3.12 -B kit/measure/compare.py
python3 -B kit/measure/compare_picture.py
```

Build ours first, with `make -C kit/typescript build` and `cargo build --release` in `kit/rust`.

## Run it yourself

Use a Unix host with the tools that the [kit's checks](../README.md) need.
The Python worker imports `resource`. The Go worker alone also compiles for
Windows. See [systems and processors](../docs/systems.md). From the root of
the repository, run the following command.

```sh
python3.12 -B kit/measure/measure.py
```

This replaces [results.json](results.json). Use `--quick` for a smaller sample.
To read the saved medians, spread and slowest calls, run
`python3 -B kit/measure/show.py`. Before replacing the published results,
run `python3.12 -B kit/measure/check_docs.py` to check the tables and file sizes.

## How far to trust this

- One Apple M4 Pro with 24 GiB, macOS 27.3, Go 1.27.5, Python 3.12.11 with `cryptography`
  49.0.0, Node 24.11.1. Other programs were running.
- Seal and open timers exclude setup and key generation. Workers warm up
  once at 1 KiB. Garbage collection and scheduling pauses can count. Python's
  signed 1 KiB open for one `hybrid-x25519` reader had a median of 1.59 ms
  and a maximum of 84.1 ms.
- A line fitted to four medians minimises squared relative errors. Ten of
  312 medians missed by over 15%. Eight missed by less than the range
  of the middle half of the observations. Requiring both thresholds flags two
  of 78 lines, both TypeScript opens of unsigned `hybrid-x25519` files.
- In separate TypeScript trials with `pure-1024` and 64 readers, the second
  8 MiB open was faster in all nine pairs (medians 8.39 then 4.92 ms).
  The data do not establish why.
- Bun, other processors and files above 64 MiB were not measured.
