# Three small programs that use the library

Each one solves a job where the easy version goes wrong. Read the page, run the
commands, then copy what you need.

| Example | Language | The hard part |
| --- | --- | --- |
| [Rotate an archive key](rotation/README.md) | Go | The program can be killed at any moment, and every file still opens with one of the two keys |
| [Send a payroll total](payroll/README.md) | Go to Python | A signed batch that arrives twice gets one ledger entry |
| [Accept uploads you cannot read](upload/README.md) | TypeScript | The server keeps only encrypted files, and one large upload cannot fill its memory |

To run all three with their tests, you need Go 1.27, Python 3.11 with `cryptography`
49, and Node 24.8, or later versions of each. From the root of the repository:

```sh
python3.12 -B kit/examples/check.py
```

It works without a network and removes its keys and files at the end.

These are examples and not finished tools. Each page ends with what its program does
not do. The [file format is a draft](../SPEC.md), so do not use it yet for files you
must still open in some years.
