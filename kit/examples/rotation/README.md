# Rotate an archive key

An archive holds files for an old key. You want every file to open with a new key
instead, and you want no moment at which a file opens with neither. The program may
be stopped at any time, by a crash or by a person.

Start in `kit/examples` with Go 1.27, on macOS or Linux. On Windows and
Solaris the example reports an unsupported directory lock before it changes
the archive. See [systems and processors](../../docs/systems.md).

```sh
work=$(mktemp -d)
go build -o "$work/rotate" ./rotation
go build -o "$work/hfc" github.com/husnain-ce/post-quantum-toolkit/kit/go/cmd/hfc
cd "$work"
export PATH="$work:$PATH"
mkdir archive
hfc keygen encryption --suite hybrid-x25519 --out old
hfc keygen encryption --suite hybrid-x25519 --out next
hfc policy --purpose archive --suite hybrid-x25519 --out policy
printf 'sample' > input
hfc seal --purpose archive --policy policy --to old.pub --in input --out archive/item.hfc
./rotate
hfc open --purpose archive --policy policy --key next --in archive/item.hfc --out copy
cmp input copy
```

Keep both keys until the program reports success. If it stops, fix any error
and run `./rotate` again. It checks completed files before continuing.

## How it works

1. It asks `hfc census` which key each file needs, and `hfc plan` for the order. Both
   are described [here](../../docs/census.md).
2. It opens a file with the old key and seals the content for the replacement
   key in a unique scratch file beside the archive directory.
3. It opens the scratch file with the new key and compares the content.
4. Only then does it rename the scratch file over the original. A rename is one step,
   so the name always leads to a complete file.

`go test -count=1 ./rotation` kills the program at each checkpoint, including
mid-write, and opens every file before and after restarting.

## What it does not do

- The test covers a killed program. It says nothing about a power cut or a failing disk.
- Use a private working directory and a flat `archive` on the same filesystem.
  Keep other writers out. Each `.hfc` file must be unsigned, have one recipient
  and fit in 1 MiB **including** the encrypted file's overhead.
- A crash can leave an incomplete `.rotate-*` file beside the archive. Check
  these before removing them. An unexpected name inside the archive, including
  an earlier version's `.rotate.pending`, stops the run for you to inspect.
- Old copies, such as backups, still open with the old key. Find them before you
  throw that key away.
- It does not erase the old bytes from the disk.
