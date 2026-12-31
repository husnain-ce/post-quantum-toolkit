<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# What a write leaves on disk

Run the command in a private folder. Wait for exit 0 before reading any
output. This applies to both halves of a key pair. Two names cannot appear
in one step.

```text
nothing ── create ──► temporary ── write, sync, close ──► staged
                         │                                │
                         │               hard link works ─┼─► linked ───────┐
                         │                                │                 │
                         │                no hard links ──┼─► exclusive     │
                         │                                │   create        │
                         │                                │     │           │
                         │                                │   part copied   │
                         │                                │     │           │
                         │                                │   sync, close ──┤
                         │                                │                 │
                         │           Windows Python move ─┴─────────────────┤
                         │                                                  ▼
                         └── on error, try cleanup       remove staging, check names
                                                                            │
                                                                      complete
```

Go and Rust create a temporary file. Python does the same and uses a non-replacing
rename on Windows. TypeScript first makes a private directory for its file.
On a drive without links, each command that needs a copy opens the final
name exclusively and writes the original bytes again. A linked file is
already complete. A copy can be empty or short while the command runs.

## If something goes wrong

Each cell gives the result **after** the event. Assume cleanup works except
in the cleanup rows. A dash means the operation cannot occur in that state.
“None” counts only files created by this command. A file already there stays.
The same rules apply to earlier outputs until the last check of the whole
command.

| Event | Nothing | Temporary or staged | Linked | Copy in progress | Complete and committed |
| --- | --- | --- | --- | --- | --- |
| Name check or folder creation fails | None | None | — | — | — |
| Exclusive create fails | None | None | — | — | — |
| Handle stat or permission check fails | — | None after a successful cleanup stat | — | Same as temporary | — |
| Write fails, even after a prefix | — | None | — | None | — |
| Sync or close fails | — | None | — | None | — |
| Link or Windows rename fails | — | None, or try a copy for unsupported links | — | — | — |
| Disk full | None | None | None on any subsequent error | None | Complete |
| SIGINT or SIGTERM observed by the writer | None | None | None | None | Complete |
| Another program creates the final name first | Its file | Its file | Name occupied | Name occupied | Name occupied |
| Another program moves a file and takes its name | — | Replacement stays | Replacement stays | Replacement stays | Outside the command |
| Final identity check fails | — | — | None if still ours | None if still ours | — |
| Removal of staging fails | — | Temporary file or folder | Staging only | Staging only | — |
| Rollback cannot remove the final name | — | — | Complete file | Empty, short or full file | — |
| Process killed without a handler | None | Empty, short or full temporary file | Both names | Temporary file and zero to all copied bytes | Complete |

A failed removal does not stop the other attempts. If both handle lookups
fail, the empty file may remain. A failed identity lookup during cleanup
also leaves that name in place. If a file was moved, the command cannot
remove it under its other name. A failed directory removal in TypeScript
may leave an empty directory. A power loss can also lose directory updates.
The commands sync files only.

The commands compare file identities before cleanup and before success.
The comparison and removal are separate system calls. Another process can
still change a name between them. File IDs can be reused. The commands
cannot guard against a process editing the same file in place. Keep the
folder private and check it after any failure. Leftovers can contain secret
keys or plaintext.

## Evidence

- Go's `TestWriteSteps`, Python's `WriteSteps`, TypeScript's
  `write-steps.test.ts` and Rust's `output/tests.rs` inject disk errors and interrupts at the file calls.
  The tests write one byte before simulating a disk error. Go also checks
  a short count. Persistent lookup failures leave the unidentified file.
  Python repeats short writes and refuses zero progress. TypeScript uses
  the runtime's whole-file write.
- The tests for rollback replace the first file while the second is pending.
  They also refuse removal of one name and check the other. The signal tests
  run the command's writer in a child for both SIGINT and SIGTERM. Go checks
  a channel, Python sets a flag on the main thread and JavaScript checks a
  flag after the event loop runs. Rust's test raises both signals in its own
  process, where `signal-hook` sets a flag. A signal delivered after the last check
  may leave the finished output.
- The step tests inject a full disk or a read-only filesystem one call at
  a time. If the filesystem stays read-only, cleanup can fail too.
- After `make exchange`, run `python3.12 -B interop/write_cuts.py -v` from
  `kit` on a POSIX system with hard links. It tries all four writing commands
  in a read-only folder. For both halves of a pair, with links and with the
  copy fallback, it checks rollback after a one-byte write followed by a
  disk error. It also kills child processes after one byte, after writing
  all bytes and after file sync. A killed copy can leave a short file at
  the final name.
- The same test models a power loss by dropping the staging name and any
  unsynced copy bytes. It also tries losing the first name while the second
  survives. A retry must leave surviving outputs alone. Device durability
  remains untested. The hosted Windows tests use the Windows rename.
