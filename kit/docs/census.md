# Which files need to move, and when?

`hfc census DIR...` totals files and bytes by suite, policy version, recipient
and signer. Follow a key label to `exposed_by` for files a leak could expose,
or `lost_if` for files with that sole recipient. Groups connect files through
shared recipients or signers.

`hfc plan DIR... --retire ID_OR_SUITE... --per-night SIZE` schedules whole
encrypted files for re-encryption. Give suite names or full 64-digit hex key
IDs. You can repeat `--retire`. Labels like `K1` work only within the printed
report. Both commands accept `--json` for full IDs and exact byte counts.

## Six files, two goals

[The Go CLI test](../go/cmd/hfc/census_test.go) sealed six files for one
recipient, from 70,000 to 420,000 plaintext bytes in steps of 70,000.
Here are the opening lines from each command.

```text
$ hfc census archive
total 6 files  1,481,904 bytes
All header fields are unverified claims. Anyone could have written them.
suite hybrid-p384 6 files  1,481,904 bytes

$ hfc plan archive --retire hybrid-p384 --per-night 500000 --goal exposure
Nights 4  |  lower bound 3  |  shortest unproven for files that fit
500,000 bytes per night  |  oversized files 0

$ hfc plan archive --retire hybrid-p384 --per-night 500000 --goal nights
Nights 3  |  lower bound 3  |  shortest proven for files that fit
500,000 bytes per night  |  oversized files 0
```

Exposure picked 1, 2 and 4 first, scoring 486. Each remaining file needed
its own night. Pairing 6 with 1, 4 with 3, then 5 with 2 scored 484, 484
and 483. Each pair used 493,968 bytes. Two nights could hold only 1,000,000.

## What the results mean

**Exposure** (default) rounds the file size up to whole KiB. Multiply by
the number of distinct retiring keys and suites the file names. Add one
point per day of age, up to 3,650 days.

Each night the planner keeps the best score from a knapsack search,
a greedy choice by score per byte and the best single file. With up to
16 files left or a budget up to 8,192 bytes the choice is exact. Otherwise
rounding sizes up to one of 8,192 units can miss a fit. The score upper
bound allows partial files for that night.

**Nights** uses first fit decreasing. Place each file, largest first, in the
earliest night with room. For a minimum of m nights this uses at most
`⌊(11m + 6) / 9⌋` (Dósa, 2007). For up to 20 files, exact search tries
shorter schedules with a shared limit of 100,000 placements. Higher scoring
nights go first.

The lower bound starts at the larger of the total bytes divided by the
budget rounded up and the count of files over half the budget. Search can
raise it by ruling out lengths. Reaching it proves the minimum. Oversized
files are listed separately and excluded from both counts.

Use a stable tree. The census reads headers twice. Give actual directories as
arguments. Both commands skip symbolic links inside them, leave files alone
and rely on unverified claims. A plan cannot tell you whether a key works
or how long a transfer will take.

Both commands list and skip unreadable paths, broken HFC headers and folders
beyond 128 levels. Each skipped folder counts once. They finish the report for
the files they could read, and exit 1 if anything was skipped. JSON gives
`errors` with `path` and `reason`, `error_count` and `incomplete`. An incomplete
plan makes no claim about the shortest schedule. Resolve every skipped entry
before you retire a key.

Census allows up to 1,048,576 distinct keys and policy versions combined. Plan
allows that many matching files.
