<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Which files should move tonight?

Suppose six encrypted files total 1,481,904 bytes and you can move 500,000
bytes per night. Number them from smallest to largest. In the
[worked example](../census.md#six-files-two-goals), files 1, 2 and 4
give the best first night with a score of 486. Each remaining file needs
a night of its own. That makes four nights total.

Pair the largest file with the smallest, then pair the remaining extremes,
and you finish in three. The [Go test](../../go/cmd/hfc/census_test.go)
checks the schedules.
Each pair costs 493,968 bytes. Two nights could hold only 1,000,000.

## What goes into the plan?

[`hfc plan`](../../go/cmd/hfc/census.go) reads unverified header claims.
It schedules whole encrypted files and changes none. The census can group
files using [union-find](../../go/internal/census/graph.go) over recipients
and signers. These groups impose no scheduling constraints. A signer ID can
select a file for migration even though a signing key cannot decrypt it.

[Selection](../../go/internal/planner/plan.go) keeps files that name at least
one retiring recipient ID, signer ID or suite. Each file uses its size on
disk. Files larger than the nightly byte budget `b` appear separately.
The costs below start after selection and concern the `n` files that fit,
with fixed costs for comparing paths. The separate list of `q` oversized
files also takes O(q log q) time to sort and O(q) space to store.

```mermaid
flowchart TD
  Files["Matching files that fit"] --> Goal{"Goal"}
  Goal -->|exposure| Pick["Choose a high scoring set for tonight"]
  Pick --> Remove["Remove selected files"]
  Remove -->|more files| Pick
  Remove -->|none left| Plan["Schedule"]
  Goal -->|nights| Pack["First fit decreasing"]
  Pack --> Search["Try shorter schedules within limits"]
  Search --> Sort["Order whole nights by score"]
  Sort --> Plan
```

## How does the default goal choose a single night?

`--goal exposure` scores a file as started KiB times distinct matches,
plus whole days of age clamped to 0 through 3,650. Age uses the claimed
timestamp and one clock reading for the entire plan. The score is a
priority chosen by the authors. It has no units of probability or time.

Each night is a [0/1 knapsack](../../go/internal/planner/knapsack.go).
Each remaining file can be taken once or left for later. Sort once by
decreasing score per byte. At each pass, take each file that still fits
and keep the better of that set and the best single file.

For an upper bound, take the same prefix and a fraction of the first file
that would overflow. Round the resulting score down. No whole-file choice
can beat that bound. Stop searching this night if the candidate reaches
it, all sizes are equal, or even the smallest file costs more than half
the budget. Otherwise compare the candidate with a search result.

**The recurrence.** Use `U = min(b, 8192)` units of capacity. Charge file
`i` weight `w = ceil(bytes[i] × U / b)`. Let `D(i,c)` be the best score
from the first `i` files costing at most `c` units in total.

```text
D(0,c) = 0
D(i,c) = D(i-1,c)                                if w > c
D(i,c) = max(D(i-1,c), score[i] + D(i-1,c-w))    otherwise
```

Update capacities in descending order so the smaller cell still describes
the previous row. This prevents picking a file twice. To recover the files,
halve the list, fill one row per half, and try every split of capacity
between the two rows. Recurse on each half with its share of the best split.

**Where rounding matters.** Rounding up means a set that fits in units
always fits in bytes. The reverse can fail. The [rounding test](../../go/internal/planner/knapsack_test.go)
sets a budget of 10,000 bytes. Files of 4,000 and 6,000 bytes cost 3,277 and
4,916 units, totalling 8,193. That is one too many. For budgets over 8,192
bytes with at most 16 files left, the code tries subsets in bytes instead.
At or below 8,192 bytes one unit already equals one byte. Keep the greedy
candidate on a tie or if it beats the search result. Remove the chosen
files, preserve the order of the rest and repeat.

**Cost.** With `m` files left, dynamic programming takes O(mU) time.
At each recursion depth the capacities sum to at most U and the longest
list roughly halves. The rows are reused. Subset search takes O(2ᵐ)
time when used. Each night removes at least one file. Summing the table
costs and the geometric tail of small searches gives O(n²U + 2¹⁶) time
and O(n + U) space across the schedule.

## How does the other goal minimise nights?

`--goal nights` solves a [bin packing](../../go/internal/planner/packing.go)
problem. First fit decreasing sorts files by size, largest first. Put each
in the earliest night with room. Start another only when none fits.

A segment tree stores the most free space in each range of nights.
Descend into the left half whenever its maximum is enough. This finds the
first fit in O(log n) time. Update maxima on the way back. Sorting,
placement and ordering the completed nights by score take O(n log n) time
and O(n) space.

The initial lower bound is the larger of `ceil(total bytes / b)` and the
number of files over half a night. No two such files can share a night.
If the schedule is longer and at most 20 files fit, try smaller night counts
starting at the bound. Backtracking assigns files in decreasing size order
and skips nights with the same free space as one already tried.

The search shares L = 100,000 placements across all counts. Each search
node can examine up to n nights and scan earlier nights for each, adding
O(Ln²) time and O(n) space. Only a complete failure to pack raises the
bound. A [search stopped at the limit](../../go/internal/planner/packing_test.go)
leaves the feasible first fit schedule in place.

Either goal proves a shortest schedule when it reaches the lower bound on
a complete scan. The proof covers only files that fit. Skipped entries make
the scan incomplete. Even a proved minimum says nothing about the time a
real transfer takes.

[Return to the file walkthrough](README.md).
