# SPDX-License-Identifier: Apache-2.0 OR MIT
# Bash passes a command failure through the pipe. Some runners also return
# success for zero tests. Keep every line (including skips), and require
# evidence of each requested suite in one pass with constant storage.
set -euo pipefail
required=$1
shift
"$@" 2>&1 | awk -v required="$required" '
    { sub(/\r$/, ""); print }
    /^--- PASS: TestEveryScenario / { seen["catalogue"] = 1 }
    /^--- PASS: TestCatalogueOrder / { seen["order"] = 1 }
    /^--- PASS: TestVectors / { seen["vectors"] = 1 }
    /^--- PASS: TestPeakRSS / { seen["memory"] = 1 }
    /^--- PASS: TestRotation / { rotation = 1 }
    /^--- PASS: TestArchivePlans / { plans = 1 }
    / \.\.\. ok$/ { seen["python"] = 1 }
    $2 == "pass" && $3 ~ /^[1-9][0-9]*$/ { seen["node"] = 1 }
    $2 == "pass" && $1 ~ /^[1-9][0-9]*$/ { seen["bun"] = 1 }
    /^types: a strict program compiles against them$/ { types = 1 }
    /^README: example and 5 commands passed on / {
        # The runner can print an absolute executable path on either OS.
        runtime = $NF
        sub(/^.*[\/\\]/, "", runtime)
        sub(/[.]exe$/, "", runtime)
        if (runtime == "node") nodeExample = 1
        if (runtime == "bun") bunExample = 1
        examples++
    }
    /^54 of 54 exchanges passed$/ { seen["exchange"] = 1 }
    END {
        seen["rotation"] = rotation && plans
        seen["package"] = types && examples == 2 && nodeExample && bunExample
        n = split(required, names, ",")
        for (i = 1; i <= n; i++) {
            if (!seen[names[i]]) {
                print "Missing passing test results for " names[i]
                failed = 1
            }
        }
        exit failed
    }
'
