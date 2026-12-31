// SPDX-License-Identifier: AGPL-3.0-only
// Flush one result per frame so the generator can check a smaller case immediately.
#include "reader.h"
#include <stdio.h>

int main(void)
{
    if (setvbuf(stdout, NULL, _IOLBF, 0) != 0)
        return 2;
    return run_cases();
}
