# SPDX-License-Identifier: AGPL-3.0-only
"""Entry point of ``python -m hybrid_file_crypto``."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
