# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Entry point of ``python -m hybrid_file_crypto``."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
