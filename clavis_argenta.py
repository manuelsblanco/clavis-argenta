#!/usr/bin/env python3
"""Entry point kept for compatibility with the `clavis` symlink created by install.sh."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from clavis.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
