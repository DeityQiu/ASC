#!/usr/bin/env python3
"""Compatibility wrapper re-exporting droidasc.gates.expr_check."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from droidasc.gates.expr_check import *  # noqa: F401,F403,E402
from droidasc.gates.expr_check import main  # noqa: E402

if __name__ == '__main__':
    main()
