#!/usr/bin/env python3
"""Compatibility wrapper re-exporting `droidasc.gates.field_type_check`."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import droidasc.gates.field_type_check as _gate_mod  # noqa: E402

for _k, _v in vars(_gate_mod).items():
    if not _k.startswith("__"):
        globals()[_k] = _v

if __name__ == "__main__":
    _gate_mod.main()
