#!/usr/bin/env python3
"""CLI for ACP state snapshot validation and import."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from state_import import main


if __name__ == "__main__":
    raise SystemExit(main())
