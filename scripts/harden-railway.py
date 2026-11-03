#!/usr/bin/env python3
"""Retired Railway hardening entry point."""
import sys

print("Railway is migration-only; this script no longer reads or changes Railway. "
      "See docs/FAILOVER_PLAN.md for the replacement path.", file=sys.stderr)
raise SystemExit(2)
