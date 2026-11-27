"""Pytest configuration ensuring the forenlog package directory is on sys.path."""

from __future__ import annotations

import sys
from pathlib import Path

FORENLOG_DIR = Path(__file__).resolve().parent.parent
if str(FORENLOG_DIR) not in sys.path:
    sys.path.insert(0, str(FORENLOG_DIR))
