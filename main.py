"""Application entry point for ForenLog."""

from __future__ import annotations

import logging
import os
import sys
import tkinter as tk


def _ensure_module_path() -> None:
    """Ensure local modules are importable regardless of working directory."""
    if not getattr(sys, "frozen", False):
        app_dir = os.path.dirname(os.path.abspath(__file__))
        if app_dir not in sys.path:
            sys.path.insert(0, app_dir)


def main() -> int:
    """Initialize logging and launch the ForenLog Tkinter GUI."""
    _ensure_module_path()
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    from gui import ForenLogApp  # noqa: E402

    root = tk.Tk()
    ForenLogApp(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
