"""Administrator privilege detection and elevation guidance utilities."""

from __future__ import annotations

import ctypes
import sys
from dataclasses import dataclass


@dataclass(frozen=True)
class PrivilegeStatus:
    """Represents the current process privilege level on Windows."""

    is_admin: bool
    status_label: str
    detail: str
    elevation_instructions: str


ELEVATION_INSTRUCTIONS: str = (
    "To acquire protected logs such as Security.evtx, close ForenLog, "
    "right-click ForenLog.exe on the USB drive, and select 'Run as administrator'."
)


def is_admin() -> bool:
    """Return True if the current process has Administrator privileges.

    Uses Windows Shell32 IsUserAnAdmin API. Never attempts to elevate or
    bypass Windows UAC/security boundaries.
    """
    if not sys.platform.startswith("win"):
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def get_privilege_status() -> PrivilegeStatus:
    """Return a structured privilege status summary for display and reporting."""
    elevated = is_admin()
    if elevated:
        return PrivilegeStatus(
            is_admin=True,
            status_label="Administrator (Elevated)",
            detail="Running with local Administrator privileges. All standard and Security logs are accessible.",
            elevation_instructions="",
        )
    return PrivilegeStatus(
        is_admin=False,
        status_label="Standard User (Not Elevated)",
        detail="Running without Administrator privileges. Security.evtx acquisition will likely be denied by Windows.",
        elevation_instructions=ELEVATION_INSTRUCTIONS,
    )
