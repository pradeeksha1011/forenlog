"""System information gathering and forensic metadata persistence."""

from __future__ import annotations

import getpass
import os
import platform
import socket
import struct
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Dict

from config import APP_FULL_NAME, APP_VERSION, LIVE_SYSTEM_NOTE
from permissions import get_privilege_status

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore[assignment]


@dataclass(frozen=True)
class SystemInfo:
    """Snapshot of target Windows host information at acquisition time."""

    computer_name: str
    windows_edition: str
    windows_version: str
    architecture: str
    username: str
    collection_datetime: str
    admin_status: bool
    admin_status_text: str
    os_build: str = ""
    os_platform: str = ""


def _read_windows_registry_info() -> Dict[str, str]:
    """Read Windows edition and build values from the registry safely."""
    result: Dict[str, str] = {}
    if winreg is None or not sys.platform.startswith("win"):
        return result
    reg_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path) as key:
            for value_name in (
                "ProductName",
                "EditionID",
                "DisplayVersion",
                "ReleaseId",
                "CurrentBuildNumber",
                "CurrentBuild",
                "UBR",
            ):
                try:
                    val, _ = winreg.QueryValueEx(key, value_name)
                    result[value_name] = str(val)
                except OSError:
                    continue
    except OSError:
        return result
    return result


def _resolve_windows_edition(reg_info: Dict[str, str]) -> str:
    """Resolve human-readable Windows edition, accounting for Windows 11 build numbers."""
    product_name = reg_info.get("ProductName", "").strip()
    build_str = reg_info.get("CurrentBuildNumber") or reg_info.get("CurrentBuild") or ""
    try:
        build_num = int(build_str)
    except ValueError:
        build_num = 0

    # Microsoft keeps 'Windows 10' in ProductName for some Windows 11 builds >= 22000
    if product_name and build_num >= 22000 and "Windows 10" in product_name:
        product_name = product_name.replace("Windows 10", "Windows 11", 1)

    if product_name:
        display_ver = reg_info.get("DisplayVersion") or reg_info.get("ReleaseId") or ""
        return f"{product_name} ({display_ver})" if display_ver else product_name

    system_name = platform.system()
    release = platform.release()
    if system_name == "Windows" and build_num >= 22000:
        release = "11"
    return f"{system_name} {release}".strip()


def _resolve_architecture() -> str:
    """Determine OS / Python pointer architecture (32-bit or 64-bit)."""
    machine = platform.machine() or os.environ.get("PROCESSOR_ARCHITEW6432") or os.environ.get("PROCESSOR_ARCHITECTURE", "")
    machine_upper = machine.upper()
    if "64" in machine_upper or struct.calcsize("P") * 8 == 64:
        bitness = "64-bit"
    else:
        bitness = "32-bit"
    return f"{bitness} ({machine})" if machine else bitness


def _resolve_username() -> str:
    """Return DOMAIN\\Username or current user account name."""
    try:
        user = getpass.getuser()
    except Exception:
        user = os.environ.get("USERNAME") or os.environ.get("USER") or "Unknown"
    domain = os.environ.get("USERDOMAIN", "").strip()
    if domain and user and domain.lower() != user.lower():
        return f"{domain}\\{user}"
    return user


def collect_system_info(now: datetime | None = None) -> SystemInfo:
    """Gather system metadata from the local Windows host."""
    timestamp = now or datetime.now()
    reg_info = _read_windows_registry_info()
    priv = get_privilege_status()

    computer_name = os.environ.get("COMPUTERNAME") or platform.node() or socket.gethostname() or "Unknown"
    windows_edition = _resolve_windows_edition(reg_info)

    build_num = reg_info.get("CurrentBuildNumber") or reg_info.get("CurrentBuild") or ""
    ubr = reg_info.get("UBR", "")
    full_build = f"{build_num}.{ubr}" if build_num and ubr else build_num
    raw_version = platform.version() or "Unknown"
    windows_version = f"{raw_version} (Build {full_build})" if full_build and full_build not in raw_version else raw_version

    return SystemInfo(
        computer_name=computer_name,
        windows_edition=windows_edition,
        windows_version=windows_version,
        architecture=_resolve_architecture(),
        username=_resolve_username(),
        collection_datetime=timestamp.strftime("%Y-%m-%d %H:%M:%S"),
        admin_status=priv.is_admin,
        admin_status_text=priv.status_label,
        os_build=full_build,
        os_platform=platform.platform(),
    )


def format_system_info_text(info: SystemInfo) -> str:
    """Format SystemInfo into a forensic-grade text document."""
    lines = [
        "=" * 72,
        APP_FULL_NAME,
        f"Application Version : {APP_VERSION}",
        "Document            : System Information Snapshot",
        "=" * 72,
        "",
        f"Computer Name                : {info.computer_name}",
        f"Windows Edition              : {info.windows_edition}",
        f"Windows Version              : {info.windows_version}",
        f"System Architecture          : {info.architecture}",
        f"Current Username             : {info.username}",
        f"Collection Date and Time     : {info.collection_datetime}",
        f"Administrator Privileges     : {info.admin_status_text}",
        f"OS Platform String           : {info.os_platform}",
        "",
        "-" * 72,
        LIVE_SYSTEM_NOTE,
        "-" * 72,
    ]
    return "\n".join(lines) + "\n"


def save_system_info(info: SystemInfo, output_path: Path) -> Path:
    """Safely write system information text file to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    content = format_system_info_text(info)
    temp_path = output_path.with_suffix(output_path.suffix + ".tmp")
    temp_path.write_text(content, encoding="utf-8")
    temp_path.replace(output_path)
    return output_path
