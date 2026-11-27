"""USB removable drive detection and destination validation for Windows."""

from __future__ import annotations

import ctypes
import os
import shutil
import string
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

from config import MIN_REQUIRED_FREE_BYTES, format_bytes

DRIVE_UNKNOWN = 0
DRIVE_NO_ROOT_DIR = 1
DRIVE_REMOVABLE = 2
DRIVE_FIXED = 3
DRIVE_REMOTE = 4
DRIVE_CDROM = 5
DRIVE_RAMDISK = 6


@dataclass(frozen=True)
class USBDriveInfo:
    """Represents a detected removable USB drive and its storage status."""

    drive_letter: str        # e.g., "E:\\"
    drive_name: str          # e.g., "E:"
    volume_label: str
    file_system: str
    total_bytes: int
    free_bytes: int
    free_space_human: str
    total_space_human: str
    drive_type: int
    is_writable: bool
    status_message: str

    @property
    def display_label(self) -> str:
        """Human-friendly selector label for the GUI dropdown."""
        label = self.volume_label or "Removable Disk"
        return f"{self.drive_name} [{label}] - {self.free_space_human} free"


def _get_logical_drive_letters() -> List[str]:
    """Enumerate mounted Windows drive roots such as ['C:\\\\', 'E:\\\\']."""
    if not sys.platform.startswith("win"):
        return []
    try:
        bitmask = ctypes.windll.kernel32.GetLogicalDrives()
    except (AttributeError, OSError):
        return []
    drives: List[str] = []
    for idx, letter in enumerate(string.ascii_uppercase):
        if bitmask & (1 << idx):
            drives.append(f"{letter}:\\")
    return drives


def _get_drive_type(root_path: str) -> int:
    """Query Windows GetDriveTypeW for a drive root."""
    if not sys.platform.startswith("win"):
        return DRIVE_UNKNOWN
    try:
        return int(ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(root_path)))
    except (AttributeError, OSError):
        return DRIVE_UNKNOWN


def _get_volume_information(root_path: str) -> Tuple[str, str]:
    """Query volume label and filesystem name via GetVolumeInformationW."""
    if not sys.platform.startswith("win"):
        return ("", "")
    volume_name_buf = ctypes.create_unicode_buffer(261)
    fs_name_buf = ctypes.create_unicode_buffer(261)
    serial = ctypes.c_uint32(0)
    max_comp_len = ctypes.c_uint32(0)
    fs_flags = ctypes.c_uint32(0)
    try:
        ok = ctypes.windll.kernel32.GetVolumeInformationW(
            ctypes.c_wchar_p(root_path),
            volume_name_buf,
            len(volume_name_buf),
            ctypes.byref(serial),
            ctypes.byref(max_comp_len),
            ctypes.byref(fs_flags),
            fs_name_buf,
            len(fs_name_buf),
        )
        if ok:
            return (volume_name_buf.value.strip(), fs_name_buf.value.strip())
    except (AttributeError, OSError):
        pass
    return ("", "")


def _check_directory_writable(path: Path) -> bool:
    """Verify write access by creating and removing a zero-byte probe file."""
    probe = path / f".forenlog_probe_{os.getpid()}.tmp"
    try:
        with open(probe, "wb") as fh:
            fh.write(b"")
        probe.unlink(missing_ok=True)
        return True
    except OSError:
        try:
            probe.unlink(missing_ok=True)
        except OSError:
            pass
        return False


def detect_usb_drives(min_required_bytes: int = MIN_REQUIRED_FREE_BYTES) -> List[USBDriveInfo]:
    """Detect all connected removable USB drives on the Windows host."""
    detected: List[USBDriveInfo] = []
    for root in _get_logical_drive_letters():
        dtype = _get_drive_type(root)
        if dtype != DRIVE_REMOVABLE:
            continue

        root_path = Path(root)
        volume_label, file_system = _get_volume_information(root)
        try:
            usage = shutil.disk_usage(root)
            total_bytes = int(usage.total)
            free_bytes = int(usage.free)
        except OSError as exc:
            detected.append(
                USBDriveInfo(
                    drive_letter=root,
                    drive_name=root.rstrip("\\"),
                    volume_label=volume_label or "Unreadable Media",
                    file_system=file_system or "Unknown",
                    total_bytes=0,
                    free_bytes=0,
                    free_space_human="0 B",
                    total_space_human="0 B",
                    drive_type=dtype,
                    is_writable=False,
                    status_message=f"Drive inaccessible: {exc}",
                )
            )
            continue

        writable = _check_directory_writable(root_path)
        if not writable:
            status = "USB drive is write-protected or not writable."
        elif free_bytes < min_required_bytes:
            status = (
                f"Insufficient storage space ({format_bytes(free_bytes)} free; "
                f"at least {format_bytes(min_required_bytes)} recommended)."
            )
        else:
            status = "Ready for forensic acquisition."

        detected.append(
            USBDriveInfo(
                drive_letter=root,
                drive_name=root.rstrip("\\"),
                volume_label=volume_label or "USB Drive",
                file_system=file_system or "Unknown",
                total_bytes=total_bytes,
                free_bytes=free_bytes,
                free_space_human=format_bytes(free_bytes),
                total_space_human=format_bytes(total_bytes),
                drive_type=dtype,
                is_writable=writable,
                status_message=status,
            )
        )

    return detected


def get_running_drive_root() -> Optional[str]:
    """Return the drive root (e.g., 'E:\\\\') from which ForenLog is executing."""
    target = sys.executable if getattr(sys, "frozen", False) else __file__
    drive, _ = os.path.splitdrive(os.path.abspath(target))
    if drive:
        return f"{drive.upper()}\\"
    return None


def validate_usb_destination(
    destination_root: Path | str,
    required_bytes: int = MIN_REQUIRED_FREE_BYTES,
    require_removable: bool = False,
) -> Tuple[bool, str]:
    """Validate that the selected USB destination exists, is writable, and has enough space."""
    if not destination_root or not str(destination_root).strip():
        return (False, "No USB destination drive selected.")

    dest_path = Path(destination_root)
    if not dest_path.exists():
        return (False, f"Selected USB destination does not exist: {dest_path}")
    if not dest_path.is_dir():
        return (False, f"Selected destination is not a directory: {dest_path}")

    if require_removable and sys.platform.startswith("win"):
        drive, _ = os.path.splitdrive(str(dest_path.resolve()))
        if drive:
            dtype = _get_drive_type(f"{drive}\\")
            if dtype != DRIVE_REMOVABLE:
                return (False, f"Drive {drive} is not a removable USB drive.")

    if not _check_directory_writable(dest_path):
        return (False, f"Destination {dest_path} is not writable (check write protection or permissions).")

    try:
        usage = shutil.disk_usage(dest_path)
    except OSError as exc:
        return (False, f"Unable to query free disk space on {dest_path}: {exc}")

    if usage.free < required_bytes:
        return (
            False,
            f"Insufficient storage space on {dest_path}: "
            f"{format_bytes(usage.free)} available, {format_bytes(required_bytes)} required.",
        )

    return (True, f"Destination valid ({format_bytes(usage.free)} available).")
