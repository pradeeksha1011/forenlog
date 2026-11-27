"""Application configuration, constants, and channel definitions for ForenLog."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Tuple


APP_NAME: str = "FORENLOG"
APP_SUBTITLE: str = "Digital Forensic Log Collection System"
APP_FULL_NAME: str = "FORENLOG – USB-Based Automated Windows Event Log Collection System"
GUI_TITLE: str = "FORENLOG – DIGITAL FORENSIC LOG COLLECTOR"
APP_VERSION: str = "1.0.0"

EVIDENCE_ROOT_FOLDER: str = "FORENLOG"
EVIDENCE_SUBFOLDER: str = "Evidence"
CASE_PREFIX: str = "CASE_"

SUBDIR_WINDOWS_LOGS: str = "Windows_Logs"
SUBDIR_SYSTEM_INFO: str = "System_Information"
SUBDIR_INTEGRITY: str = "Integrity"
SUBDIR_REPORTS: str = "Reports"

COMPUTER_INFO_FILENAME: str = "computer_information.txt"
MANIFEST_FILENAME: str = "SHA256_Manifest.txt"
REPORT_TXT_FILENAME: str = "Collection_Report.txt"
REPORT_CSV_FILENAME: str = "Collection_Report.csv"
APP_LOG_FILENAME: str = "forenlog_execution.log"

# Minimum free disk space required on destination USB drive (50 MB)
MIN_REQUIRED_FREE_BYTES: int = 50 * 1024 * 1024

# Subprocess timeout per event log export (seconds)
WEVTUTIL_TIMEOUT_SECONDS: int = 180

FORENSIC_DISCLAIMER: str = (
    "This report documents the acquisition activities performed by ForenLog. "
    "The collected event logs are provided for further forensic examination. "
    "Acquisition does not guarantee completeness or authenticity of the original "
    "system records."
)

INTEGRITY_NOTE: str = (
    "SHA-256 hashes verify post-acquisition file integrity between collection and "
    "subsequent verification. A matching hash confirms the exported file has not "
    "changed since acquisition; it does not prove the authenticity or completeness "
    "of the original source evidence."
)

LIVE_SYSTEM_NOTE: str = (
    "Live Acquisition Notice: Running ForenLog on a powered-on Windows system "
    "necessarily interacts with the live operating system and may generate new "
    "system events (such as process creation or file handle activity) and alter "
    "volatile state. ForenLog never clears, deletes, or modifies existing Windows "
    "event log records."
)


@dataclass(frozen=True)
class EventChannelConfig:
    """Metadata describing a Windows Event Log channel to acquire."""

    key: str
    channel_name: str
    output_filename: str
    display_label: str
    requires_admin: bool
    description: str


EVENT_CHANNELS: Tuple[EventChannelConfig, ...] = (
    EventChannelConfig(
        key="system",
        channel_name="System",
        output_filename="System.evtx",
        display_label="System.evtx",
        requires_admin=False,
        description="Windows kernel, driver, service, and boot/shutdown events.",
    ),
    EventChannelConfig(
        key="application",
        channel_name="Application",
        output_filename="Application.evtx",
        display_label="Application.evtx",
        requires_admin=False,
        description="Application crashes, software installs, and user-mode events.",
    ),
    EventChannelConfig(
        key="security",
        channel_name="Security",
        output_filename="Security.evtx",
        display_label="Security.evtx",
        requires_admin=True,
        description="Logon/logoff, privilege use, and audit events (Admin required).",
    ),
    EventChannelConfig(
        key="setup",
        channel_name="Setup",
        output_filename="Setup.evtx",
        display_label="Setup.evtx",
        requires_admin=False,
        description="Windows setup, servicing, and update installation events.",
    ),
    EventChannelConfig(
        key="powershell_operational",
        channel_name="Microsoft-Windows-PowerShell/Operational",
        output_filename="PowerShell_Operational.evtx",
        display_label="Windows PowerShell Operational.evtx",
        requires_admin=False,
        description="PowerShell script execution, module, and pipeline events.",
    ),
)


def format_bytes(num_bytes: int) -> str:
    """Convert a byte count into a human-readable string."""
    if num_bytes < 0:
        return "0 B"
    units = ("B", "KB", "MB", "GB", "TB")
    size = float(num_bytes)
    for unit in units:
        if size < 1024.0 or unit == units[-1]:
            if unit == "B":
                return f"{int(size)} B"
            return f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{num_bytes} B"
