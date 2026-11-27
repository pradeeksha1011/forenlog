"""Windows Event Log acquisition engine using wevtutil and forensic case packaging."""

from __future__ import annotations

import logging
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, List, Optional, Sequence

from config import (
    APP_LOG_FILENAME,
    CASE_PREFIX,
    COMPUTER_INFO_FILENAME,
    EVIDENCE_ROOT_FOLDER,
    EVIDENCE_SUBFOLDER,
    EVENT_CHANNELS,
    MANIFEST_FILENAME,
    MIN_REQUIRED_FREE_BYTES,
    SUBDIR_INTEGRITY,
    SUBDIR_REPORTS,
    SUBDIR_SYSTEM_INFO,
    SUBDIR_WINDOWS_LOGS,
    WEVTUTIL_TIMEOUT_SECONDS,
    EventChannelConfig,
)
from hash_verifier import (
    HashRecord,
    VerificationSummary,
    calculate_sha256,
    verify_manifest,
    write_sha256_manifest,
)
from permissions import ELEVATION_INSTRUCTIONS, is_admin
from system_info import SystemInfo, collect_system_info, save_system_info
from usb_detector import validate_usb_destination

logger = logging.getLogger("forenlog")

STATUS_SUCCESS = "SUCCESS"
STATUS_FAILED = "FAILED"
STATUS_CANCELLED = "CANCELLED"


@dataclass(frozen=True)
class CaseDirectory:
    """Paths for one unique ForenLog acquisition case on the USB drive."""

    case_id: str
    case_root: Path
    windows_logs_dir: Path
    system_info_dir: Path
    integrity_dir: Path
    reports_dir: Path


@dataclass
class LogCollectionItemResult:
    """Acquisition result for a single Windows Event Log channel."""

    channel_key: str
    channel_name: str
    output_filename: str
    display_label: str
    output_path: Optional[Path]
    status: str
    file_size: int = 0
    sha256: str = ""
    timestamp: str = ""
    error_message: str = ""
    requires_admin: bool = False


@dataclass
class CollectionSummary:
    """Complete summary of an acquisition run."""

    case_dir: CaseDirectory
    system_info: SystemInfo
    usb_destination: str
    started_at: str
    completed_at: str
    cancelled: bool = False
    results: List[LogCollectionItemResult] = field(default_factory=list)
    hash_records: List[HashRecord] = field(default_factory=list)
    manifest_path: Optional[Path] = None
    verification_summary: Optional[VerificationSummary] = None
    system_info_path: Optional[Path] = None

    @property
    def total_collected(self) -> int:
        return sum(1 for r in self.results if r.status == STATUS_SUCCESS)

    @property
    def total_failed(self) -> int:
        return sum(1 for r in self.results if r.status == STATUS_FAILED)

    @property
    def total_cancelled(self) -> int:
        return sum(1 for r in self.results if r.status == STATUS_CANCELLED)

    @property
    def total_bytes(self) -> int:
        return sum(r.file_size for r in self.results if r.status == STATUS_SUCCESS)


def create_case_structure(
    usb_root: Path | str,
    timestamp: Optional[datetime] = None,
) -> CaseDirectory:
    """Create a unique CASE_YYYYMMDD_HHMMSS directory tree on the USB drive."""
    now = timestamp or datetime.now()
    evidence_base = Path(usb_root) / EVIDENCE_ROOT_FOLDER / EVIDENCE_SUBFOLDER
    evidence_base.mkdir(parents=True, exist_ok=True)

    base_case_id = f"{CASE_PREFIX}{now.strftime('%Y%m%d_%H%M%S')}"
    case_id = base_case_id
    case_root = evidence_base / case_id
    suffix = 1
    while case_root.exists():
        case_id = f"{base_case_id}_{suffix:02d}"
        case_root = evidence_base / case_id
        suffix += 1

    windows_logs_dir = case_root / SUBDIR_WINDOWS_LOGS
    system_info_dir = case_root / SUBDIR_SYSTEM_INFO
    integrity_dir = case_root / SUBDIR_INTEGRITY
    reports_dir = case_root / SUBDIR_REPORTS

    for directory in (windows_logs_dir, system_info_dir, integrity_dir, reports_dir):
        directory.mkdir(parents=True, exist_ok=False)

    return CaseDirectory(
        case_id=case_id,
        case_root=case_root,
        windows_logs_dir=windows_logs_dir,
        system_info_dir=system_info_dir,
        integrity_dir=integrity_dir,
        reports_dir=reports_dir,
    )


def _classify_wevtutil_error(returncode: int, stderr_text: str, stdout_text: str, channel: EventChannelConfig) -> str:
    """Convert wevtutil error output into a clear, actionable forensic diagnostic."""
    combined = f"{stderr_text}\n{stdout_text}".strip()
    lower = combined.lower()

    if returncode == 5 or "access is denied" in lower or "privilege" in lower:
        msg = f"Access denied while exporting '{channel.channel_name}'."
        if channel.requires_admin or not is_admin():
            msg += f" {ELEVATION_INSTRUCTIONS}"
        return msg

    if (
        returncode == 15007
        or "could not be found" in lower
        or "not found" in lower
        or "specified channel" in lower
    ):
        return f"Event channel '{channel.channel_name}' was not found or is disabled on this system."

    if returncode == 112 or "not enough space" in lower or "disk full" in lower:
        return "Insufficient storage space on the destination USB drive during export."

    if "cannot create" in lower or "path not found" in lower or "invalid" in lower:
        return f"Invalid destination path or I/O error on USB drive: {combined}"

    detail = combined or f"wevtutil exited with code {returncode}"
    return f"Failed to export '{channel.channel_name}': {detail}"


ProgressCallback = Callable[[str, int, int, Optional[LogCollectionItemResult]], None]


class LogCollector:
    """Coordinates live Windows Event Log export onto a removable USB drive."""

    def __init__(
        self,
        command_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
        popen_factory: Optional[Callable[..., subprocess.Popen]] = None,
    ) -> None:
        self._command_runner = command_runner
        self._popen_factory = popen_factory

    def _run_wevtutil_export(
        self,
        channel_name: str,
        dest_file: Path,
        cancel_event: Optional[threading.Event] = None,
    ) -> tuple[int, str, str, bool]:
        """Execute `wevtutil epl <channel_name> <dest_file>` safely without touching source logs."""
        cmd = ["wevtutil", "epl", channel_name, str(dest_file)]
        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform.startswith("win") else 0

        if self._command_runner is not None:
            if cancel_event and cancel_event.is_set():
                return (-1, "", "Cancelled by user", True)
            proc = self._command_runner(
                cmd,
                capture_output=True,
                text=True,
                timeout=WEVTUTIL_TIMEOUT_SECONDS,
                creationflags=creation_flags,
            )
            return (proc.returncode, proc.stdout or "", proc.stderr or "", False)

        popen_cls = self._popen_factory or subprocess.Popen
        process = popen_cls(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=creation_flags,
        )

        deadline = datetime.now().timestamp() + WEVTUTIL_TIMEOUT_SECONDS
        while process.poll() is None:
            if cancel_event and cancel_event.is_set():
                try:
                    process.terminate()
                    process.wait(timeout=3)
                except Exception:
                    process.kill()
                return (-1, "", "Export cancelled by investigator.", True)
            if datetime.now().timestamp() > deadline:
                process.kill()
                return (-2, "", f"Export timed out after {WEVTUTIL_TIMEOUT_SECONDS}s.", False)
            threading.Event().wait(0.1)

        stdout_text, stderr_text = process.communicate()
        return (int(process.returncode or 0), stdout_text or "", stderr_text or "", False)

    def collect(
        self,
        usb_root: Path | str,
        channels: Optional[Sequence[EventChannelConfig]] = None,
        cancel_event: Optional[threading.Event] = None,
        progress_callback: Optional[ProgressCallback] = None,
        min_free_bytes: int = MIN_REQUIRED_FREE_BYTES,
        require_removable: bool = False,
        sys_info: Optional[SystemInfo] = None,
    ) -> CollectionSummary:
        """Acquire selected Windows Event Logs, compute SHA-256 hashes, and verify manifest."""
        selected_channels = list(channels) if channels is not None else list(EVENT_CHANNELS)
        if not selected_channels:
            raise ValueError("At least one Windows Event Log channel must be selected.")

        valid, message = validate_usb_destination(
            usb_root,
            required_bytes=min_free_bytes,
            require_removable=require_removable,
        )
        if not valid:
            raise ValueError(message)

        started_dt = datetime.now()
        case_dir = create_case_structure(usb_root, timestamp=started_dt)
        self._attach_case_file_logger(case_dir.reports_dir / APP_LOG_FILENAME)

        acquired_sys_info = sys_info or collect_system_info(now=started_dt)
        sys_info_path = save_system_info(
            acquired_sys_info,
            case_dir.system_info_dir / COMPUTER_INFO_FILENAME,
        )

        results: List[LogCollectionItemResult] = []
        hash_records: List[HashRecord] = []
        cancelled = False
        total = len(selected_channels)

        for index, channel in enumerate(selected_channels):
            if cancel_event and cancel_event.is_set():
                cancelled = True
                for remaining in selected_channels[index:]:
                    item = LogCollectionItemResult(
                        channel_key=remaining.key,
                        channel_name=remaining.channel_name,
                        output_filename=remaining.output_filename,
                        display_label=remaining.display_label,
                        output_path=None,
                        status=STATUS_CANCELLED,
                        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        error_message="Skipped due to investigator cancellation.",
                        requires_admin=remaining.requires_admin,
                    )
                    results.append(item)
                    if progress_callback:
                        progress_callback(f"Cancelled: {remaining.display_label}", index, total, item)
                break

            dest_file = case_dir.windows_logs_dir / channel.output_filename
            if progress_callback:
                progress_callback(f"Collecting {channel.display_label} ({channel.channel_name})...", index, total, None)

            if dest_file.exists():
                item = LogCollectionItemResult(
                    channel_key=channel.key,
                    channel_name=channel.channel_name,
                    output_filename=channel.output_filename,
                    display_label=channel.display_label,
                    output_path=None,
                    status=STATUS_FAILED,
                    timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    error_message=f"Destination file already exists and will not be overwritten: {dest_file}",
                    requires_admin=channel.requires_admin,
                )
                results.append(item)
                logger.error(item.error_message)
                continue

            try:
                returncode, stdout_text, stderr_text, was_cancelled = self._run_wevtutil_export(
                    channel.channel_name,
                    dest_file,
                    cancel_event=cancel_event,
                )
            except FileNotFoundError:
                returncode, stdout_text, stderr_text, was_cancelled = (
                    -1,
                    "",
                    "wevtutil.exe was not found on this system. Windows Event Log export requires Windows 10/11.",
                    False,
                )
            except Exception as exc:
                returncode, stdout_text, stderr_text, was_cancelled = (-1, "", str(exc), False)

            item_ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            if was_cancelled:
                cancelled = True
                try:
                    dest_file.unlink(missing_ok=True)
                except OSError:
                    pass
                item = LogCollectionItemResult(
                    channel_key=channel.key,
                    channel_name=channel.channel_name,
                    output_filename=channel.output_filename,
                    display_label=channel.display_label,
                    output_path=None,
                    status=STATUS_CANCELLED,
                    timestamp=item_ts,
                    error_message="Collection cancelled during export.",
                    requires_admin=channel.requires_admin,
                )
                results.append(item)
                if progress_callback:
                    progress_callback(f"Cancelled during {channel.display_label}", index + 1, total, item)
                # Mark remaining channels cancelled
                for remaining in selected_channels[index + 1:]:
                    rem_item = LogCollectionItemResult(
                        channel_key=remaining.key,
                        channel_name=remaining.channel_name,
                        output_filename=remaining.output_filename,
                        display_label=remaining.display_label,
                        output_path=None,
                        status=STATUS_CANCELLED,
                        timestamp=item_ts,
                        error_message="Skipped due to investigator cancellation.",
                        requires_admin=remaining.requires_admin,
                    )
                    results.append(rem_item)
                break

            if returncode == 0 and dest_file.is_file():
                try:
                    file_size = dest_file.stat().st_size
                    sha256_hex = calculate_sha256(dest_file)
                    rel_path = dest_file.relative_to(case_dir.case_root).as_posix()
                    hash_records.append(
                        HashRecord(
                            filename=channel.output_filename,
                            relative_path=rel_path,
                            file_size=file_size,
                            collection_timestamp=item_ts,
                            sha256=sha256_hex,
                        )
                    )
                    item = LogCollectionItemResult(
                        channel_key=channel.key,
                        channel_name=channel.channel_name,
                        output_filename=channel.output_filename,
                        display_label=channel.display_label,
                        output_path=dest_file,
                        status=STATUS_SUCCESS,
                        file_size=file_size,
                        sha256=sha256_hex,
                        timestamp=item_ts,
                        requires_admin=channel.requires_admin,
                    )
                    logger.info("Collected %s (%d bytes, sha256=%s)", dest_file, file_size, sha256_hex)
                except OSError as exc:
                    item = LogCollectionItemResult(
                        channel_key=channel.key,
                        channel_name=channel.channel_name,
                        output_filename=channel.output_filename,
                        display_label=channel.display_label,
                        output_path=dest_file,
                        status=STATUS_FAILED,
                        timestamp=item_ts,
                        error_message=f"Collected file could not be hashed: {exc}",
                        requires_admin=channel.requires_admin,
                    )
                    logger.error(item.error_message)
            else:
                try:
                    if dest_file.exists() and dest_file.stat().st_size == 0:
                        dest_file.unlink(missing_ok=True)
                except OSError:
                    pass
                err_msg = _classify_wevtutil_error(returncode, stderr_text, stdout_text, channel)
                item = LogCollectionItemResult(
                    channel_key=channel.key,
                    channel_name=channel.channel_name,
                    output_filename=channel.output_filename,
                    display_label=channel.display_label,
                    output_path=None,
                    status=STATUS_FAILED,
                    timestamp=item_ts,
                    error_message=err_msg,
                    requires_admin=channel.requires_admin,
                )
                logger.error(err_msg)

            results.append(item)
            if progress_callback:
                progress_callback(f"Processed {channel.display_label}: {item.status}", index + 1, total, item)

        manifest_path = write_sha256_manifest(
            hash_records,
            case_dir.integrity_dir / MANIFEST_FILENAME,
            case_id=case_dir.case_id,
        )
        verification_summary = (
            verify_manifest(manifest_path, case_dir.case_root) if hash_records else None
        )

        completed_dt = datetime.now()
        return CollectionSummary(
            case_dir=case_dir,
            system_info=acquired_sys_info,
            usb_destination=str(usb_root),
            started_at=started_dt.strftime("%Y-%m-%d %H:%M:%S"),
            completed_at=completed_dt.strftime("%Y-%m-%d %H:%M:%S"),
            cancelled=cancelled,
            results=results,
            hash_records=hash_records,
            manifest_path=manifest_path,
            verification_summary=verification_summary,
            system_info_path=sys_info_path,
        )

    @staticmethod
    def _attach_case_file_logger(log_path: Path) -> None:
        """Write execution/error logs into the case Reports folder."""
        log_path.parent.mkdir(parents=True, exist_ok=True)
        for handler in list(logger.handlers):
            if isinstance(handler, logging.FileHandler):
                logger.removeHandler(handler)
                handler.close()
        fh = logging.FileHandler(log_path, encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        logger.addHandler(fh)
        logger.setLevel(logging.INFO)
