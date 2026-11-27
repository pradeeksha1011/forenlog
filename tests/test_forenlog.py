"""Automated unit and integration tests for ForenLog modules."""

from __future__ import annotations

import csv
import hashlib
import subprocess
import threading
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import permissions
import system_info
import usb_detector
from config import EVENT_CHANNELS, FORENSIC_DISCLAIMER
from hash_verifier import (
    STATUS_HASH_MATCH,
    STATUS_HASH_MISMATCH,
    STATUS_VERIFICATION_FAILED,
    HashRecord,
    calculate_sha256,
    parse_sha256_manifest,
    verify_manifest,
    write_sha256_manifest,
)
from log_collector import (
    STATUS_CANCELLED,
    STATUS_FAILED,
    STATUS_SUCCESS,
    LogCollector,
    create_case_structure,
)
from report_generator import ReportMetadata, generate_reports


# ---------------------------------------------------------------------------
# 1. USB Drive Detection & Destination Validation
# ---------------------------------------------------------------------------

def test_detect_usb_drives_filters_removable_and_reads_metadata(tmp_path: Path) -> None:
    fake_usage = SimpleNamespace(total=16 * 1024**3, free=8 * 1024**3, used=8 * 1024**3)

    def fake_drive_type(root: str) -> int:
        return usb_detector.DRIVE_REMOVABLE if root == "E:\\" else usb_detector.DRIVE_FIXED

    def fake_vol_info(root: str) -> tuple[str, str]:
        return ("FOREN_USB", "exFAT") if root == "E:\\" else ("OS", "NTFS")

    with (
        patch.object(usb_detector, "_get_logical_drive_letters", return_value=["C:\\", "E:\\"]),
        patch.object(usb_detector, "_get_drive_type", side_effect=fake_drive_type),
        patch.object(usb_detector, "_get_volume_information", side_effect=fake_vol_info),
        patch.object(usb_detector.shutil, "disk_usage", return_value=fake_usage),
        patch.object(usb_detector, "_check_directory_writable", return_value=True),
    ):
        drives = usb_detector.detect_usb_drives()

    assert len(drives) == 1
    drv = drives[0]
    assert drv.drive_letter == "E:\\"
    assert drv.drive_name == "E:"
    assert drv.volume_label == "FOREN_USB"
    assert drv.file_system == "exFAT"
    assert drv.is_writable is True
    assert "Ready" in drv.status_message


def test_validate_usb_destination_insufficient_storage(tmp_path: Path) -> None:
    low_usage = SimpleNamespace(total=1024**3, free=1024, used=1024**3 - 1024)
    with patch.object(usb_detector.shutil, "disk_usage", return_value=low_usage):
        ok, msg = usb_detector.validate_usb_destination(tmp_path, required_bytes=50 * 1024 * 1024)
    assert ok is False
    assert "Insufficient storage space" in msg


def test_validate_usb_destination_not_writable(tmp_path: Path) -> None:
    with patch.object(usb_detector, "_check_directory_writable", return_value=False):
        ok, msg = usb_detector.validate_usb_destination(tmp_path)
    assert ok is False
    assert "not writable" in msg


def test_validate_usb_destination_missing_path(tmp_path: Path) -> None:
    missing = tmp_path / "NO_SUCH_USB"
    ok, msg = usb_detector.validate_usb_destination(missing)
    assert ok is False
    assert "does not exist" in msg


# ---------------------------------------------------------------------------
# 2. Evidence Directory Creation
# ---------------------------------------------------------------------------

def test_create_case_structure_unique_folders(tmp_path: Path) -> None:
    ts = datetime(2026, 11, 27, 14, 30, 5)
    case1 = create_case_structure(tmp_path, timestamp=ts)
    case2 = create_case_structure(tmp_path, timestamp=ts)

    assert case1.case_id == "CASE_20261127_143005"
    assert case2.case_id == "CASE_20261127_143005_01"
    for case in (case1, case2):
        assert case.windows_logs_dir.is_dir()
        assert case.system_info_dir.is_dir()
        assert case.integrity_dir.is_dir()
        assert case.reports_dir.is_dir()
        assert case.case_root.parent.parent.name == "FORENLOG"
        assert case.case_root.parent.name == "Evidence"


# ---------------------------------------------------------------------------
# 3. System Information Collection
# ---------------------------------------------------------------------------

def test_collect_and_save_system_info(tmp_path: Path) -> None:
    reg_mock = {
        "ProductName": "Windows 10 Pro",
        "CurrentBuildNumber": "22631",
        "DisplayVersion": "23H2",
        "UBR": "4169",
    }
    with (
        patch.object(system_info, "_read_windows_registry_info", return_value=reg_mock),
        patch.object(permissions, "is_admin", return_value=False),
    ):
        info = system_info.collect_system_info(now=datetime(2026, 11, 27, 10, 0, 0))

    assert "Windows 11 Pro" in info.windows_edition
    assert "23H2" in info.windows_edition
    assert info.collection_datetime == "2026-11-27 10:00:00"
    assert info.admin_status is False
    assert "Standard User" in info.admin_status_text

    out_file = system_info.save_system_info(info, tmp_path / "computer_information.txt")
    content = out_file.read_text(encoding="utf-8")
    assert info.computer_name in content
    assert "Windows 11 Pro" in content
    assert "Live Acquisition Notice" in content


# ---------------------------------------------------------------------------
# 4. SHA-256 Calculation & Verification
# ---------------------------------------------------------------------------

def test_sha256_calculation_and_verification_lifecycle(tmp_path: Path) -> None:
    case_dir = create_case_structure(tmp_path, timestamp=datetime(2026, 11, 27, 12, 0, 0))
    evtx_file = case_dir.windows_logs_dir / "System.evtx"
    payload = b"ElfFile\x00" + (b"FORENSIC_LOG_DATA" * 1000)
    evtx_file.write_bytes(payload)

    expected_digest = hashlib.sha256(payload).hexdigest()
    actual_digest = calculate_sha256(evtx_file, chunk_size=1024)
    assert actual_digest == expected_digest

    manifest_path = case_dir.integrity_dir / "SHA256_Manifest.txt"
    records = [
        HashRecord(
            filename="System.evtx",
            relative_path="Windows_Logs/System.evtx",
            file_size=len(payload),
            collection_timestamp="2026-11-27 12:00:01",
            sha256=actual_digest,
        )
    ]
    write_sha256_manifest(records, manifest_path, case_id=case_dir.case_id)
    parsed = parse_sha256_manifest(manifest_path)
    assert len(parsed) == 1
    assert parsed[0].sha256 == expected_digest

    # Match check
    ok_summary = verify_manifest(manifest_path, case_dir.case_root)
    assert ok_summary.overall_status == STATUS_HASH_MATCH
    assert ok_summary.matched == 1

    # Tamper -> HASH MISMATCH
    evtx_file.write_bytes(payload + b"TAMPERED")
    mismatch_summary = verify_manifest(manifest_path, case_dir.case_root)
    assert mismatch_summary.overall_status == STATUS_HASH_MISMATCH
    assert mismatch_summary.mismatched == 1

    # Delete -> VERIFICATION FAILED
    evtx_file.unlink()
    failed_summary = verify_manifest(manifest_path, case_dir.case_root)
    assert failed_summary.overall_status == STATUS_VERIFICATION_FAILED
    assert failed_summary.failed == 1


# ---------------------------------------------------------------------------
# 5. Log Collection: Mocked wevtutil, Missing Channels, Permissions, Space, Cancel
# ---------------------------------------------------------------------------

def test_log_collector_handles_mixed_success_permission_and_missing_channel(tmp_path: Path) -> None:
    def fake_wevtutil(cmd, **_kwargs):
        channel = cmd[2]
        dest = Path(cmd[3])
        if channel == "Security":
            return subprocess.CompletedProcess(
                cmd, returncode=5, stdout="", stderr="ERROR: Access is denied."
            )
        if channel == "Setup":
            return subprocess.CompletedProcess(
                cmd,
                returncode=15007,
                stdout="",
                stderr="The specified channel could not be found.",
            )
        dest.write_bytes(f"EVTX_MOCK_{channel}".encode("utf-8"))
        return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")

    collector = LogCollector(command_runner=fake_wevtutil)
    with patch.object(permissions, "is_admin", return_value=False):
        summary = collector.collect(
            usb_root=tmp_path,
            channels=EVENT_CHANNELS,
            min_free_bytes=1024,
        )

    assert summary.total_collected == 3  # System, Application, PowerShell
    assert summary.total_failed == 2     # Security (access denied), Setup (missing)
    assert summary.manifest_path is not None and summary.manifest_path.is_file()
    assert summary.verification_summary is not None
    assert summary.verification_summary.overall_status == STATUS_HASH_MATCH

    by_key = {r.channel_key: r for r in summary.results}
    assert by_key["system"].status == STATUS_SUCCESS
    assert by_key["application"].status == STATUS_SUCCESS
    assert by_key["powershell_operational"].status == STATUS_SUCCESS
    assert by_key["security"].status == STATUS_FAILED
    assert "Access denied" in by_key["security"].error_message
    assert "Run as administrator" in by_key["security"].error_message
    assert by_key["setup"].status == STATUS_FAILED
    assert "not found" in by_key["setup"].error_message.lower()


def test_log_collector_insufficient_storage_raises(tmp_path: Path) -> None:
    collector = LogCollector()
    low_usage = SimpleNamespace(total=100 * 1024**2, free=100, used=100 * 1024**2 - 100)
    with patch.object(usb_detector.shutil, "disk_usage", return_value=low_usage):
        with pytest.raises(ValueError, match="Insufficient storage space"):
            collector.collect(usb_root=tmp_path, min_free_bytes=50 * 1024 * 1024)


def test_log_collector_graceful_cancellation(tmp_path: Path) -> None:
    cancel_ev = threading.Event()

    def fake_wevtutil(cmd, **_kwargs):
        channel = cmd[2]
        dest = Path(cmd[3])
        dest.write_bytes(b"EVTX_OK")
        if channel == "System":
            cancel_ev.set()
        return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")

    collector = LogCollector(command_runner=fake_wevtutil)
    summary = collector.collect(
        usb_root=tmp_path,
        channels=EVENT_CHANNELS[:3],
        cancel_event=cancel_ev,
        min_free_bytes=1024,
    )

    assert summary.cancelled is True
    assert summary.total_collected == 1
    assert summary.total_cancelled == 2
    assert summary.results[1].status == STATUS_CANCELLED
    assert summary.results[2].status == STATUS_CANCELLED


# ---------------------------------------------------------------------------
# 6. Report Generation (TXT and CSV)
# ---------------------------------------------------------------------------

def test_generate_txt_and_csv_reports(tmp_path: Path) -> None:
    def fake_wevtutil(cmd, **_kwargs):
        dest = Path(cmd[3])
        if cmd[2] == "Security":
            return subprocess.CompletedProcess(cmd, returncode=5, stdout="", stderr="Access is denied.")
        dest.write_bytes(b"EVTX_SAMPLE_BYTES")
        return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")

    collector = LogCollector(command_runner=fake_wevtutil)
    summary = collector.collect(
        usb_root=tmp_path,
        channels=EVENT_CHANNELS[:3],
        min_free_bytes=1024,
    )

    metadata = ReportMetadata(
        examiner_name="Pradeeksha",
        collection_summary=summary,
        verification_summary=summary.verification_summary,
    )
    txt_path, csv_path = generate_reports(metadata)

    assert txt_path.is_file()
    assert csv_path.is_file()

    txt_content = txt_path.read_text(encoding="utf-8")
    assert "Pradeeksha" in txt_content
    assert summary.case_dir.case_id in txt_content
    assert FORENSIC_DISCLAIMER in txt_content
    assert "System.evtx" in txt_content
    assert "Security.evtx" in txt_content
    assert "HASH MATCH" in txt_content

    with open(csv_path, "r", encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 3
    assert rows[0]["Examiner_Name"] == "Pradeeksha"
    assert rows[0]["Case_ID"] == summary.case_dir.case_id
    assert rows[0]["Disclaimer"] == FORENSIC_DISCLAIMER
    assert rows[2]["Status"] == STATUS_FAILED
