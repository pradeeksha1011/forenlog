"""Forensic collection report generation in TXT and CSV formats."""

from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Tuple

from config import (
    APP_FULL_NAME,
    APP_VERSION,
    FORENSIC_DISCLAIMER,
    INTEGRITY_NOTE,
    LIVE_SYSTEM_NOTE,
    REPORT_CSV_FILENAME,
    REPORT_TXT_FILENAME,
    format_bytes,
)
from hash_verifier import VerificationSummary
from log_collector import CollectionSummary


@dataclass(frozen=True)
class ReportMetadata:
    """All inputs needed to produce TXT and CSV forensic reports."""

    examiner_name: str
    collection_summary: CollectionSummary
    verification_summary: Optional[VerificationSummary] = None


def generate_txt_report(metadata: ReportMetadata, output_path: Path) -> Path:
    """Generate a structured human-readable TXT forensic collection report."""
    summary = metadata.collection_summary
    sys_info = summary.system_info
    verif = metadata.verification_summary or summary.verification_summary
    examiner = metadata.examiner_name.strip() or "Unspecified Examiner"

    lines = [
        "=" * 80,
        "DIGITAL FORENSIC EVENT LOG COLLECTION REPORT",
        "=" * 80,
        f"Project Name          : {APP_FULL_NAME}",
        f"Application Version   : {APP_VERSION}",
        f"Case ID               : {summary.case_dir.case_id}",
        f"Collection Date/Time  : {summary.started_at} (Completed: {summary.completed_at})",
        f"Examiner Name         : {examiner}",
        f"USB Destination       : {summary.usb_destination}",
        f"Evidence Folder       : {summary.case_dir.case_root}",
        "",
        "-" * 80,
        "TARGET SYSTEM INFORMATION",
        "-" * 80,
        f"Computer Name         : {sys_info.computer_name}",
        f"Windows Edition       : {sys_info.windows_edition}",
        f"Windows Version       : {sys_info.windows_version}",
        f"System Architecture   : {sys_info.architecture}",
        f"Current Username      : {sys_info.username}",
        f"Administrator Status  : {sys_info.admin_status_text}",
        "",
        "-" * 80,
        "ACQUISITION SUMMARY",
        "-" * 80,
        f"Run Cancelled         : {'Yes' if summary.cancelled else 'No'}",
        f"Files Collected       : {summary.total_collected}",
        f"Files Failed          : {summary.total_failed}",
        f"Files Cancelled       : {summary.total_cancelled}",
        f"Total Size Collected  : {summary.total_bytes} bytes ({format_bytes(summary.total_bytes)})",
        f"SHA-256 Verification  : {verif.overall_status if verif else 'Not Verified'}",
        "",
        "-" * 80,
        "COLLECTED & ATTEMPTED WINDOWS EVENT LOG FILES",
        "-" * 80,
    ]

    for idx, item in enumerate(summary.results, start=1):
        lines.extend(
            [
                f"[{idx}] {item.output_filename} (Channel: {item.channel_name})",
                f"    Status    : {item.status}",
                f"    Timestamp : {item.timestamp}",
                f"    File Size : {item.file_size} bytes ({format_bytes(item.file_size)})",
                f"    SHA-256   : {item.sha256 or 'N/A'}",
                f"    Path      : {item.output_path or 'N/A'}",
            ]
        )
        if item.error_message:
            lines.append(f"    Details   : {item.error_message}")
        lines.append("")

    if verif is not None:
        lines.extend(
            [
                "-" * 80,
                "SHA-256 INTEGRITY VERIFICATION DETAILS",
                "-" * 80,
                f"Verified At           : {verif.verified_at}",
                f"Overall Status        : {verif.overall_status}",
                f"Matched / Mismatched / Failed : {verif.matched} / {verif.mismatched} / {verif.failed}",
                "",
            ]
        )
        for v_item in verif.items:
            lines.append(f"  - {v_item.filename}: {v_item.status} ({v_item.message})")
        lines.append("")

    lines.extend(
        [
            "-" * 80,
            "INTEGRITY & LIVE ACQUISITION NOTES",
            "-" * 80,
            INTEGRITY_NOTE,
            "",
            LIVE_SYSTEM_NOTE,
            "",
            "-" * 80,
            "FORENSIC DISCLAIMER",
            "-" * 80,
            FORENSIC_DISCLAIMER,
            "=" * 80,
        ]
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = output_path.with_suffix(output_path.suffix + ".tmp")
    temp_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    temp_path.replace(output_path)
    return output_path


def generate_csv_report(metadata: ReportMetadata, output_path: Path) -> Path:
    """Generate a structured CSV forensic collection report."""
    summary = metadata.collection_summary
    sys_info = summary.system_info
    verif = metadata.verification_summary or summary.verification_summary
    examiner = metadata.examiner_name.strip() or "Unspecified Examiner"
    verif_lookup = {item.filename: item.status for item in verif.items} if verif else {}

    headers = [
        "Project_Name",
        "Application_Version",
        "Case_ID",
        "Collection_DateTime",
        "Computer_Name",
        "Windows_Edition",
        "Windows_Version",
        "System_Architecture",
        "Examiner_Name",
        "USB_Destination",
        "Channel_Name",
        "Log_Filename",
        "Status",
        "File_Size_Bytes",
        "File_Size_Human",
        "SHA256_Hash",
        "Verification_Status",
        "Error_Details",
        "Disclaimer",
    ]

    output_path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = output_path.with_suffix(output_path.suffix + ".tmp")
    with open(temp_path, "w", newline="", encoding="utf-8") as csv_file:
        writer = csv.writer(csv_file)
        writer.writerow(headers)
        for item in summary.results:
            writer.writerow(
                [
                    APP_FULL_NAME,
                    APP_VERSION,
                    summary.case_dir.case_id,
                    summary.started_at,
                    sys_info.computer_name,
                    sys_info.windows_edition,
                    sys_info.windows_version,
                    sys_info.architecture,
                    examiner,
                    summary.usb_destination,
                    item.channel_name,
                    item.output_filename,
                    item.status,
                    item.file_size,
                    format_bytes(item.file_size),
                    item.sha256 or "N/A",
                    verif_lookup.get(item.output_filename, "N/A"),
                    item.error_message,
                    FORENSIC_DISCLAIMER,
                ]
            )
    temp_path.replace(output_path)
    return output_path


def generate_reports(metadata: ReportMetadata) -> Tuple[Path, Path]:
    """Generate both TXT and CSV collection reports inside the case Reports folder."""
    reports_dir = metadata.collection_summary.case_dir.reports_dir
    txt_path = generate_txt_report(metadata, reports_dir / REPORT_TXT_FILENAME)
    csv_path = generate_csv_report(metadata, reports_dir / REPORT_CSV_FILENAME)
    return (txt_path, csv_path)
