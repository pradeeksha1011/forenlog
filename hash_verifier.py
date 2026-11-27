"""SHA-256 hashing, manifest generation, and post-acquisition integrity verification."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import List, Optional

from config import APP_FULL_NAME, APP_VERSION, INTEGRITY_NOTE, format_bytes

STATUS_HASH_MATCH = "HASH MATCH"
STATUS_HASH_MISMATCH = "HASH MISMATCH"
STATUS_VERIFICATION_FAILED = "VERIFICATION FAILED"


@dataclass(frozen=True)
class HashRecord:
    """Integrity metadata for one collected evidence file."""

    filename: str
    relative_path: str
    file_size: int
    collection_timestamp: str
    sha256: str


@dataclass(frozen=True)
class VerificationItem:
    """Verification outcome for a single manifest entry."""

    filename: str
    expected_sha256: str
    actual_sha256: Optional[str]
    status: str
    message: str


@dataclass(frozen=True)
class VerificationSummary:
    """Aggregate result of verifying all files in a SHA256_Manifest.txt."""

    overall_status: str
    total_files: int
    matched: int
    mismatched: int
    failed: int
    items: List[VerificationItem]
    verified_at: str
    note: str = INTEGRITY_NOTE


def calculate_sha256(file_path: Path, chunk_size: int = 1024 * 1024) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of a file in chunks."""
    if not file_path.is_file():
        raise FileNotFoundError(f"Evidence file not found for hashing: {file_path}")
    digest = hashlib.sha256()
    with open(file_path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def write_sha256_manifest(
    records: List[HashRecord],
    manifest_path: Path,
    case_id: str,
    generated_at: Optional[datetime] = None,
) -> Path:
    """Write SHA256_Manifest.txt safely with metadata and forensic integrity note."""
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    ts = (generated_at or datetime.now()).strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        "=" * 80,
        f"{APP_FULL_NAME} - SHA-256 INTEGRITY MANIFEST",
        f"Application Version : {APP_VERSION}",
        f"Case ID             : {case_id}",
        f"Manifest Generated  : {ts}",
        "=" * 80,
        "",
        f"NOTE: {INTEGRITY_NOTE}",
        "",
        "-" * 80,
        "FORMAT: FILE | RELATIVE_PATH | SIZE_BYTES | COLLECTION_TIMESTAMP | SHA256",
        "-" * 80,
    ]
    for rec in records:
        lines.append(
            f"{rec.filename} | {rec.relative_path} | {rec.file_size} ({format_bytes(rec.file_size)}) | "
            f"{rec.collection_timestamp} | {rec.sha256}"
        )

    if not records:
        lines.append("# No collected files recorded in this manifest.")

    lines.append("")
    content = "\n".join(lines)
    temp_path = manifest_path.with_suffix(manifest_path.suffix + ".tmp")
    temp_path.write_text(content, encoding="utf-8")
    temp_path.replace(manifest_path)
    return manifest_path


def parse_sha256_manifest(manifest_path: Path) -> List[HashRecord]:
    """Parse HashRecord entries from a ForenLog SHA256_Manifest.txt file."""
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Manifest file not found: {manifest_path}")

    records: List[HashRecord] = []
    for raw_line in manifest_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("=", "-", "#", "Application", "Case", "Manifest", "NOTE:", "FORMAT:", "FORENLOG")):
            continue
        parts = [part.strip() for part in line.split("|")]
        if len(parts) != 5:
            continue
        filename, relative_path, size_field, timestamp_str, sha256_hex = parts
        size_token = size_field.split()[0]
        try:
            file_size = int(size_token)
        except ValueError:
            file_size = 0
        if len(sha256_hex) != 64:
            continue
        records.append(
            HashRecord(
                filename=filename,
                relative_path=relative_path,
                file_size=file_size,
                collection_timestamp=timestamp_str,
                sha256=sha256_hex.lower(),
            )
        )
    return records


def verify_manifest(manifest_path: Path, case_root: Path) -> VerificationSummary:
    """Recalculate SHA-256 hashes for all entries in the manifest and compare."""
    verified_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        records = parse_sha256_manifest(manifest_path)
    except OSError as exc:
        return VerificationSummary(
            overall_status=STATUS_VERIFICATION_FAILED,
            total_files=0,
            matched=0,
            mismatched=0,
            failed=1,
            items=[
                VerificationItem(
                    filename=manifest_path.name,
                    expected_sha256="",
                    actual_sha256=None,
                    status=STATUS_VERIFICATION_FAILED,
                    message=f"Could not read manifest: {exc}",
                )
            ],
            verified_at=verified_at,
        )

    if not records:
        return VerificationSummary(
            overall_status=STATUS_VERIFICATION_FAILED,
            total_files=0,
            matched=0,
            mismatched=0,
            failed=1,
            items=[
                VerificationItem(
                    filename=manifest_path.name,
                    expected_sha256="",
                    actual_sha256=None,
                    status=STATUS_VERIFICATION_FAILED,
                    message="Manifest contains no verifiable file records.",
                )
            ],
            verified_at=verified_at,
        )

    items: List[VerificationItem] = []
    matched = 0
    mismatched = 0
    failed = 0

    for rec in records:
        target_path = (case_root / rec.relative_path).resolve()
        try:
            # Guard against path traversal outside case_root
            target_path.relative_to(case_root.resolve())
        except ValueError:
            failed += 1
            items.append(
                VerificationItem(
                    filename=rec.filename,
                    expected_sha256=rec.sha256,
                    actual_sha256=None,
                    status=STATUS_VERIFICATION_FAILED,
                    message=f"Invalid relative path in manifest: {rec.relative_path}",
                )
            )
            continue

        try:
            actual_hash = calculate_sha256(target_path)
        except OSError as exc:
            failed += 1
            items.append(
                VerificationItem(
                    filename=rec.filename,
                    expected_sha256=rec.sha256,
                    actual_sha256=None,
                    status=STATUS_VERIFICATION_FAILED,
                    message=f"Unable to hash file: {exc}",
                )
            )
            continue

        if actual_hash.lower() == rec.sha256.lower():
            matched += 1
            items.append(
                VerificationItem(
                    filename=rec.filename,
                    expected_sha256=rec.sha256,
                    actual_sha256=actual_hash,
                    status=STATUS_HASH_MATCH,
                    message="SHA-256 matches acquired manifest value.",
                )
            )
        else:
            mismatched += 1
            items.append(
                VerificationItem(
                    filename=rec.filename,
                    expected_sha256=rec.sha256,
                    actual_sha256=actual_hash,
                    status=STATUS_HASH_MISMATCH,
                    message="SHA-256 mismatch detected! File modified or corrupted after acquisition.",
                )
            )

    if failed > 0:
        overall = STATUS_VERIFICATION_FAILED
    elif mismatched > 0:
        overall = STATUS_HASH_MISMATCH
    else:
        overall = STATUS_HASH_MATCH

    return VerificationSummary(
        overall_status=overall,
        total_files=len(records),
        matched=matched,
        mismatched=mismatched,
        failed=failed,
        items=items,
        verified_at=verified_at,
    )
