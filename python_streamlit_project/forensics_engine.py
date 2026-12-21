"""
forensics_engine.py
Core Digital Forensics hashing, duplicate detection, integrity verification,
and CSV report generation module.

Uses ONLY Python standard library modules (hashlib, os, pathlib, re, csv, datetime)
so it runs offline with no paid APIs, external AI services, or GPU.
All file access is strictly read-only ("rb"). Original evidence is never modified.
"""

from __future__ import annotations

import hashlib
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO, Dict, Iterable, List, Optional, Tuple

import pandas as pd

# Regular expression verifying an exact 64-character hexadecimal SHA-256 string
SHA256_REGEX = re.compile(r"^[0-9a-fA-F]{64}$")

# Default read chunk size: 1 MiB (safe for large disk images / videos)
DEFAULT_CHUNK_SIZE = 1024 * 1024


def utc_timestamp_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def is_valid_sha256(value: str) -> bool:
    """Return True if value is exactly 64 hexadecimal characters (0-9, a-f)."""
    return bool(SHA256_REGEX.match(value.strip()))


def calculate_stream_sha256(
    stream: BinaryIO,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> Tuple[str, int, int]:
    """
    Calculate the SHA-256 digest of an open binary stream using chunk-based reading.

    Returns:
        (hex_digest, total_bytes_read, chunks_processed)
    """
    hasher = hashlib.sha256()
    total_bytes = 0
    chunks = 0

    while True:
        chunk = stream.read(chunk_size)
        if not chunk:
            break
        hasher.update(chunk)
        total_bytes += len(chunk)
        chunks += 1

    return hasher.hexdigest(), total_bytes, chunks


def calculate_file_sha256(
    file_path: str | Path,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> Dict[str, object]:
    """
    Safely compute SHA-256 for a file on disk in strictly read-only mode.
    Handles 0-byte empty files, missing files, and permission errors cleanly.
    """
    path = Path(file_path)
    record: Dict[str, object] = {
        "file_name": path.name,
        "file_path": str(path),
        "file_extension": path.suffix.lower() if path.suffix else "(none)",
        "file_size_bytes": 0,
        "sha256_hash": None,
        "chunks_processed": 0,
        "analysis_timestamp": utc_timestamp_iso(),
        "processing_status": "ERROR",
        "error_message": "",
    }

    try:
        # Read-only binary mode ensures original evidence is never modified
        with path.open("rb") as handle:
            digest, byte_count, chunks = calculate_stream_sha256(handle, chunk_size)
        record["file_size_bytes"] = byte_count
        record["sha256_hash"] = digest
        record["chunks_processed"] = chunks
        record["processing_status"] = "EMPTY_FILE" if byte_count == 0 else "SUCCESS"
    except PermissionError as exc:
        record["error_message"] = f"Permission denied: {exc}"
    except FileNotFoundError as exc:
        record["error_message"] = f"File not found: {exc}"
    except OSError as exc:
        record["error_message"] = f"Read error: {exc}"

    return record


def scan_folder_recursive(
    folder_path: str | Path,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> List[Dict[str, object]]:
    """
    Recursively walk a local evidence folder in read-only mode and hash every file.
    Permission errors on subdirectories or individual files are caught and recorded.
    """
    root = Path(folder_path)
    if not root.exists() or not root.is_dir():
        raise ValueError(f"Folder does not exist or is not a directory: {root}")

    results: List[Dict[str, object]] = []

    def _on_walk_error(err: OSError) -> None:
        results.append(
            {
                "file_name": Path(err.filename or "unknown").name,
                "file_path": str(err.filename or root),
                "file_extension": "(folder)",
                "file_size_bytes": 0,
                "sha256_hash": None,
                "chunks_processed": 0,
                "analysis_timestamp": utc_timestamp_iso(),
                "processing_status": "ERROR",
                "error_message": f"Directory access error: {err}",
            }
        )

    for dirpath, _dirnames, filenames in os.walk(root, onerror=_on_walk_error):
        for fname in sorted(filenames):
            full_path = Path(dirpath) / fname
            results.append(calculate_file_sha256(full_path, chunk_size))

    return results


def analyse_uploaded_files(
    uploaded_files: Iterable[object],
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> List[Dict[str, object]]:
    """
    Hash Streamlit UploadedFile objects (or any file-like object with .name and .read()).
    Always resets stream position to 0 before reading without altering original files.
    """
    results: List[Dict[str, object]] = []
    for fobj in uploaded_files:
        name = getattr(fobj, "name", "unnamed_file")
        path_obj = Path(name)
        record: Dict[str, object] = {
            "file_name": path_obj.name,
            "file_path": name,
            "file_extension": path_obj.suffix.lower() if path_obj.suffix else "(none)",
            "file_size_bytes": 0,
            "sha256_hash": None,
            "chunks_processed": 0,
            "analysis_timestamp": utc_timestamp_iso(),
            "processing_status": "ERROR",
            "error_message": "",
        }
        try:
            if hasattr(fobj, "seek"):
                fobj.seek(0)
            digest, byte_count, chunks = calculate_stream_sha256(fobj, chunk_size)
            record["file_size_bytes"] = byte_count
            record["sha256_hash"] = digest
            record["chunks_processed"] = chunks
            record["processing_status"] = "EMPTY_FILE" if byte_count == 0 else "SUCCESS"
        except Exception as exc:  # noqa: BLE001
            record["error_message"] = str(exc)
        results.append(record)
    return results


def detect_duplicates(records: List[Dict[str, object]]) -> Tuple[pd.DataFrame, Dict[str, object]]:
    """
    Group files strictly by identical full 64-character SHA-256 hashes.

    Returns:
        (annotated_dataframe, summary_dict)
    """
    columns = [
        "file_name",
        "file_path",
        "file_extension",
        "file_size_bytes",
        "sha256_hash",
        "duplicate_status",
        "duplicate_group_id",
        "analysis_timestamp",
        "processing_status",
        "error_message",
    ]
    if not records:
        empty_df = pd.DataFrame(columns=columns)
        return empty_df, {
            "total_files": 0,
            "unique_content_sets": 0,
            "duplicate_groups": 0,
            "duplicate_copies": 0,
            "total_storage_bytes": 0,
            "redundant_storage_bytes": 0,
            "failed_files": 0,
        }

    # Count occurrences of each valid SHA-256 digest
    hash_buckets: Dict[str, List[int]] = {}
    for idx, rec in enumerate(records):
        digest = rec.get("sha256_hash")
        status = rec.get("processing_status")
        if isinstance(digest, str) and status in ("SUCCESS", "EMPTY_FILE"):
            key = digest.lower()
            hash_buckets.setdefault(key, []).append(idx)

    # Assign DUP-001, DUP-002, ... only when 2 or more files share the exact hash
    group_id_by_hash: Dict[str, str] = {}
    group_counter = 1
    redundant_bytes = 0
    duplicate_copies = 0

    for digest, indices in hash_buckets.items():
        if len(indices) > 1:
            group_id_by_hash[digest] = f"DUP-{group_counter:03d}"
            group_counter += 1
            file_size = int(records[indices[0]].get("file_size_bytes") or 0)
            extra_copies = len(indices) - 1
            duplicate_copies += extra_copies
            redundant_bytes += extra_copies * file_size

    annotated_rows: List[Dict[str, object]] = []
    failed_count = 0
    total_bytes = 0

    for rec in records:
        row = dict(rec)
        size = int(row.get("file_size_bytes") or 0)
        total_bytes += size
        digest = row.get("sha256_hash")
        status = row.get("processing_status")

        if status == "ERROR" or not isinstance(digest, str):
            row["duplicate_status"] = "UNAVAILABLE"
            row["duplicate_group_id"] = "NONE"
            failed_count += 1
        elif digest.lower() in group_id_by_hash:
            row["duplicate_status"] = "DUPLICATE"
            row["duplicate_group_id"] = group_id_by_hash[digest.lower()]
        else:
            row["duplicate_status"] = "UNIQUE"
            row["duplicate_group_id"] = "NONE"

        annotated_rows.append(row)

    df = pd.DataFrame(annotated_rows)
    for col in columns:
        if col not in df.columns:
            df[col] = ""
    df = df[columns]

    summary = {
        "total_files": len(annotated_rows),
        "unique_content_sets": len(hash_buckets),
        "duplicate_groups": len(group_id_by_hash),
        "duplicate_copies": duplicate_copies,
        "total_storage_bytes": total_bytes,
        "redundant_storage_bytes": redundant_bytes,
        "failed_files": failed_count,
    }
    return df, summary


def verify_integrity(expected_hash: str, current_hash: Optional[str]) -> Tuple[str, str]:
    """
    Compare a previously recorded baseline SHA-256 hash with a newly calculated hash.

    Returns one of:
        ("INTEGRITY VERIFIED", explanation)
        ("HASH MISMATCH", explanation)
        ("INVALID INPUT", explanation)
    """
    cleaned = expected_hash.strip()
    if not is_valid_sha256(cleaned):
        return (
            "INVALID INPUT",
            "Supplied hash is not a valid 64-character hexadecimal SHA-256 value.",
        )

    if not current_hash or not is_valid_sha256(current_hash):
        return (
            "INVALID INPUT",
            "The target file's current SHA-256 hash could not be calculated.",
        )

    if cleaned.lower() == current_hash.lower():
        return (
            "INTEGRITY VERIFIED",
            "Hashes match identically. Note: A matching hash supports bit-level "
            "integrity verification but does not independently establish a complete "
            "chain of custody.",
        )

    return (
        "HASH MISMATCH",
        "Calculated SHA-256 hash differs from the supplied baseline hash. "
        "The file contents may have been modified, corrupted, or substituted.",
    )


def format_bytes(num_bytes: int) -> str:
    """Format byte counts into a human-readable string (e.g. 2.40 KB)."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    units = ["KB", "MB", "GB", "TB"]
    value = float(num_bytes)
    for unit in units:
        value /= 1024.0
        if value < 1024.0 or unit == units[-1]:
            return f"{value:.2f} {unit}"
    return f"{num_bytes} B"


def export_csv_bytes(df: pd.DataFrame) -> bytes:
    """Convert the annotated forensic DataFrame to UTF-8 CSV bytes."""
    export_cols = [
        "file_name",
        "file_path",
        "file_extension",
        "file_size_bytes",
        "sha256_hash",
        "duplicate_status",
        "duplicate_group_id",
        "analysis_timestamp",
        "processing_status",
    ]
    return df[export_cols].to_csv(index=False).encode("utf-8")
