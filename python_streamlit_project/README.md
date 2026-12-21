# Intelligent File Hash Analysis and Duplicate Evidence Detection System

An offline, beginner-friendly **Digital Forensics** web application built with **Python 3**, **Streamlit**, `hashlib`, and `pandas`. Suitable for an **M.Sc. Digital Forensics and Information Security** academic project.

## Features

1. **Dashboard** — Total files analysed, unique content sets, duplicate copies, total storage analysed, and integrity verification failures.
2. **Upload and Analyse Files** — Multi-file upload and recursive local folder scan in strictly read-only mode (`"rb"`).
3. **SHA-256 Hash Generator** — Chunk-based SHA-256 calculation (configurable 256 KB / 1 MB / 4 MB chunks) so large files never load completely into memory.
4. **Duplicate Detection** — Exact full-digest SHA-256 grouping (`DUP-001`, etc.), redundant storage metrics, and unique file separation.
5. **Optional Metadata Clustering** — Pure-Python K-Means grouping on metadata only (log size, extension category, folder depth). Strictly advisory and never presented as duplicate proof.
6. **Integrity Verification** — Strict 64-character hex validation returning `INTEGRITY VERIFIED`, `HASH MISMATCH`, or `INVALID INPUT`, with explicit chain-of-custody disclaimer.
7. **Forensic CSV Reports** — Downloadable report containing `file_name`, `file_path`, `file_extension`, `file_size_bytes`, `sha256_hash`, `duplicate_status`, `duplicate_group_id`, `analysis_timestamp`, and `processing_status`.

## Installation and Execution

```bash
python3 -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
streamlit run main.py
```

## Running Automated Unit Tests

```bash
python3 -m unittest test_forensics.py -v
```

### Included Test Cases
- `test_01_identical_files_different_names`: Identical byte contents with different names yield matching SHA-256 digests and form a duplicate group.
- `test_02_different_contents`: One-word modification (`DENY` → `ALLOW`) yields completely different hashes.
- `test_03_modified_file_after_baseline_hash`: Detects post-acquisition modification (`HASH MISMATCH`) and validates malformed input (`INVALID INPUT`).
- `test_04_empty_file_handling`: Zero-byte file cleanly returns status `EMPTY_FILE` and FIPS 180-4 empty hash `e3b0c442...b855`.
- `test_05_multiple_files_across_folders`: Preserves distinct relative paths for duplicate filenames in nested folders and exports valid CSV.

## Evidence Safety Notice

- Original evidence files are opened strictly read-only and are never modified, renamed, or deleted.
- A matching SHA-256 hash supports bit-level integrity verification but does **not** independently establish a complete chain of custody or standalone legal proof of authenticity.
