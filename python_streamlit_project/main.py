"""
main.py
Intelligent File Hash Analysis and Duplicate Evidence Detection System
M.Sc. Digital Forensics and Information Security Academic Project

Run locally with:
    pip install -r requirements.txt
    streamlit run main.py
"""

from __future__ import annotations

from pathlib import Path
import pandas as pd
import streamlit as st

from clustering import cluster_by_metadata
from forensics_engine import (
    DEFAULT_CHUNK_SIZE,
    analyse_uploaded_files,
    calculate_file_sha256,
    calculate_stream_sha256,
    detect_duplicates,
    export_csv_bytes,
    format_bytes,
    scan_folder_recursive,
    utc_timestamp_iso,
    verify_integrity,
)

st.set_page_config(
    page_title="Forensic Hash Workbench",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Initialize session state cleanly
if "records" not in st.session_state:
    st.session_state.records = []
if "verification_logs" not in st.session_state:
    st.session_state.verification_logs = []

# Sidebar navigation (exact 7 sections)
st.sidebar.title("Forensic Hash Lab")
st.sidebar.caption("Read-only SHA-256 evidence analysis")
page = st.sidebar.radio(
    "Navigation",
    [
        "Dashboard",
        "Upload and Analyse Files",
        "SHA-256 Hash Generator",
        "Duplicate Detection",
        "Integrity Verification",
        "Forensic Reports",
        "About the Project",
    ],
)

df, summary = detect_duplicates(st.session_state.records)
failure_count = sum(
    1 for log in st.session_state.verification_logs if log["outcome"] == "HASH MISMATCH"
)

# ---------------------------------------------------------------------------
# 1. Dashboard
# ---------------------------------------------------------------------------
if page == "Dashboard":
    st.title("Intelligent File Hash Analysis and Duplicate Evidence Detection System")
    st.write(
        "Calculate SHA-256 digests of digital evidence files, detect exact duplicates "
        "across folders, and verify file integrity against previously recorded hashes. "
        "Runs completely offline with no external APIs or GPU required."
    )

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Total Files Analysed", summary["total_files"])
    c2.metric("Unique Content Sets", summary["unique_content_sets"])
    c3.metric("Duplicate Copies", summary["duplicate_copies"])
    c4.metric("Total Storage Analysed", format_bytes(summary["total_storage_bytes"]))
    c5.metric("Integrity Failures", failure_count)

    if df.empty:
        st.info(
            "No evidence files analysed yet. Go to **Upload and Analyse Files** to upload "
            "files or scan a local folder."
        )
    else:
        st.subheader("Recent Evidence Ledger")
        st.dataframe(
            df[
                [
                    "file_name",
                    "file_path",
                    "file_size_bytes",
                    "sha256_hash",
                    "duplicate_status",
                    "duplicate_group_id",
                    "processing_status",
                ]
            ],
            use_container_width=True,
        )

# ---------------------------------------------------------------------------
# 2. Upload and Analyse Files
# ---------------------------------------------------------------------------
elif page == "Upload and Analyse Files":
    st.title("Upload and Analyse Files")
    st.write(
        "Upload multiple files or specify a local folder path for recursive read-only "
        "analysis. Original evidence files are never modified, renamed, or deleted."
    )

    chunk_label = st.selectbox(
        "Read Chunk Size",
        options=["256 KB", "1 MB (Default)", "4 MB"],
        index=1,
    )
    chunk_map = {
        "256 KB": 256 * 1024,
        "1 MB (Default)": DEFAULT_CHUNK_SIZE,
        "4 MB": 4 * 1024 * 1024,
    }
    chunk_size = chunk_map[chunk_label]

    tab_upload, tab_folder = st.tabs(["Upload Multiple Files", "Scan Local Folder"])

    with tab_upload:
        uploaded = st.file_uploader(
            "Select evidence files (read-only)",
            accept_multiple_files=True,
        )
        if st.button("Analyse Uploaded Files", disabled=not uploaded):
            new_records = analyse_uploaded_files(uploaded, chunk_size=chunk_size)
            st.session_state.records.extend(new_records)
            st.success(f"Analysed {len(new_records)} uploaded file(s).")
            st.rerun()

    with tab_folder:
        folder_input = st.text_input(
            "Local Evidence Folder Path",
            value=str(Path(__file__).parent / "sample_evidence"),
            help="Folder is walked recursively in read-only mode.",
        )
        if st.button("Scan Folder Recursively"):
            try:
                new_records = scan_folder_recursive(folder_input, chunk_size=chunk_size)
                st.session_state.records.extend(new_records)
                st.success(f"Scanned {len(new_records)} file(s) from {folder_input}.")
                st.rerun()
            except ValueError as exc:
                st.error(str(exc))

    if st.session_state.records:
        if st.button("Clear Analysed Session"):
            st.session_state.records = []
            st.rerun()

        df, _ = detect_duplicates(st.session_state.records)
        st.subheader(f"Inventory ({len(df)} files)")
        st.dataframe(
            df[["file_name", "file_extension", "file_size_bytes", "file_path", "processing_status"]],
            use_container_width=True,
        )

# ---------------------------------------------------------------------------
# 3. SHA-256 Hash Generator
# ---------------------------------------------------------------------------
elif page == "SHA-256 Hash Generator":
    st.title("SHA-256 Hash Generator")
    st.write(
        "Each file is hashed using Python's `hashlib.sha256()` with chunk-based binary reading "
        "so large files never load completely into memory."
    )

    if df.empty:
        st.info("No files analysed yet. Upload files or scan a folder first.")
    else:
        st.dataframe(
            df[
                [
                    "file_name",
                    "file_path",
                    "file_size_bytes",
                    "sha256_hash",
                    "processing_status",
                ]
            ],
            use_container_width=True,
        )

# ---------------------------------------------------------------------------
# 4. Duplicate Detection (+ Optional Metadata Clustering)
# ---------------------------------------------------------------------------
elif page == "Duplicate Detection":
    st.title("Duplicate Evidence Detection")
    tab_exact, tab_cluster = st.tabs(
        ["Exact SHA-256 Duplicates", "Optional Metadata Clustering"]
    )

    with tab_exact:
        if df.empty:
            st.info("Analyse evidence files first to detect duplicate groups.")
        else:
            st.write(
                "Only files with identical complete 64-character SHA-256 hashes are "
                "classified as exact duplicates."
            )
            c1, c2, c3 = st.columns(3)
            c1.metric("Duplicate Groups", summary["duplicate_groups"])
            c2.metric("Redundant Storage", format_bytes(summary["redundant_storage_bytes"]))
            c3.metric("Unique Files", int((df["duplicate_status"] == "UNIQUE").sum()))

            dup_df = df[df["duplicate_status"] == "DUPLICATE"]
            if dup_df.empty:
                st.success("No exact duplicate files detected.")
            else:
                for gid, grp in dup_df.groupby("duplicate_group_id"):
                    unit_size = int(grp["file_size_bytes"].iloc[0])
                    extra = len(grp) - 1
                    st.markdown(
                        f"**{gid}** — {len(grp)} identical files · "
                        f"{format_bytes(unit_size)} each · "
                        f"{format_bytes(unit_size * extra)} redundant"
                    )
                    st.code(str(grp["sha256_hash"].iloc[0]))
                    st.dataframe(
                        grp[["file_name", "file_path", "file_size_bytes"]],
                        use_container_width=True,
                    )

            unique_df = df[df["duplicate_status"] == "UNIQUE"]
            st.subheader(f"Unique Files ({len(unique_df)})")
            st.dataframe(
                unique_df[["file_name", "file_path", "file_size_bytes", "sha256_hash"]],
                use_container_width=True,
            )

    with tab_cluster:
        st.warning(
            "Advisory Grouping Only: K-Means clusters files by metadata (log size, "
            "extension category, and folder depth). Files in the same cluster may have "
            "completely different contents. Clustering NEVER proves two files are identical."
        )
        if len(df) < 2:
            st.info("Load at least 2 files to run optional metadata clustering.")
        else:
            k_val = st.slider("Number of clusters (k)", 2, min(5, len(df)), min(3, len(df)))
            clustered = cluster_by_metadata(df, k=k_val)
            st.dataframe(
                clustered[
                    [
                        "cluster_id",
                        "file_name",
                        "extension_category",
                        "file_size_bytes",
                        "duplicate_status",
                        "file_path",
                    ]
                ].sort_values("cluster_id"),
                use_container_width=True,
            )

# ---------------------------------------------------------------------------
# 5. Integrity Verification
# ---------------------------------------------------------------------------
elif page == "Integrity Verification":
    st.title("Evidence Integrity Verification")
    st.write(
        "Compare a previously recorded SHA-256 baseline hash with a newly calculated hash."
    )

    source = st.radio(
        "Select evidence source",
        ["Choose from analysed files", "Upload file directly"],
        horizontal=True,
    )

    target_name = ""
    target_hash = None

    if source == "Choose from analysed files":
        if df.empty:
            st.info("No analysed files available. Switch to 'Upload file directly'.")
        else:
            options = [
                f"{row.file_name} | {row.file_path}"
                for row in df.itertuples(index=False)
            ]
            chosen_idx = st.selectbox(
                "Target File",
                range(len(options)),
                format_func=lambda i: options[i],
            )
            chosen_row = df.iloc[chosen_idx]
            target_name = str(chosen_row["file_name"])
            target_hash = (
                str(chosen_row["sha256_hash"])
                if pd.notna(chosen_row["sha256_hash"])
                else None
            )
    else:
        up_file = st.file_uploader("Select local file to verify", key="integrity_upload")
        if up_file is not None:
            target_name = up_file.name
            up_file.seek(0)
            target_hash, _, _ = calculate_stream_sha256(up_file)

    expected = st.text_input(
        "Previously Recorded SHA-256 Hash (64 hexadecimal characters)",
        placeholder="e.g. e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )

    if st.button("Verify Integrity", disabled=not target_name):
        outcome, message = verify_integrity(expected, target_hash)
        st.session_state.verification_logs.insert(
            0,
            {
                "timestamp": utc_timestamp_iso(),
                "file_name": target_name,
                "expected_hash": expected.strip(),
                "calculated_hash": target_hash,
                "outcome": outcome,
            },
        )
        if outcome == "INTEGRITY VERIFIED":
            st.success(f"**{outcome}** — {message}")
        elif outcome == "HASH MISMATCH":
            st.error(f"**{outcome}** — {message}")
        else:
            st.warning(f"**{outcome}** — {message}")

        st.text(f"Recorded Baseline : {expected.strip() or '(empty)'}")
        st.text(f"Calculated Hash   : {target_hash or 'UNAVAILABLE'}")

    st.caption(
        "Forensic Limitation: A matching SHA-256 hash supports bit-level integrity "
        "verification, but it does not independently establish a complete chain of "
        "custody or standalone legal proof of authenticity."
    )

    if st.session_state.verification_logs:
        st.subheader("Verification History")
        st.dataframe(pd.DataFrame(st.session_state.verification_logs), use_container_width=True)

# ---------------------------------------------------------------------------
# 6. Forensic Reports
# ---------------------------------------------------------------------------
elif page == "Forensic Reports":
    st.title("Forensic Analysis Reports")
    if df.empty:
        st.info("Analyse evidence files first to generate a downloadable CSV report.")
    else:
        st.subheader("Analysis Summary")
        st.json(summary)

        csv_bytes = export_csv_bytes(df)
        st.download_button(
            label="Download CSV Forensic Report",
            data=csv_bytes,
            file_name="forensic_hash_report.csv",
            mime="text/csv",
        )

        st.subheader("CSV Preview")
        st.dataframe(df, use_container_width=True)

# ---------------------------------------------------------------------------
# 7. About the Project
# ---------------------------------------------------------------------------
elif page == "About the Project":
    st.title("About the Project")
    st.markdown(
        """
### Intelligent File Hash Analysis and Duplicate Evidence Detection System
An offline, beginner-friendly academic project designed for **M.Sc. Digital Forensics and Information Security**.

#### Core Design Principles
- **Evidence Safety:** All file reads use strictly read-only binary mode (`"rb"`). Original evidence is never modified, renamed, or deleted.
- **Chunk-Based Hashing:** Uses fixed-size 1 MiB reads fed into `hashlib.sha256()` so large evidence files do not exhaust memory.
- **Strict Duplicate Criteria:** Files are grouped as duplicates only when complete 256-bit (64-hex-character) SHA-256 hashes match identically.
- **Deterministic vs Advisory:** SHA-256 hashing is deterministic cryptography, not AI. The optional K-Means clustering module groups by metadata only and never proves identity.
- **Chain-of-Custody Caveat:** A matching hash supports integrity verification between two points in time but does not independently establish legal authenticity or chain of custody.
        """
    )
