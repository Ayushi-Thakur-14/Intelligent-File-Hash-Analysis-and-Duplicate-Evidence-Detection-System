"""
clustering.py
Optional metadata-only K-Means clustering module.

IMPORTANT ACADEMIC NOTE:
- Clustering groups files with SIMILAR METADATA (log file size, extension type,
  and folder depth). It does NOT inspect file contents.
- Files in the same cluster are NOT proven duplicates.
- Only a full 64-character SHA-256 hash match identifies exact duplicates.
- Uses pure Python so scikit-learn is optional (no GPU or external API required).
"""

from __future__ import annotations

import math
from pathlib import Path
from typing import Dict, List, Tuple

import pandas as pd


def _extension_code(ext: str) -> Tuple[str, float]:
    e = (ext or "").lower()
    if e in {".txt", ".log", ".md", ".rtf"}:
        return "Text / Log", 0.20
    if e in {".csv", ".json", ".xml", ".tsv"}:
        return "Structured Data", 0.45
    if e in {".pdf", ".doc", ".docx", ".xls", ".xlsx"}:
        return "Document", 0.65
    if e in {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp"}:
        return "Image", 0.80
    if e in {".bin", ".dat", ".raw", ".dd", ".img", ".zip"}:
        return "Binary / Archive", 1.00
    return "Other", 0.05


def _folder_depth(file_path: str) -> int:
    normalized = str(file_path).replace("\\", "/").lstrip("/")
    parts = [p for p in normalized.split("/") if p]
    return max(0, len(parts) - 1)


def cluster_by_metadata(df: pd.DataFrame, k: int = 3, max_iter: int = 25) -> pd.DataFrame:
    """
    Assign advisory metadata similarity clusters using deterministic K-Means.
    Returns a copy of the readable rows with 'cluster_id' and 'extension_category'.
    """
    if df.empty:
        return df.copy()

    valid = df[df["processing_status"] != "ERROR"].copy().reset_index(drop=True)
    if len(valid) < 2:
        valid["cluster_id"] = 1
        valid["extension_category"] = valid["file_extension"].map(
            lambda x: _extension_code(x)[0]
        )
        return valid

    k = max(2, min(int(k), len(valid)))

    log_sizes = [math.log10(max(0, int(s)) + 1.0) for s in valid["file_size_bytes"]]
    ext_info = [_extension_code(str(e)) for e in valid["file_extension"]]
    ext_labels = [x[0] for x in ext_info]
    ext_codes = [x[1] for x in ext_info]
    depths = [float(_folder_depth(str(p))) for p in valid["file_path"]]

    def _norm(values: List[float]) -> List[float]:
        lo, hi = min(values), max(values)
        span = (hi - lo) or 1.0
        return [(v - lo) / span for v in values]

    n_sizes = _norm(log_sizes)
    n_depths = _norm(depths)
    vectors = [(n_sizes[i], ext_codes[i], n_depths[i]) for i in range(len(valid))]

    # Deterministic initialization evenly spaced across sorted file sizes
    order = sorted(range(len(vectors)), key=lambda i: (vectors[i][0], vectors[i][1]))
    centroids: List[Tuple[float, float, float]] = [
        vectors[order[int(round(c * (len(order) - 1) / (k - 1)))]] for c in range(k)
    ]

    assignments = [0] * len(vectors)

    def _dist_sq(a: Tuple[float, float, float], b: Tuple[float, float, float]) -> float:
        return (a[0] - b[0]) ** 2 + (a[1] - b[1]) ** 2 + (a[2] - b[2]) ** 2

    for _ in range(max_iter):
        changed = False
        for i, vec in enumerate(vectors):
            best_c = min(range(k), key=lambda c: _dist_sq(vec, centroids[c]))
            if assignments[i] != best_c:
                assignments[i] = best_c
                changed = True

        for c in range(k):
            members = [vectors[i] for i in range(len(vectors)) if assignments[i] == c]
            if members:
                centroids[c] = (
                    sum(m[0] for m in members) / len(members),
                    sum(m[1] for m in members) / len(members),
                    sum(m[2] for m in members) / len(members),
                )

        if not changed:
            break

    valid["extension_category"] = ext_labels
    valid["cluster_id"] = [a + 1 for a in assignments]
    return valid
