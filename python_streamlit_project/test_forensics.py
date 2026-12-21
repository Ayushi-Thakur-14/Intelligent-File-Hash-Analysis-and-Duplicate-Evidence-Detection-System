"""
test_forensics.py
Automated unit tests covering all 5 required digital forensics test scenarios.

Run with:
    python3 -m unittest test_forensics.py -v
"""

import tempfile
import unittest
from pathlib import Path

from forensics_engine import (
    calculate_file_sha256,
    detect_duplicates,
    export_csv_bytes,
    scan_folder_recursive,
    verify_integrity,
)

EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


class TestForensicsEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_01_identical_files_different_names(self) -> None:
        content = b"INTERNAL INCIDENT MEMO #409\nRead-only acquisition copy.\n"
        f1 = self.root / "incident_memo_original.txt"
        f2 = self.root / "copied_memo_backup.txt"
        f1.write_bytes(content)
        f2.write_bytes(content)

        records = [calculate_file_sha256(f1), calculate_file_sha256(f2)]
        df, summary = detect_duplicates(records)

        self.assertEqual(records[0]["sha256_hash"], records[1]["sha256_hash"])
        self.assertEqual(summary["duplicate_groups"], 1)
        self.assertEqual(summary["duplicate_copies"], 1)
        self.assertTrue((df["duplicate_status"] == "DUPLICATE").all())

    def test_02_different_contents(self) -> None:
        f1 = self.root / "firewall_log_alpha.log"
        f2 = self.root / "firewall_log_beta.log"
        f1.write_text("2026-11-20 DENY UDP 198.51.100.77 -> 203.0.113.4:53\n", encoding="utf-8")
        f2.write_text("2026-11-20 ALLOW UDP 198.51.100.77 -> 203.0.113.4:53\n", encoding="utf-8")

        records = [calculate_file_sha256(f1), calculate_file_sha256(f2)]
        df, summary = detect_duplicates(records)

        self.assertNotEqual(records[0]["sha256_hash"], records[1]["sha256_hash"])
        self.assertEqual(summary["duplicate_groups"], 0)
        self.assertTrue((df["duplicate_status"] == "UNIQUE").all())

    def test_03_modified_file_after_baseline_hash(self) -> None:
        f = self.root / "witness_statement.txt"
        f.write_text("Locked between 21:00 and 21:45 UTC.\n", encoding="utf-8")
        baseline = calculate_file_sha256(f)["sha256_hash"]

        # Verify unmodified matches
        outcome_ok, _ = verify_integrity(str(baseline), str(baseline))
        self.assertEqual(outcome_ok, "INTEGRITY VERIFIED")

        # Modify file contents after recording baseline hash
        f.write_text("Locked between 21:00 and 22:15 UTC.\n", encoding="utf-8")
        recalculated = calculate_file_sha256(f)["sha256_hash"]
        outcome_bad, _ = verify_integrity(str(baseline), str(recalculated))
        self.assertEqual(outcome_bad, "HASH MISMATCH")

        # Invalid hex input check
        outcome_inv, _ = verify_integrity("not-a-valid-sha256", str(recalculated))
        self.assertEqual(outcome_inv, "INVALID INPUT")

    def test_04_empty_file_handling(self) -> None:
        empty = self.root / "empty_capture.bin"
        empty.write_bytes(b"")

        rec = calculate_file_sha256(empty)
        self.assertEqual(rec["processing_status"], "EMPTY_FILE")
        self.assertEqual(rec["file_size_bytes"], 0)
        self.assertEqual(rec["sha256_hash"], EMPTY_SHA256)

    def test_05_multiple_files_across_folders(self) -> None:
        dir_a = self.root / "case_A" / "email"
        dir_b = self.root / "case_B" / "usb_backup"
        dir_c = self.root / "case_C" / "network"
        for d in (dir_a, dir_b, dir_c):
            d.mkdir(parents=True)

        shared = b"timestamp,action\n2026-11-19T08:01:12Z,ALLOW\n"
        (dir_a / "attachment.csv").write_bytes(shared)
        (dir_b / "attachment.csv").write_bytes(shared)  # same filename in different folder!
        (dir_c / "packet_notes.txt").write_bytes(b"Unique network review notes.\n")

        records = scan_folder_recursive(self.root)
        df, summary = detect_duplicates(records)

        self.assertEqual(summary["total_files"], 3)
        self.assertEqual(summary["duplicate_groups"], 1)
        self.assertEqual(len(df["file_path"].unique()), 3)

        csv_bytes = export_csv_bytes(df)
        self.assertIn(b"duplicate_group_id", csv_bytes)
        self.assertIn(b"DUP-001", csv_bytes)


if __name__ == "__main__":
    unittest.main()
