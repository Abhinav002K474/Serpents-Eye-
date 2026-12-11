"""Unit tests for Serpent's Eye scanners and CaseVault."""

from __future__ import annotations

import base64
import tempfile
import unittest
from pathlib import Path

from serpents_eye.database import CaseVault
from serpents_eye.scanners import scan_batch_phones, scan_file, scan_identity, scan_phone


class TestSerpentsEye(unittest.TestCase):
    def test_scan_phone_valid_us(self) -> None:
        res = scan_phone("+1 415 555 2671")
        self.assertEqual(res["formats"]["e164"], "+14155552671")
        self.assertEqual(res["region_code"], "US")
        self.assertTrue(res["possible"])
        self.assertGreater(len(res["dorks"]), 0)

    def test_scan_phone_invalid_raises(self) -> None:
        with self.assertRaises(ValueError):
            scan_phone("not-a-phone-number")

    def test_scan_batch_phones(self) -> None:
        res = scan_batch_phones("+1 415 555 2671\n+44 20 7946 0958\nbad_input")
        self.assertEqual(res["total"], 3)
        self.assertEqual(res["results"][2]["status"], "error")

    def test_scan_identity_disposable_email(self) -> None:
        res = scan_identity("suspect@mailinator.com")
        self.assertEqual(res["kind"], "EMAIL")
        self.assertTrue(res["is_disposable"])
        self.assertEqual(res["risk_level"], "MEDIUM")

    def test_case_vault_crud_and_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            vault = CaseVault(Path(tmpdir) / "test.db")
            created = vault.create_case(
                title="Test Phone Case",
                target="+14155552671",
                target_type="phone",
                risk_level="LOW",
                tags=["osint", "test"],
                notes="Initial triage",
                findings={"valid": True},
            )
            self.assertEqual(created["title"], "Test Phone Case")
            self.assertEqual(len(vault.list_cases()), 1)
            self.assertEqual(len(vault.list_cases("415555")), 1)

            updated = vault.update_case(created["id"], notes="Updated note", risk_level="MEDIUM")
            self.assertIsNotNone(updated)
            assert updated is not None
            self.assertEqual(updated["risk_level"], "MEDIUM")

            md = vault.export_markdown(created["id"])
            self.assertIsNotNone(md)
            assert md is not None
            self.assertIn("Test Phone Case", md)

            self.assertTrue(vault.delete_case(created["id"]))
            self.assertEqual(len(vault.list_cases()), 0)


    def test_scan_file_hashes_and_magic(self) -> None:
        payload = base64.b64encode(b"%PDF-1.7 sample document").decode("ascii")
        res = scan_file("evidence.pdf", payload)
        self.assertEqual(res["magic_type"], "PDF Document")
        self.assertEqual(res["size_bytes"], 24)
        self.assertEqual(len(res["hashes"]["sha256"]), 64)
        self.assertGreater(len(res["dorks"]), 0)


if __name__ == "__main__":
    unittest.main()
