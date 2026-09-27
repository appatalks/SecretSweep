from __future__ import annotations

import base64
import hashlib
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from secretsweep import remediation
from secretsweep.models import ScanOptions
from secretsweep.remediation import (
    RemediationError,
    UNQUOTED_REDACTION,
    apply_remediation,
    apply_bulk_remediation,
    masking_unavailable_reason,
    preview_bulk_remediation,
    preview_remediation,
    read_verified_value,
)
from secretsweep.scanner import SecretScanner


class RemediationTests(unittest.TestCase):
    def _scan_file(self, path: Path):
        scanner = SecretScanner()
        result = scanner.scan(ScanOptions(paths=(path,)))
        self.assertTrue(result.findings)
        return scanner, result.findings[0]

    def test_preview_and_dry_run_never_modify_the_file(self) -> None:
        original = b"DATABASE_PASSWORD=SuperSecretPassword123\n"
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / ".env"
            path.write_bytes(original)
            scanner, finding = self._scan_file(path)

            preview = preview_remediation(finding, scanner)
            result = apply_remediation(finding, scanner, dry_run=True)

            self.assertTrue(preview.before.startswith("Su"))
            self.assertTrue(preview.before.endswith("23"))
            self.assertNotIn("SuperSecretPassword123", preview.before)
            self.assertEqual(preview.after, UNQUOTED_REDACTION)
            self.assertFalse(result.changed)
            self.assertEqual(path.read_bytes(), original)
            self.assertFalse(Path(f"{path}.secretsweep.bak").exists())

    def test_generic_entropy_mask_preserves_assignment_name(self) -> None:
        value = base64.urlsafe_b64encode(hashlib.sha256(b"synthetic credential").digest()).decode().rstrip("=")
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "settings.env"
            path.write_text(f"SERVICE_CREDENTIAL_BLOB={value}\n", encoding="utf-8")
            scanner, finding = self._scan_file(path)
            self.assertEqual(finding.detector, "high-entropy")
            self.assertEqual(finding.start_offset, len("SERVICE_CREDENTIAL_BLOB="))

            preview_remediation(finding, scanner)
            apply_remediation(finding, scanner, dry_run=False, confirmed=True)

            self.assertEqual(path.read_text(encoding="utf-8"), "SERVICE_CREDENTIAL_BLOB=REDACTED_BY_SECRETSWEEP\n")

    def test_modification_requires_confirmation_and_opt_in_backup(self) -> None:
        original = b'DATABASE_PASSWORD="SuperSecretPassword123"\n'
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / ".env"
            path.write_bytes(original)
            os.chmod(path, 0o640)
            scanner, finding = self._scan_file(path)

            with self.assertRaises(RemediationError):
                apply_remediation(finding, scanner, dry_run=False)
            result = apply_remediation(
                finding,
                scanner,
                dry_run=False,
                confirmed=True,
                create_backup=True,
            )

            updated = path.read_bytes()
            self.assertNotIn(b"SuperSecretPassword123", updated)
            self.assertIn(b"[REDACTED_BY_SECRETSWEEP]", updated)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)
            self.assertEqual(Path(result.backup_path).read_bytes(), original)
            self.assertTrue(result.changed)

    def test_backups_are_opt_in_for_single_and_bulk_masking(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first = root / "first.env"
            second = root / "second.env"
            first.write_text("PASSWORD=FirstSecret123\n", encoding="utf-8")
            second.write_text("PASSWORD=SecondSecret456\n", encoding="utf-8")
            scanner = SecretScanner()
            findings = scanner.scan(ScanOptions(paths=(root,), workers=1)).findings
            single = apply_remediation(findings[0], scanner, dry_run=False, confirmed=True)
            self.assertIsNone(single.backup_path)
            self.assertFalse(Path(f"{first}.secretsweep.bak").exists())
            plan = preview_bulk_remediation([findings[1]], scanner)
            bulk = apply_bulk_remediation(plan, scanner, confirmed=True)
            self.assertEqual(bulk.backup_paths, ())
            self.assertFalse(Path(f"{second}.secretsweep.bak").exists())

    def test_stale_findings_and_unsupported_formats_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stale_path = root / "config.env"
            stale_path.write_text("PASSWORD=FirstSecretValue123\n", encoding="utf-8")
            scanner, stale_finding = self._scan_file(stale_path)
            stale_path.write_text("PASSWORD=DifferentSecretValue456\n", encoding="utf-8")
            with self.assertRaisesRegex(RemediationError, "changed after the scan"):
                preview_remediation(stale_finding, scanner)

            unsupported_path = root / "config.unknown"
            unsupported_path.write_text("PASSWORD=AnotherSecretValue789\n", encoding="utf-8")
            unsupported_scanner, unsupported_finding = self._scan_file(unsupported_path)
            with self.assertRaisesRegex(RemediationError, "format"):
                preview_remediation(unsupported_finding, unsupported_scanner)

    def test_masking_reason_explains_static_file_and_finding_limits(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            enabled = root / "settings.env"
            unknown = root / "settings.unknown"
            incomplete = root / "key.txt"
            for path in (enabled, unknown):
                path.write_text("PASSWORD=SyntheticValue123456\n", encoding="utf-8")
            incomplete.write_text("-----BEGIN PRIVATE KEY-----\n", encoding="utf-8")

            _, enabled_finding = self._scan_file(enabled)
            _, unknown_finding = self._scan_file(unknown)
            _, incomplete_finding = self._scan_file(incomplete)

        self.assertIsNone(masking_unavailable_reason(enabled_finding))
        self.assertIn("format", masking_unavailable_reason(unknown_finding))
        self.assertIn("not safe", masking_unavailable_reason(incomplete_finding))

    def test_common_text_formats_can_be_masked(self) -> None:
        cases = {
            "settings.jsx": 'const PASSWORD = "SecretValue123456";\n',
            "settings.mjs": 'const PASSWORD = "SecretValue123456";\n',
            "settings.vue": '<script>const PASSWORD = "SecretValue123456";</script>\n',
            "settings.html": '<!-- TOKEN=SecretValue123456 -->\n',
            "settings.tf": 'password = "SecretValue123456"\n',
            "settings.tfvars": 'password = "SecretValue123456"\n',
            "settings.psm1": 'TOKEN=SecretValue123456\n',
            ".npmrc": "TOKEN=SecretValue123456\n",
            ".netrc": "TOKEN=SecretValue123456\n",
            "credentials": "TOKEN=SecretValue123456\n",
        }
        with tempfile.TemporaryDirectory() as temporary:
            for name, original in cases.items():
                with self.subTest(name=name):
                    path = Path(temporary) / name
                    path.write_text(original, encoding="utf-8")
                    scanner, finding = self._scan_file(path)
                    preview = preview_remediation(finding, scanner)
                    self.assertNotIn("SecretValue123456", preview.after)
                    self.assertEqual(path.read_text(encoding="utf-8"), original)
                    apply_remediation(finding, scanner, dry_run=False, confirmed=True)
                    replacement = (
                        "[REDACTED_BY_SECRETSWEEP]"
                        if '"SecretValue123456"' in original else UNQUOTED_REDACTION
                    )
                    self.assertEqual(
                        path.read_text(encoding="utf-8"),
                        original.replace("SecretValue123456", replacement),
                    )
                    self.assertFalse(Path(f"{path}.secretsweep.bak").exists())

    def test_notebook_with_escaped_content_is_not_masked(self) -> None:
        original = b'{"cells":[{"source":["TOKEN=SecretValue123456\\n"]}],"nbformat":4}\n'
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "settings.ipynb"
            path.write_bytes(original)
            scanner, finding = self._scan_file(path)
            with self.assertRaisesRegex(RemediationError, "format"):
                preview_remediation(finding, scanner)
            self.assertEqual(path.read_bytes(), original)

    def test_extensionless_complete_private_key_is_maskable_but_generic_text_is_not(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            key_path = root / "actions-launch-app-app-private-key"
            original = b"-----BEGIN PRIVATE KEY-----\nYWJjZGVm\n-----END PRIVATE KEY-----\n"
            key_path.write_bytes(original)
            generic = root / "credential-without-extension"
            generic.write_text("PASSWORD=AnotherSecretValue789\n", encoding="utf-8")
            scanner = SecretScanner()
            findings = scanner.scan(ScanOptions(paths=(root,), workers=1)).findings
            key_finding = next(finding for finding in findings if finding.file_path == str(key_path))
            generic_finding = next(finding for finding in findings if finding.file_path == str(generic))
            self.assertEqual(key_finding.secret_type, "Private key")
            with self.assertRaisesRegex(RemediationError, "format"):
                preview_remediation(generic_finding, scanner)
            with self.assertRaisesRegex(RemediationError, "format"):
                preview_bulk_remediation([key_finding, generic_finding], scanner)
            self.assertEqual(key_path.read_bytes(), original)
            self.assertEqual(preview_bulk_remediation([key_finding], scanner).finding_count, 1)
            preview_remediation(key_finding, scanner)
            result = apply_remediation(key_finding, scanner, dry_run=False, confirmed=True, create_backup=True)
            self.assertEqual(Path(result.backup_path).read_bytes(), original)
            self.assertNotIn(b"YWJjZGVm", key_path.read_bytes())

            second_key = root / "another-private-key"
            second_key.write_bytes(original)
            bulk_scanner = SecretScanner()
            bulk_finding = bulk_scanner.scan(ScanOptions(paths=(second_key,), workers=1)).findings[0]
            bulk_plan = preview_bulk_remediation([bulk_finding], bulk_scanner)
            bulk_result = apply_bulk_remediation(bulk_plan, bulk_scanner, confirmed=True, create_backup=True)
            self.assertEqual(Path(bulk_result.backup_paths[0]).read_bytes(), original)
            self.assertNotIn(b"YWJjZGVm", second_key.read_bytes())

    def test_symlink_targets_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "target.env"
            target.write_text("PASSWORD=SecretValue12345\n", encoding="utf-8")
            scanner, finding = self._scan_file(target)
            link = root / "link.env"
            link.symlink_to(target)
            finding.file_path = str(link)
            with self.assertRaisesRegex(RemediationError, "Symbolic links"):
                preview_remediation(finding, scanner)

    def test_read_only_reveal_verifies_finding_without_format_restrictions(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "unrecognized.extension"
            secret = "ExampleCredential123456"
            path.write_text(f"PASSWORD={secret}\n", encoding="utf-8")
            scanner, finding = self._scan_file(path)

            self.assertEqual(read_verified_value(finding, scanner), secret)
            self.assertEqual(path.read_text(encoding="utf-8"), f"PASSWORD={secret}\n")
            self.assertNotIn(secret, str(finding.to_dict()))
            self.assertFalse(Path(f"{path}.secretsweep.bak").exists())

            path.write_text("PASSWORD=ChangedCredential123456\n", encoding="utf-8")
            with self.assertRaisesRegex(RemediationError, "changed after the scan"):
                read_verified_value(finding, scanner)

    def test_read_only_reveal_refuses_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "original.env"
            target.write_text("PASSWORD=ExampleCredential123456\n", encoding="utf-8")
            scanner, finding = self._scan_file(target)
            link = root / "link.env"
            link.symlink_to(target)
            finding.file_path = str(link)
            with self.assertRaisesRegex(RemediationError, "Symbolic links"):
                read_verified_value(finding, scanner)

    def test_bulk_masks_all_hits_per_file_with_opt_in_backups_only_after_confirmation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first = root / "first.env"
            second = root / "second.env"
            first_original = b"PASSWORD=FirstSecret123\nTOKEN=SecondSecret456\n"
            second_original = b"PASSWORD=ThirdSecret789\n"
            first.write_bytes(first_original)
            second.write_bytes(second_original)
            scanner = SecretScanner()
            findings = scanner.scan(ScanOptions(paths=(root,), workers=1)).findings
            self.assertEqual(len(findings), 3)

            plan = preview_bulk_remediation(findings, scanner)
            self.assertEqual((plan.file_count, plan.finding_count), (2, 3))
            self.assertEqual(first.read_bytes(), first_original)
            self.assertFalse(Path(f"{first}.secretsweep.bak").exists())
            with self.assertRaisesRegex(RemediationError, "confirmation"):
                apply_bulk_remediation(plan, scanner)
            self.assertFalse(apply_bulk_remediation(plan, scanner, dry_run=True).changed)

            result = apply_bulk_remediation(plan, scanner, confirmed=True, create_backup=True)
            self.assertTrue(result.changed)
            self.assertEqual(result.file_count, 2)
            self.assertEqual(result.finding_count, 3)
            self.assertEqual(len(result.backup_paths), 2)
            self.assertEqual(Path(result.backup_paths[0]).read_bytes(), first_original)
            self.assertEqual(Path(result.backup_paths[1]).read_bytes(), second_original)
            for secret in (b"FirstSecret123", b"SecondSecret456", b"ThirdSecret789"):
                self.assertNotIn(secret, first.read_bytes() + second.read_bytes())
            self.assertEqual(first.read_text().count("REDACTED_BY_SECRETSWEEP"), 2)

    def test_bulk_refuses_stale_or_unsupported_file_before_any_write(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first = root / "first.env"
            second = root / "second.env"
            first.write_text("PASSWORD=FirstSecret123\n", encoding="utf-8")
            second.write_text("PASSWORD=SecondSecret456\n", encoding="utf-8")
            scanner = SecretScanner()
            findings = scanner.scan(ScanOptions(paths=(root,), workers=1)).findings
            plan = preview_bulk_remediation(findings, scanner)
            second.write_text("PASSWORD=ChangedSecret456\n", encoding="utf-8")
            with self.assertRaisesRegex(RemediationError, "changed"):
                apply_bulk_remediation(plan, scanner, confirmed=True)
            self.assertIn("FirstSecret123", first.read_text())
            self.assertFalse(Path(f"{first}.secretsweep.bak").exists())

            unsupported = root / "unsafe.unknown"
            unsupported.write_text("PASSWORD=OtherSecret123\n", encoding="utf-8")
            other = scanner.scan(ScanOptions(paths=(unsupported,), workers=1)).findings
            with self.assertRaisesRegex(RemediationError, "format"):
                preview_bulk_remediation(other, scanner)
            self.assertEqual(unsupported.read_text(), "PASSWORD=OtherSecret123\n")

    def test_bulk_rejects_overlaps_and_backup_failure_without_editing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first = root / "first.env"
            second = root / "second.env"
            first.write_text("PASSWORD=FirstSecret123\n", encoding="utf-8")
            second.write_text("PASSWORD=SecondSecret456\n", encoding="utf-8")
            scanner = SecretScanner()
            findings = scanner.scan(ScanOptions(paths=(root,), workers=1)).findings
            with self.assertRaisesRegex(RemediationError, "Overlapping"):
                preview_bulk_remediation([findings[0], findings[0]], scanner)
            plan = preview_bulk_remediation(findings, scanner)

            with patch("secretsweep.remediation._create_backup", side_effect=RemediationError("backup unavailable")):
                with self.assertRaisesRegex(RemediationError, "backup unavailable"):
                    apply_bulk_remediation(plan, scanner, confirmed=True, create_backup=True)
            self.assertEqual(first.read_text(), "PASSWORD=FirstSecret123\n")
            self.assertEqual(second.read_text(), "PASSWORD=SecondSecret456\n")
            self.assertFalse(Path(f"{first}.secretsweep.bak").exists())

    def test_later_bulk_write_failure_reports_partial_and_preserves_all_backups(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            files = (root / "first.env", root / "second.env")
            original = (b"PASSWORD=FirstSecret123\n", b"PASSWORD=SecondSecret456\n")
            for path, content in zip(files, original):
                path.write_bytes(content)
            scanner = SecretScanner()
            plan = preview_bulk_remediation(
                scanner.scan(ScanOptions(paths=(root,), workers=1)).findings, scanner
            )
            real_replace = remediation._atomic_replace
            replaced = 0

            def fail_second(change, active_scanner):
                nonlocal replaced
                replaced += 1
                if replaced == 2:
                    raise OSError("simulated replacement failure")
                real_replace(change, active_scanner)

            with patch("secretsweep.remediation._atomic_replace", side_effect=fail_second):
                with self.assertRaisesRegex(RemediationError, "1 of 2 files") as failure:
                    apply_bulk_remediation(plan, scanner, confirmed=True, create_backup=True)
            for secret in ("FirstSecret123", "SecondSecret456"):
                self.assertNotIn(secret, str(failure.exception))
            self.assertNotIn(b"FirstSecret123", files[0].read_bytes())
            self.assertEqual(files[1].read_bytes(), original[1])
            for path, content in zip(files, original):
                self.assertEqual(Path(f"{path}.secretsweep.bak").read_bytes(), content)

    def test_backup_free_bulk_failure_reports_partial_without_claiming_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first = root / "first.env"
            second = root / "second.env"
            first.write_text("PASSWORD=FirstSecret123\n", encoding="utf-8")
            second.write_text("PASSWORD=SecondSecret456\n", encoding="utf-8")
            scanner = SecretScanner()
            plan = preview_bulk_remediation(
                scanner.scan(ScanOptions(paths=(root,), workers=1)).findings, scanner
            )
            real_replace = remediation._atomic_replace

            def fail_second(change, active_scanner):
                if change.path == second:
                    raise OSError("simulated replacement failure")
                real_replace(change, active_scanner)

            with patch("secretsweep.remediation._atomic_replace", side_effect=fail_second):
                with self.assertRaisesRegex(RemediationError, "1 of 2 files") as failure:
                    apply_bulk_remediation(plan, scanner, confirmed=True)
            self.assertIn("No backups were created", str(failure.exception))
            self.assertNotIn("FirstSecret123", str(failure.exception))
            self.assertNotIn("FirstSecret123", first.read_text())
            self.assertIn("SecondSecret456", second.read_text())
            self.assertFalse(Path(f"{first}.secretsweep.bak").exists())
            self.assertFalse(Path(f"{second}.secretsweep.bak").exists())


if __name__ == "__main__":
    unittest.main()
