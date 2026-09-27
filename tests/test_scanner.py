from __future__ import annotations

import json
import base64
import hashlib
import tempfile
import threading
import unittest
from concurrent.futures import Future
from pathlib import Path
from unittest.mock import patch

from secretsweep.models import Confidence, ScanOptions
from secretsweep.scanner import ScanControl, SecretScanner, resolve_worker_count


class ScannerTests(unittest.TestCase):
    def test_detects_multiple_secret_classes_without_exposing_values(self) -> None:
        token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
        password = "a password with spaces that must stay private"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / ".env").write_text(
                f"GITHUB_TOKEN={token}\nDATABASE_PASSWORD=\"{password}\"\n",
                encoding="utf-8",
            )
            logs: list[str] = []
            result = SecretScanner().scan(
                ScanOptions(paths=(root,)),
                on_log=logs.append,
            )

        self.assertEqual(result.files_scanned, 1)
        self.assertGreaterEqual(len(result.findings), 2)
        serialized = json.dumps([finding.to_dict() for finding in result.findings])
        all_output = serialized + "\n" + "\n".join(logs)
        self.assertNotIn(token, all_output)
        self.assertNotIn(password, all_output)
        github = next(item for item in result.findings if item.secret_type == "GitHub token")
        self.assertTrue(github.masked_preview.startswith("ghp_abcd"))
        self.assertEqual(github.confidence, Confidence.HIGH)
        self.assertEqual(github.review_state.value, "Needs review")

    def test_preview_reveals_only_ends_of_long_values_and_hides_key_blocks(self) -> None:
        password = "VeryLongDatabasePassword789"
        bearer = "BearerTokenValue123456789"
        key_block = "-----BEGIN PRIVATE KEY-----\nMIIabcdef012345\n-----END PRIVATE KEY-----"
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "credentials.env"
            path.write_text(
                f"DATABASE_PASSWORD={password}\nAuthorization: Bearer {bearer}\n"
                f"postgres://operator:{password}@example.local/store\n{key_block}\n",
                encoding="utf-8",
            )
            logs: list[str] = []
            result = SecretScanner().scan(
                ScanOptions(paths=(path,)), on_log=logs.append
            )

        serialized = json.dumps([finding.to_dict() for finding in result.findings])
        for secret in (password, bearer, key_block):
            self.assertNotIn(secret, serialized + "\n" + "\n".join(logs))
        self.assertTrue(any(finding.masked_preview.startswith("Very") for finding in result.findings))
        self.assertTrue(any(finding.masked_preview.endswith("789") for finding in result.findings))
        self.assertTrue(any(finding.masked_preview.startswith("Bear") for finding in result.findings))
        self.assertTrue(any(finding.masked_preview == "[REDACTED]" for finding in result.findings if finding.secret_type == "Private key"))

    def test_short_assignment_and_context_free_entropy_show_safe_prefixes(self) -> None:
        short_value = "ab12CD345"
        entropy_value = base64.urlsafe_b64encode(hashlib.sha256(b"synthetic standalone credential").digest()).decode().rstrip("=")
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "review.txt"
            path.write_text(
                f"PASSWORD={short_value}\n{entropy_value}\nPASSWORD=abc\n",
                encoding="utf-8",
            )
            summary = SecretScanner().scan(ScanOptions(paths=(path,)))

        password = next(
            finding for finding in summary.findings
            if finding.secret_type == "Password" and finding.line_number == 1
        )
        entropy = next(
            finding for finding in summary.findings if finding.detector == "high-entropy"
        )
        self.assertEqual(password.masked_preview, "ab*******")
        self.assertTrue(entropy.masked_preview.startswith(entropy_value[:4]))
        self.assertTrue(any(finding.masked_preview == "[REDACTED]" for finding in summary.findings if finding.line_number == 3))
        exported = json.dumps([finding.to_dict() for finding in summary.findings])
        self.assertNotIn(short_value, exported)
        self.assertNotIn(entropy_value, exported)

    def test_own_redaction_markers_are_not_reported_as_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "masked.env"
            path.write_text(
                "PASSWORD=REDACTED_BY_SECRETSWEEP\n"
                'TOKEN="[REDACTED_BY_SECRETSWEEP]"\n',
                encoding="utf-8",
            )
            summary = SecretScanner().scan(ScanOptions(paths=(path,), workers=1))
        self.assertEqual(summary.findings, [])

    def test_low_confidence_entropy_avoids_hashes_and_short_identifiers(self) -> None:
        checksum = hashlib.sha256(b"public build artifact").hexdigest()
        encoded_checksum = base64.urlsafe_b64encode(
            hashlib.sha256(b"another build artifact").digest()
        ).decode().rstrip("=")
        standalone = base64.urlsafe_b64encode(hashlib.sha256(b"standalone random value").digest()).decode().rstrip("=")
        short_identifier = "Qx7mP3vN8bL5cR2dY9wK"
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "metadata.txt"
            path.write_text(
                f"checksum={checksum}\nchecksum = {encoded_checksum}\n{short_identifier}\n{standalone}\n",
                encoding="utf-8",
            )
            summary = SecretScanner().scan(ScanOptions(paths=(path,), workers=1))

        low_lines = [finding.line_number for finding in summary.findings if finding.confidence == Confidence.LOW]
        self.assertEqual(low_lines, [4])

    def test_keyword_context_does_not_match_secretary(self) -> None:
        value = base64.urlsafe_b64encode(hashlib.sha256(b"another public artifact").digest()).decode().rstrip("=")
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "metadata.txt"
            path.write_text(f"secretary={value}\n", encoding="utf-8")
            summary = SecretScanner().scan(ScanOptions(paths=(path,), workers=1))

        self.assertFalse(any(finding.confidence == Confidence.MEDIUM for finding in summary.findings))

    def test_generic_entropy_does_not_mask_hash_assignment_name(self) -> None:
        checksum = hashlib.sha256(b"public fixture").hexdigest()
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "settings.env"
            path.write_text(
                f"PASSWORD_HASH={checksum}\n"
                f"PASSWORD_HASH = {checksum}\n"
                f'PASSWORD_HASH = "{checksum}"\n'
                f"secret_digest: {checksum}\n"
                "PASSWORD=ActualCredential12345\n",
                encoding="utf-8",
            )
            findings = SecretScanner().scan(ScanOptions(paths=(path,), workers=1)).findings

        self.assertEqual([finding.line_number for finding in findings], [5])

    def test_compound_credential_keys_keep_short_value_spans(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "settings.env"
            path.write_text(
                "DATABASE_PASSWORD=SecretPass123\nAPI_TOKEN=abcDefghijk12345\n",
                encoding="utf-8",
            )
            findings = SecretScanner().scan(ScanOptions(paths=(path,), workers=1)).findings

        self.assertEqual([item.detector for item in findings], ["credential-assignment"] * 2)
        self.assertEqual([item.approximate_location for item in findings], [
            "line 1, columns 19-31", "line 2, columns 11-26",
        ])

    def test_database_url_placeholder_is_not_high_confidence(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "connections.txt"
            path.write_text(
                "postgres://user:password@db.example\n"
                "postgres://user:MyActualPassword123@db.example\n",
                encoding="utf-8",
            )
            summary = SecretScanner().scan(
                ScanOptions(paths=(path,), minimum_confidence=Confidence.HIGH, workers=1)
            )

        self.assertEqual(len(summary.findings), 1)
        self.assertEqual(summary.findings[0].secret_type, "Database connection password")
        self.assertEqual(summary.findings[0].line_number, 2)

    def test_high_confidence_requires_more_than_identifier_or_bearer_prose(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "examples.txt"
            path.write_text(
                "AKIAIOSFODNN7EXAMPLE\n"
                "Bearer\nUnrelatedText12345678\n"
                "Bearer StandaloneValue12345678\n"
                "Authorization: Bearer ActualTokenValue12345678\n",
                encoding="utf-8",
            )
            scanner = SecretScanner()
            all_findings = scanner.scan(ScanOptions(paths=(path,), workers=1)).findings
            high_findings = scanner.scan(ScanOptions(
                paths=(path,), minimum_confidence=Confidence.HIGH, workers=1,
            )).findings

        self.assertTrue(any(item.secret_type == "AWS access key ID" for item in all_findings))
        self.assertEqual([(item.secret_type, item.line_number) for item in high_findings], [
            ("Bearer token", 5),
        ])

    def test_many_findings_keep_crlf_line_and_column_locations(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "many.env"
            path.write_bytes(b"\r\n".join(
                f"PASSWORD=UniqueValue123{index:03}".encode("ascii") for index in range(80)
            ) + b"\r\n")
            findings = SecretScanner().scan(ScanOptions(paths=(path,), workers=1)).findings

        self.assertEqual(len(findings), 80)
        self.assertEqual(
            [(item.line_number, item.approximate_location) for item in findings],
            [(index, f"line {index}, columns 10-26") for index in range(1, 81)],
        )

    def test_mismatched_private_key_markers_are_not_high_or_maskable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "keys.txt"
            path.write_text(
                "-----BEGIN RSA PRIVATE KEY-----\nYWJjZGVm\n-----END EC PRIVATE KEY-----\n"
                "-----BEGIN PRIVATE KEY-----\nYWJjZGVm\n-----END PRIVATE KEY-----\n",
                encoding="utf-8",
            )
            findings = SecretScanner().scan(ScanOptions(paths=(path,), workers=1)).findings

        key_findings = [item for item in findings if item.secret_type == "Private key"]
        self.assertEqual(len(key_findings), 2)
        self.assertEqual((key_findings[0].confidence, key_findings[0].remediable), (Confidence.MEDIUM, False))
        self.assertEqual((key_findings[1].confidence, key_findings[1].remediable), (Confidence.HIGH, True))

    def test_broad_match_does_not_hide_separate_high_confidence_tokens(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "tokens.txt"
            path.write_text(
                "SECRET=ghp_abcdefghijklmnopqrstuvwxyz0123456789="
                "AIzaABCDEFGHIJKLMNOPQRSTUVWXYZ012345678\n",
                encoding="utf-8",
            )
            findings = SecretScanner().scan(ScanOptions(paths=(path,), workers=1)).findings

        self.assertEqual([item.secret_type for item in findings], ["GitHub token", "Google API key"])
        self.assertLess(findings[0].end_offset, findings[1].start_offset)

    def test_google_key_rule_does_not_match_prefix_of_longer_candidate(self) -> None:
        exact = "AIza" + "A" * 35
        longer = exact + "-" + "B" * 5
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "tokens.txt"
            path.write_text(f"{exact}\n{longer}\n", encoding="utf-8")
            findings = SecretScanner().scan(ScanOptions(paths=(path,), workers=1)).findings

        google_keys = [item for item in findings if item.secret_type == "Google API key"]
        self.assertEqual([item.line_number for item in google_keys], [1])

    def test_same_secret_is_fingerprinted_consistently_within_one_scan(self) -> None:
        token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "one.txt").write_text(token, encoding="utf-8")
            (root / "two.txt").write_text(token, encoding="utf-8")
            result = SecretScanner().scan(ScanOptions(paths=(root,)))

        github_findings = [item for item in result.findings if item.secret_type == "GitHub token"]
        self.assertEqual(len(github_findings), 2)
        self.assertEqual(github_findings[0].fingerprint, github_findings[1].fingerprint)
        self.assertEqual(github_findings[0].matching_file_count, 2)
        self.assertEqual(github_findings[1].to_dict()["matching_file_count"], 2)

    def test_reused_scanner_rotates_fingerprint_key_between_scans(self) -> None:
        token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "sample.env"
            path.write_text(token, encoding="utf-8")
            scanner = SecretScanner()
            first = scanner.scan(ScanOptions(paths=(path,)))
            second = scanner.scan(ScanOptions(paths=(path,)))

        first_fingerprint = next(item.fingerprint for item in first.findings if item.secret_type == "GitHub token")
        second_fingerprint = next(item.fingerprint for item in second.findings if item.secret_type == "GitHub token")
        self.assertNotEqual(first_fingerprint, second_fingerprint)

    def test_file_refresh_keeps_scan_fingerprint_key_without_affecting_other_findings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first = root / "first.env"
            second = root / "second.env"
            first.write_text("PASSWORD=FirstSecretValue123\n", encoding="utf-8")
            second.write_text("PASSWORD=SecondSecretValue456\n", encoding="utf-8")
            scanner = SecretScanner()
            original = scanner.scan(ScanOptions(paths=(root,), workers=1))
            second_finding = next(finding for finding in original.findings if finding.file_path == str(second))
            refreshed = scanner.scan(
                ScanOptions(paths=(second,), workers=1), reuse_fingerprint_key=True
            )
            self.assertEqual(refreshed.findings[0].fingerprint, second_finding.fingerprint)
            self.assertEqual(refreshed.findings[0]._file_signature, second_finding._file_signature)
            after_full_scan = scanner.scan(ScanOptions(paths=(second,), workers=1))
            self.assertNotEqual(after_full_scan.findings[0].fingerprint, second_finding.fingerprint)

    def test_default_exclusions_and_include_patterns_are_applied(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "node_modules").mkdir()
            (root / "node_modules" / "hidden.txt").write_text("token=hidden", encoding="utf-8")
            (root / "visible.env").write_text("token=visible", encoding="utf-8")
            result = SecretScanner().scan(
                ScanOptions(paths=(root,), include=("*.env",))
            )

        self.assertEqual(result.files_discovered, 1)
        self.assertTrue(all("node_modules" not in item.file_path for item in result.findings))

    def test_binary_and_oversized_files_are_skipped_without_aborting(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "binary.bin").write_bytes(b"\x00\x01\x02")
            late_nul = b"ordinary text " * 800 + b"\x00" + b" PASSWORD=HiddenSecretValue123\n"
            (root / "late-nul.txt").write_bytes(late_nul)
            (root / "large.txt").write_text("x" * 40, encoding="utf-8")
            (root / "small.txt").write_text("no credentials here", encoding="utf-8")
            result = SecretScanner().scan(
                ScanOptions(paths=(root,), max_file_size=20)
            )

        self.assertEqual(result.files_scanned, 1)
        self.assertEqual(result.files_skipped, 3)
        self.assertEqual(result.errors, 0)

    def test_confidence_threshold_filters_low_confidence_results(self) -> None:
        candidate = "Qx7mP3vN8bL5cR2dY9wK"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "sample.txt").write_text(candidate, encoding="utf-8")
            result = SecretScanner().scan(
                ScanOptions(paths=(root,), minimum_confidence=Confidence.MEDIUM)
            )

        self.assertFalse(any(item.detector == "high-entropy" for item in result.findings))

    def test_worker_count_accepts_headroom_and_rejects_other_negative_values(self) -> None:
        self.assertEqual(ScanOptions(paths=(Path("."),)).workers, 0)
        self.assertEqual(ScanOptions(paths=(Path("."),), workers=-1).workers, -1)
        self.assertEqual(resolve_worker_count(-1, available=32), 25)
        self.assertEqual(resolve_worker_count(-1, available=1), 1)
        self.assertEqual(resolve_worker_count(0, available=32), 8)
        with self.assertRaisesRegex(ValueError, "workers"):
            ScanOptions(paths=(Path("."),), workers=-2)
        with self.assertRaisesRegex(ValueError, "read_workers"):
            ScanOptions(paths=(Path("."),), read_workers=-1)

    def test_large_size_limit_keeps_read_ahead_sequential(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "example.env"
            path.write_text("PASSWORD=SecretValue123\n", encoding="utf-8")
            with patch("secretsweep.scanner.ThreadPoolExecutor", side_effect=AssertionError("unbounded reads")):
                result = SecretScanner().scan(
                    ScanOptions(paths=(path,), max_file_size=64 * 1024 * 1024, read_workers=8, workers=1)
                )
        self.assertEqual(result.files_scanned, 1)

    def test_parallel_and_sequential_workers_produce_equivalent_findings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "a.env").write_text(
                "DATABASE_PASSWORD=SecretPass123\n",
                encoding="utf-8",
            )
            (root / "b.env").write_text(
                "GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123456789\n",
                encoding="utf-8",
            )
            sequential = SecretScanner().scan(ScanOptions(paths=(root,), workers=1))
            parallel_logs: list[str] = []
            parallel = SecretScanner().scan(
                ScanOptions(paths=(root,), workers=2),
                on_log=parallel_logs.append,
            )

        def public_findings(summary):
            return [
                (
                    Path(finding.file_path).name,
                    finding.line_number,
                    finding.secret_type,
                    finding.confidence,
                    finding.masked_preview,
                )
                for finding in summary.findings
            ]

        self.assertEqual(public_findings(parallel), public_findings(sequential))
        self.assertEqual(parallel.files_scanned, sequential.files_scanned)
        self.assertTrue(any("2 worker processes" in message for message in parallel_logs))
        self.assertFalse(any("retrying locally" in message for message in parallel_logs))

    def test_read_workers_overlap_reads_and_preserve_finding_order(self) -> None:
        second_started = threading.Event()
        first_saw_second = []
        original_open = SecretScanner._open_regular_file

        def observed_open(path):
            if path.name == "one.env":
                first_saw_second.append(second_started.wait(0.5))
            elif path.name == "two.env":
                second_started.set()
            return original_open(path)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "one.env").write_text("PASSWORD=FirstSecretValue123\n", encoding="utf-8")
            (root / "two.env").write_text("PASSWORD=SecondSecretValue456\n", encoding="utf-8")
            with patch.object(SecretScanner, "_open_regular_file", side_effect=observed_open):
                summary = SecretScanner().scan(
                    ScanOptions(paths=(root,), workers=1, read_workers=2)
                )

        self.assertEqual(first_saw_second, [True])
        self.assertEqual(
            [Path(finding.file_path).name for finding in summary.findings],
            ["one.env", "two.env"],
        )

    def test_cancel_does_not_wait_for_a_stalled_read(self) -> None:
        submitted = threading.Event()
        control = ScanControl()
        results = []

        class StalledReads:
            def __init__(self, **kwargs):
                self.count = 0

            def submit(self, *args):
                self.count += 1
                if self.count == 2:
                    submitted.set()
                return Future()

            def shutdown(self, *, wait, cancel_futures):
                self.waited = wait

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "one.env").write_text("PASSWORD=FirstSecretValue123\n", encoding="utf-8")
            (root / "two.env").write_text("PASSWORD=SecondSecretValue456\n", encoding="utf-8")
            with patch("secretsweep.scanner.ThreadPoolExecutor", StalledReads):
                worker = threading.Thread(
                    target=lambda: results.append(
                        SecretScanner().scan(
                            ScanOptions(paths=(root,), workers=1, read_workers=2), control=control
                        )
                    ),
                )
                worker.start()
                try:
                    self.assertTrue(submitted.wait(2))
                    control.cancel()
                    worker.join(1)
                    self.assertFalse(worker.is_alive(), "cancel waited for a stalled file read")
                finally:
                    control.cancel()
                    worker.join(3)

        self.assertEqual(len(results), 1)
        self.assertTrue(results[0].cancelled)
        self.assertEqual(results[0].findings, [])

    def test_cancel_drops_queued_results(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for index in range(8):
                (root / f"{index}.env").write_text(
                    "DATABASE_PASSWORD=ExamplePassword123\n", encoding="utf-8"
                )
            control = ScanControl()

            def on_progress(progress):
                if progress.files_discovered == 3:
                    control.cancel()

            summary = SecretScanner().scan(
                ScanOptions(paths=(root,), workers=2), control=control, on_progress=on_progress
            )

        self.assertTrue(summary.cancelled)
        self.assertEqual(summary.files_scanned, 0)
        self.assertEqual(summary.findings, [])

    def test_cancel_interrupts_waiting_for_a_worker(self) -> None:
        queued = threading.Event()
        control = ScanControl()
        results = []

        class StalledPool:
            def __init__(self, **kwargs):
                self.submitted = 0

            def submit(self, *args):
                self.submitted += 1
                if self.submitted >= 4:
                    queued.set()
                return Future()

            def shutdown(self, *, wait, cancel_futures):
                self.waited = wait

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for index in range(6):
                (root / f"{index}.env").write_text("PASSWORD=SecretValue123\n", encoding="utf-8")
            with patch("secretsweep.scanner.ProcessPoolExecutor", StalledPool):
                worker = threading.Thread(
                    target=lambda: results.append(
                        SecretScanner().scan(
                            ScanOptions(paths=(root,), workers=2, read_workers=1), control=control
                        )
                    ),
                    daemon=True,
                )
                worker.start()
                self.assertTrue(queued.wait(3), "scanner did not queue enough work")
                control.cancel()
                worker.join(2)

        self.assertFalse(worker.is_alive(), "cancel waited for a stalled worker")
        self.assertEqual(len(results), 1)
        self.assertTrue(results[0].cancelled)
        self.assertEqual(results[0].findings, [])

    def test_cancel_during_target_review_never_starts_analysis(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "secret.env"
            path.write_text("PASSWORD=SecretValue123\n", encoding="utf-8")
            control = ScanControl()
            messages: list[str] = []

            def on_log(message: str) -> None:
                messages.append(message)
                if message.startswith("Reviewing filesystem"):
                    control.cancel()

            result = SecretScanner().scan(
                ScanOptions(paths=(Path(temporary),)), control=control, on_log=on_log
            )

        self.assertTrue(result.cancelled)
        self.assertEqual(result.files_discovered, 0)
        self.assertEqual(result.findings, [])
        self.assertFalse(any(message.startswith("Found ") for message in messages))

    def test_cancel_while_reporting_one_file_stops_more_findings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "many.env"
            path.write_text(
                "PASSWORD=FirstSecretValue123\nTOKEN=SecondSecretValue456\n",
                encoding="utf-8",
            )
            control = ScanControl()
            result = SecretScanner().scan(
                ScanOptions(paths=(path,), workers=1),
                control=control,
                on_finding=lambda _: control.cancel(),
            )

        self.assertTrue(result.cancelled)
        self.assertEqual(len(result.findings), 1)


if __name__ == "__main__":
    unittest.main()
