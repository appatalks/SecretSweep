from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from secretsweep.cli import main, parse_worker_count


class CliTests(unittest.TestCase):
    def test_json_scan_is_machine_readable_and_masked(self) -> None:
        secret = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "sample.env"
            path.write_text(f"GITHUB_TOKEN={secret}\n", encoding="utf-8")
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                status = main(["scan", str(path), "--format", "json", "--quiet"])

        report = json.loads(stdout.getvalue())
        output = stdout.getvalue() + stderr.getvalue()
        self.assertEqual(status, 0)
        self.assertEqual(len(report["findings"]), 1)
        self.assertNotIn(secret, output)
        self.assertIn("ghp_abcd", report["findings"][0]["masked_preview"])

    def test_scan_with_unreadable_target_returns_operational_error(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
                status = main(["scan", str(Path(temporary) / "missing"), "--format", "json", "--quiet"])

        self.assertEqual(status, 2)
        self.assertEqual(json.loads(output.getvalue())["summary"]["errors"], 1)

    def test_mask_command_defaults_to_dry_run_and_apply_requires_confirm(self) -> None:
        secret = "SuperSecretPassword123"
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / ".env"
            path.write_text(f"DATABASE_PASSWORD={secret}\n", encoding="utf-8")
            stderr = io.StringIO()
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                status = main(["mask", str(path), "--finding", "F000001", "--quiet"])
            self.assertEqual(status, 0)
            self.assertIn(secret, path.read_text(encoding="utf-8"))

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                status = main(
                    [
                        "mask",
                        str(path),
                        "--finding",
                        "F000001",
                        "--apply",
                        "--confirm",
                        "--quiet",
                    ]
                )
            self.assertEqual(status, 0)
            self.assertNotIn(secret, path.read_text(encoding="utf-8"))
            self.assertFalse(Path(f"{path}.secretsweep.bak").exists())
            self.assertIn("No backup will be created", stdout.getvalue())

    def test_backup_flag_creates_original_copy_only_on_apply(self) -> None:
        secret = "SyntheticCredential12345"
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "sample.env"
            original = f"PASSWORD={secret}\n"
            path.write_text(original, encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(
                    main(["mask", str(path), "--finding", "F000001", "--backup", "--quiet"]), 0
                )
            self.assertFalse(Path(f"{path}.secretsweep.bak").exists())
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(
                    main([
                        "mask", str(path), "--finding", "F000001", "--apply", "--confirm",
                        "--backup", "--quiet",
                    ]), 0
                )
            self.assertEqual(Path(f"{path}.secretsweep.bak").read_text(encoding="utf-8"), original)
            self.assertIn("Backup:", stdout.getvalue())
            self.assertNotIn(secret, stdout.getvalue())

    def test_export_refuses_to_overwrite_existing_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            scanned = root / "empty.txt"
            export = root / "report.json"
            scanned.write_text("clean", encoding="utf-8")
            export.write_text("keep", encoding="utf-8")
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                status = main(
                    [
                        "scan",
                        str(scanned),
                        "--format",
                        "json",
                        "--output",
                        str(export),
                        "--quiet",
                    ]
                )
            self.assertEqual(export.read_text(encoding="utf-8"), "keep")

        self.assertEqual(status, 2)

    def test_workers_option_is_forwarded_and_rejects_negative_values(self) -> None:
        self.assertEqual(parse_worker_count("headroom"), -1)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "one.txt").write_text("clean one", encoding="utf-8")
            (root / "two.txt").write_text("clean two", encoding="utf-8")
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                status = main(
                    [
                        "scan",
                        str(root),
                        "--workers",
                        "1",
                        "--read-workers",
                        "2",
                        "--format",
                        "json",
                        "--quiet",
                    ]
                )
            report = json.loads(stdout.getvalue())

        self.assertEqual(status, 0)
        self.assertEqual(report["summary"]["files_scanned"], 2)
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as error:
                main(["scan", ".", "--workers", "-1", "--quiet"])
        self.assertEqual(error.exception.code, 2)
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as error:
                main(["scan", ".", "--read-workers", "-1", "--quiet"])
        self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
