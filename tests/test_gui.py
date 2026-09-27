from __future__ import annotations

import base64
import gc
import hashlib
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PySide6.QtCore import QCoreApplication, QEvent, QProcess, Qt
    from PySide6.QtCore import QSettings
    from PySide6.QtNetwork import QNetworkReply
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QApplication, QDialog, QHeaderView, QMessageBox, QPlainTextEdit
except ImportError:
    QApplication = None

if QApplication is not None:
    from secretsweep.gui import SecretSweepWindow
    from secretsweep.models import ScanSummary
else:
    SecretSweepWindow = None


@unittest.skipIf(QApplication is None, "PySide6 is an optional GUI dependency")
class GuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.application = QApplication.instance() or QApplication([])
        cls.settings_dir = tempfile.TemporaryDirectory()
        cls.settings_path = str(Path(cls.settings_dir.name) / "settings.ini")
        cls.settings_patch = patch(
            "secretsweep.gui.QSettings",
            side_effect=lambda *_args: QSettings(cls.settings_path, QSettings.Format.IniFormat),
        )
        cls.settings_patch.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.settings_patch.stop()
        cls.settings_dir.cleanup()

    def setUp(self) -> None:
        settings = QSettings(self.settings_path, QSettings.Format.IniFormat)
        settings.clear()
        settings.sync()

    def tearDown(self) -> None:
        for window in self.application.topLevelWidgets():
            if isinstance(window, SecretSweepWindow):
                if window._worker is not None and window._worker.isRunning():
                    window._worker.control.cancel()
                    self.assertTrue(window._worker.wait(5000))
                window.close()
                window.deleteLater()
        self.application.processEvents()
        gc.collect()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.application.processEvents()

    def test_settings_tab_persists_only_scan_options(self) -> None:
        window = SecretSweepWindow()
        self.assertEqual([window.tabs.tabText(index) for index in range(4)], [
            "Scan", "Summary Review", "Settings", "About",
        ])
        self.assertEqual(window.about_version.text(), "Version 0.0.2")
        window.tabs.setCurrentIndex(2)
        window.path_input.setText("/temporary/private-target")
        window.recursive_check.setChecked(False)
        window.defaults_check.setChecked(False)
        window.follow_links_check.setChecked(True)
        window.include_input.setText("*.env, *.txt")
        window.exclude_input.setText("*.bak")
        window.max_size_spin.setValue(17)
        window.minimum_confidence.setCurrentIndex(2)
        window.worker_choice.setCurrentIndex(window.worker_choice.findData(4))
        window.read_choice.setCurrentIndex(window.read_choice.findData(2))
        window.close()

        restored = SecretSweepWindow()
        self.assertEqual(restored.path_input.text(), "")
        self.assertFalse(restored.recursive_check.isChecked())
        self.assertFalse(restored.defaults_check.isChecked())
        self.assertTrue(restored.follow_links_check.isChecked())
        self.assertEqual(restored.include_input.text(), "*.env, *.txt")
        self.assertEqual(restored.exclude_input.text(), "*.bak")
        self.assertEqual(restored.max_size_spin.value(), 17)
        self.assertEqual(restored.minimum_confidence.currentIndex(), 2)
        self.assertEqual(restored.worker_choice.currentData(), 4)
        self.assertEqual(restored.read_choice.currentData(), 2)
        restored.close()

    def test_confidence_filter_explains_pattern_evidence(self) -> None:
        window = SecretSweepWindow()
        self.assertIn("not credential validity", window.minimum_confidence.toolTip())
        self.assertIn("pattern", window.detail_confidence.toolTip().casefold())
        window.close()

    def test_about_update_requires_confirmed_published_release(self) -> None:
        window = SecretSweepWindow()
        window.show()
        reply = Mock()
        reply.error.return_value = QNetworkReply.NetworkError.NoError
        reply.attribute.return_value = 200
        reply.readAll.return_value = b'{"tag_name":"v0.0.3"}'
        window._update_reply = reply
        with patch("secretsweep.gui.QMessageBox.question", return_value=QMessageBox.StandardButton.No) as confirm:
            with patch.object(window, "_install_update") as install:
                window._release_checked(reply)
        confirm.assert_called_once()
        install.assert_not_called()
        self.assertEqual(window.update_status.text(), "Version 0.0.3 is available.")
        self.assertTrue(window.update_button.isEnabled())

        reply.attribute.return_value = 404
        window._update_reply = reply
        window._release_checked(reply)
        self.assertIn("No published release", window.update_status.text())
        window.close()

    def test_about_installer_uses_current_python_and_requires_restart(self) -> None:
        window = SecretSweepWindow()
        window.show()
        process = Mock()
        process.state.return_value = QProcess.ProcessState.Running
        window._update_process = process
        window._install_update("v0.0.3")
        process.setProgram.assert_called_once_with(sys.executable)
        self.assertEqual(process.setArguments.call_args.args[0][0:4], ["-m", "pip", "install", "--upgrade"])
        process.start.assert_called_once_with()
        self.assertFalse(window.start_button.isEnabled())
        with patch("secretsweep.gui.QMessageBox.information") as alert:
            self.assertFalse(window.close())
        alert.assert_called_once()

        process.state.return_value = QProcess.ProcessState.NotRunning
        window._update_finished(0, QProcess.ExitStatus.NormalExit)
        self.assertIn("Restart SecretSweep", window.update_status.text())
        self.assertTrue(window.update_button.isEnabled())
        self.assertTrue(window.start_button.isEnabled())
        window.close()

    def test_summary_review_tab_tracks_scan_and_details_stay_inline(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            low_value = base64.urlsafe_b64encode(
                hashlib.sha256(b"synthetic summary candidate").digest()
            ).decode().rstrip("=")
            (root / "low.txt").write_text(low_value, encoding="utf-8")
            (root / "medium.env").write_text("PASSWORD=SecretPass123\n", encoding="utf-8")
            (root / "high.env").write_text(
                "GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123456789\n", encoding="utf-8"
            )
            window = SecretSweepWindow()
            window.path_input.setText(str(root))
            window.worker_choice.setCurrentIndex(window.worker_choice.findData(1))
            window._start_scan()
            worker = window._worker
            self.assertIsNotNone(worker)
            self.assertTrue(worker.wait(5000))
            self.application.processEvents()

            self.assertEqual(window.summary_state.text(), "Complete")
            for key, expected in (("files", 3), ("hits", 3), ("high", 1), ("medium", 1), ("low", 1)):
                self.assertEqual(window.summary_stats[key].text().split(": ")[1], str(expected))
            self.assertTrue(window.summary_stats["time"].text().endswith(" s"))
            window.findings_table.selectRow(0)
            self.application.processEvents()
            self.assertIsNotNone(window._selected)
            self.assertFalse(window.details_scroll.isHidden())
            self.assertIs(window.tabs.currentWidget(), window.tabs.widget(0))
            window.tabs.setCurrentWidget(window.summary_panel)
            self.assertEqual(window.summary_stats["hits"].text(), "Total hits: 3")
            window.close()

    def test_worker_setting_is_passed_into_scan_options(self) -> None:
        window = SecretSweepWindow()
        window.path_input.setText(tempfile.gettempdir())

        self.assertEqual(window.worker_choice.currentText(), "Auto (up to 8)")
        self.assertEqual(window._options().workers, 0)
        window.worker_choice.setCurrentIndex(window.worker_choice.findData(-1))
        self.assertEqual(window._options().workers, -1)
        window.worker_choice.setCurrentIndex(window.worker_choice.findData(1))
        self.assertEqual(window._options().workers, 1)
        window.worker_choice.setCurrentIndex(window.worker_choice.findData(16))
        self.assertEqual(window._options().workers, 16)
        self.assertEqual(window._options().read_workers, 0)
        window.read_choice.setCurrentIndex(window.read_choice.findData(1))
        self.assertEqual(window._options().read_workers, 1)

        window.close()

    def test_findings_headers_can_be_resized_after_scan_and_sort(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "sample.env"
            path.write_text("PASSWORD=ExampleCredential123456\n", encoding="utf-8")
            window = SecretSweepWindow()
            window.path_input.setText(str(path))
            window._start_scan()
            worker = window._worker
            self.assertIsNotNone(worker)
            self.assertTrue(worker.wait(5000))
            self.application.processEvents()

            header = window.findings_table.horizontalHeader()
            self.assertEqual(window.findings_table.rowCount(), 1)
            for column in range(5):
                self.assertEqual(header.sectionResizeMode(column), QHeaderView.ResizeMode.Interactive)
            for column, width in enumerate((80, 145, 330, 190, 85)):
                header.resizeSection(column, width)
            window.sort_choice.setCurrentText("Confidence: high first")
            self.application.processEvents()
            self.assertEqual([header.sectionSize(column) for column in range(5)], [80, 145, 330, 190, 85])
            window.close()

    def test_cancel_does_not_block_the_gui_thread(self) -> None:
        started = threading.Event()

        def scan_until_cancel(scanner, options, control=None, **callbacks):
            started.set()
            while control.checkpoint():
                threading.Event().wait(0.01)
            return ScanSummary(cancelled=True)

        with patch("secretsweep.gui.SecretScanner.scan", scan_until_cancel):
            window = SecretSweepWindow()
            window.path_input.setText(tempfile.gettempdir())
            window._start_scan()
            worker = window._worker
            self.assertTrue(started.wait(2))
            window._cancel_scan()
            self.assertEqual(window.status_label.text(), "Cancelling…")
            self.assertTrue(worker.wait(2000))
            self.application.processEvents()
            self.assertIn("Cancelled", window.status_label.text())
            window.close()

    def test_background_gui_scan_can_use_multiple_processes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "one.env").write_text("DATABASE_PASSWORD=FirstPass123\n", encoding="utf-8")
            (root / "two.env").write_text("DATABASE_PASSWORD=SecondPass456\n", encoding="utf-8")
            window = SecretSweepWindow()
            window.path_input.setText(str(root))
            window.worker_choice.setCurrentIndex(window.worker_choice.findData(2))

            window._start_scan()
            worker = window._worker
            self.assertIsNotNone(worker)
            self.assertTrue(worker.wait(10000), "parallel GUI scan did not finish")
            self.application.processEvents()

            self.assertEqual(len(window._findings), 2)
            self.assertTrue(
                any("2 worker processes" in line for line in window.scan_log.toPlainText().splitlines())
            )
            window.close()

    def test_confidence_sort_orders_files_and_preserves_selection(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            low_value = base64.urlsafe_b64encode(
                hashlib.sha256(b"synthetic low-confidence candidate").digest()
            ).decode().rstrip("=")
            (root / "a-low.txt").write_text(f"{low_value}\n", encoding="utf-8")
            (root / "b-medium.env").write_text(
                "DATABASE_PASSWORD=SecretPass123\n", encoding="utf-8"
            )
            (root / "c-high.env").write_text(
                "GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123456789\n", encoding="utf-8"
            )
            window = SecretSweepWindow()
            window.path_input.setText(str(root))
            window.worker_choice.setCurrentIndex(window.worker_choice.findData(1))
            window._start_scan()
            worker = window._worker
            self.assertIsNotNone(worker)
            self.assertTrue(worker.wait(5000), "confidence scan did not finish")
            self.application.processEvents()

            self.assertEqual(window.findings_table.rowCount(), 3)
            window.findings_table.selectRow(0)
            self.application.processEvents()
            selected = window._selected

            window.sort_choice.setCurrentText("Confidence: high first")
            self.application.processEvents()
            self.assertEqual(
                [window.findings_table.item(row, 1).text() for row in range(3)],
                ["High", "Medium", "Low"],
            )
            self.assertIs(window._selected, selected)
            window.sort_choice.setCurrentText("Confidence: low first")
            self.application.processEvents()
            self.assertEqual(
                [window.findings_table.item(row, 1).text() for row in range(3)],
                ["Low", "Medium", "High"],
            )
            self.assertIs(window._selected, selected)
            window.close()

    def test_background_scan_reviews_findings_without_secret_logs(self) -> None:
        secret = "SuperSecretPassword123"
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / ".env"
            path.write_text(f"DATABASE_PASSWORD={secret}\n", encoding="utf-8")
            window = SecretSweepWindow()
            window.path_input.setText(str(path))

            window._start_scan()
            worker = window._worker
            self.assertIsNotNone(worker)
            self.assertTrue(worker.wait(5000), "background scan did not finish")
            self.application.processEvents()

            self.assertEqual(len(window._findings), 1)
            self.assertEqual(window.findings_table.rowCount(), 1)
            self.assertNotIn(secret, window.scan_log.toPlainText())
            self.assertEqual(window.status_label.text().split(":", 1)[0], "Complete")

            window.findings_table.selectRow(0)
            self.application.processEvents()
            self.assertTrue(window.detail_preview.text().startswith("Su"))
            self.assertTrue(window.detail_preview.text().endswith("23"))
            self.assertNotIn(secret, window.detail_preview.text())
            window.review_state.setCurrentText("False positive")
            self.application.processEvents()
            self.assertEqual(window._findings[0].review_state.value, "False positive")

            window.close()
            self.application.processEvents()

    def test_reveal_requires_confirmation_and_does_not_change_reports(self) -> None:
        secret = "ExampleCredential123456"
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "sample.env"
            path.write_text(f"PASSWORD={secret}\n", encoding="utf-8")
            window = SecretSweepWindow()
            window.path_input.setText(str(path))
            window._start_scan()
            worker = window._worker
            self.assertIsNotNone(worker)
            self.assertTrue(worker.wait(5000))
            self.application.processEvents()
            window.findings_table.selectRow(0)
            self.application.processEvents()
            finding = window._selected
            revealed_views = []

            def inspect_dialog(dialog):
                value_view = dialog.findChild(QPlainTextEdit)
                self.assertEqual(value_view.toPlainText(), secret)
                revealed_views.append(value_view)
                return 0

            with patch("secretsweep.gui.QMessageBox.question", return_value=QMessageBox.StandardButton.No):
                with patch("secretsweep.gui.read_verified_value") as read_value:
                    window._reveal_value()
                    read_value.assert_not_called()

            with patch("secretsweep.gui.QMessageBox.question", return_value=QMessageBox.StandardButton.Yes):
                with patch.object(QDialog, "exec", inspect_dialog):
                    window._reveal_value()

            self.assertEqual(len(revealed_views), 1)
            self.assertEqual(revealed_views[0].toPlainText(), "")
            self.assertNotIn(secret, window.detail_preview.text())
            self.assertNotIn(secret, window.scan_log.toPlainText())
            self.assertNotIn(secret, str(finding.to_dict()))
            self.assertEqual(path.read_text(encoding="utf-8"), f"PASSWORD={secret}\n")
            window.close()

    def test_reveal_refuses_changed_file_without_showing_dialog(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "sample.env"
            path.write_text("PASSWORD=ExampleCredential123456\n", encoding="utf-8")
            window = SecretSweepWindow()
            window.path_input.setText(str(path))
            window._start_scan()
            worker = window._worker
            self.assertIsNotNone(worker)
            self.assertTrue(worker.wait(5000))
            self.application.processEvents()
            window.findings_table.selectRow(0)
            self.application.processEvents()
            path.write_text("PASSWORD=ChangedCredential123456\n", encoding="utf-8")
            with (
                patch("secretsweep.gui.QMessageBox.question", return_value=QMessageBox.StandardButton.Yes),
                patch("secretsweep.gui.QMessageBox.warning") as warning,
                patch.object(QDialog, "exec") as dialog_exec,
            ):
                window._reveal_value()
                warning.assert_called_once()
                dialog_exec.assert_not_called()
            window.close()

    def test_review_defaults_to_unmasked_and_toggle_masks_until_rescan(self) -> None:
        first = "ExampleCredential123456"
        second = "AnotherCredential456789"
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "two.env"
            path.write_text(f"PASSWORD={first}\nTOKEN={second}\n", encoding="utf-8")
            window = SecretSweepWindow()
            window.path_input.setText(str(path))
            window._start_scan()
            worker = window._worker
            self.assertIsNotNone(worker)
            self.assertTrue(worker.wait(5000))
            self.application.processEvents()
            window.findings_table.selectRow(0)
            self.application.processEvents()

            self.assertFalse(window.mask_review_check.isChecked())
            self.assertEqual(window.unmasked_value.toPlainText(), first)
            window.mask_review_check.setChecked(True)
            self.assertEqual(window.unmasked_value.toPlainText(), "")
            window.hit_selector.setCurrentIndex(1)
            self.assertEqual(window.unmasked_value.toPlainText(), "")
            window.mask_review_check.setChecked(False)
            self.assertEqual(window.unmasked_value.toPlainText(), second)
            self.assertNotIn(first, window.detail_preview.text())
            self.assertNotIn(second, window.scan_log.toPlainText())
            self.assertNotIn(first, str([finding.to_dict() for finding in window._findings]))

            report_path = Path(temporary) / "masked-report.json"
            with patch("secretsweep.gui.QFileDialog.getSaveFileName", return_value=(str(report_path), "")):
                window._export_findings()
            report = report_path.read_text(encoding="utf-8")
            self.assertNotIn(first, report)
            self.assertNotIn(second, report)

            window._start_scan()
            self.assertFalse(window.mask_review_check.isChecked())
            self.assertEqual(window.unmasked_value.toPlainText(), "")
            next_worker = window._worker
            self.assertIsNotNone(next_worker)
            self.assertTrue(next_worker.wait(5000))
            self.application.processEvents()
            window.findings_table.selectRow(0)
            self.application.processEvents()
            self.assertEqual(window.unmasked_value.toPlainText(), first)
            window.close()
            self.assertEqual(window.unmasked_value.toPlainText(), "")

    def test_default_unmasked_review_refuses_stale_findings_and_hides_value(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "sample.env"
            path.write_text("PASSWORD=ExampleCredential123456\n", encoding="utf-8")
            window = SecretSweepWindow()
            window.path_input.setText(str(path))
            window._start_scan()
            worker = window._worker
            self.assertIsNotNone(worker)
            self.assertTrue(worker.wait(5000))
            self.application.processEvents()
            window.findings_table.selectRow(0)
            self.application.processEvents()
            self.assertEqual(window.unmasked_value.toPlainText(), "ExampleCredential123456")
            path.write_text("PASSWORD=ChangedCredential123456\n", encoding="utf-8")
            with patch("secretsweep.gui.QMessageBox.warning") as warning:
                window._select_hit(0)
                warning.assert_called_once()
            self.assertTrue(window.mask_review_check.isChecked())
            self.assertEqual(window.unmasked_value.toPlainText(), "")
            window.close()

    def test_long_findings_table_and_details_remain_scrollable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for index in range(60):
                (root / f"{index:03d}.env").write_text(
                    f"PASSWORD=BenchmarkOnlyValue{index:03d}\n", encoding="utf-8"
                )
            window = SecretSweepWindow()
            window.resize(1024, 690)
            window.show()
            window.path_input.setText(str(root))
            window.worker_choice.setCurrentIndex(window.worker_choice.findData(1))
            window._start_scan()
            worker = window._worker
            self.assertIsNotNone(worker)
            self.assertTrue(worker.wait(5000))
            self.application.processEvents()

            self.assertEqual(window.findings_table.rowCount(), 60)
            self.assertGreater(window.findings_table.verticalScrollBar().maximum(), 0)
            window.findings_table.selectRow(0)
            self.application.processEvents()
            self.assertIs(window.details_scroll.widget(), window.details_content)
            self.assertTrue(window.details_scroll.isVisible())
            window.details_scroll.setFixedHeight(160)
            self.application.processEvents()
            self.assertGreater(window.details_scroll.verticalScrollBar().maximum(), 0)
            window.close()

    def test_findings_are_grouped_by_file_with_individual_hits_selectable(self) -> None:
        secrets = ("SecretPass123", "abcDefghijk12345")
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / ".env"
            path.write_text(
                f"DATABASE_PASSWORD={secrets[0]}\nAPI_TOKEN={secrets[1]}\n",
                encoding="utf-8",
            )
            window = SecretSweepWindow()
            window.path_input.setText(str(path))

            window._start_scan()
            worker = window._worker
            self.assertIsNotNone(worker)
            self.assertTrue(worker.wait(5000), "background scan did not finish")
            self.application.processEvents()

            self.assertEqual(len(window._findings), 2)
            self.assertEqual(window.findings_table.rowCount(), 1)
            headers = [
                window.findings_table.horizontalHeaderItem(index).text()
                for index in range(window.findings_table.columnCount())
            ]
            hit_column = headers.index("Hits")
            self.assertEqual(window.findings_table.item(0, hit_column).text(), "2")
            window.findings_table.selectRow(0)
            self.application.processEvents()
            self.assertEqual(window.hit_selector.count(), 2)
            window.hit_selector.setCurrentIndex(1)
            self.application.processEvents()
            self.assertIs(window._selected, window._findings[1])
            self.assertNotIn(secrets[0], window.scan_log.toPlainText())
            self.assertNotIn(secrets[1], window.scan_log.toPlainText())
            self.assertEqual(window.open_terminal_button.text(), "Open path in terminal")
            selected_finding = window._selected
            findings_before = list(window._findings)
            rows_before = window.findings_table.rowCount()
            summary_before = {key: label.text() for key, label in window.summary_stats.items()}
            window.include_hit_check.setChecked(True)
            checked_before = set(window._checked_hit_ids)
            self.assertIs(window.tabs.currentWidget(), window.tabs.widget(0))
            with (
                patch(
                    "secretsweep.gui.shutil.which",
                    side_effect=lambda name: "/usr/bin/x-terminal-emulator"
                    if name == "x-terminal-emulator"
                    else None,
                ),
                patch("secretsweep.gui.subprocess.Popen") as popen,
            ):
                window._open_path_in_terminal()
            self.assertEqual(popen.call_args.args[0], ["/usr/bin/x-terminal-emulator"])
            self.assertEqual(popen.call_args.kwargs["cwd"], str(path.parent))
            self.assertFalse(any(secret in str(popen.call_args) for secret in secrets))
            self.assertEqual(window._findings, findings_before)
            self.assertEqual(window.findings_table.rowCount(), rows_before)
            self.assertIs(window._selected, selected_finding)
            self.assertEqual(window._checked_hit_ids, checked_before)
            self.assertEqual(
                {key: label.text() for key, label in window.summary_stats.items()}, summary_before
            )
            self.assertIs(window.tabs.currentWidget(), window.tabs.widget(0))

            window.close()
            self.application.processEvents()

    def test_checkbox_selection_survives_sort_and_filter(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "alpha.env").write_text("PASSWORD=FirstValue123456\n", encoding="utf-8")
            (root / "beta.env").write_text("TOKEN=SecondValue789123\n", encoding="utf-8")
            window = SecretSweepWindow()
            window.show()
            window.path_input.setText(str(root))
            window.worker_choice.setCurrentIndex(window.worker_choice.findData(1))
            window._start_scan()
            worker = window._worker
            self.assertIsNotNone(worker)
            self.assertTrue(worker.wait(5000))
            self.application.processEvents()

            table = window.findings_table
            self.assertEqual(table.horizontalHeaderItem(0).text(), "Select")
            checkbox_rect = table.visualItemRect(table.item(0, 0))
            QTest.mouseClick(table.viewport(), Qt.MouseButton.LeftButton, pos=checkbox_rect.center())
            self.assertEqual(table.item(0, 0).checkState(), Qt.CheckState.Checked)
            selected_key = window._row_group_keys[0]
            self.assertTrue(all(
                hit.finding_id in window._checked_hit_ids for hit in window._file_groups[selected_key]
            ))

            window.sort_choice.setCurrentText("Confidence: high first")
            window.search_input.setText("beta.env")
            self.assertTrue(all(
                hit.finding_id in window._checked_hit_ids for hit in window._file_groups[selected_key]
            ))
            window.search_input.clear()
            window._check_visible_files()
            self.assertEqual(len(window._checked_hit_ids), 2)
            self.assertTrue(window.mask_selected_button.isEnabled())
            window.close()

    def test_space_toggles_highlighted_file_without_changing_other_rows(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "alpha.env").write_text(
                "PASSWORD=FirstValue123456\nTOKEN=SecondValue789123\n", encoding="utf-8"
            )
            (root / "beta.env").write_text("PASSWORD=ThirdValue456789\n", encoding="utf-8")
            window = SecretSweepWindow()
            window.show()
            window.path_input.setText(str(root))
            window.worker_choice.setCurrentIndex(window.worker_choice.findData(1))
            window._start_scan()
            worker = window._worker
            self.assertIsNotNone(worker)
            self.assertTrue(worker.wait(5000))
            self.application.processEvents()

            table = window.findings_table
            self.assertEqual(table.rowCount(), 2)
            multi_hit_row = next(
                row for row, file_key in enumerate(window._row_group_keys)
                if len(window._file_groups[file_key]) == 2
            )
            other_row = 1 - multi_hit_row
            table.setCurrentCell(multi_hit_row, 2)
            table.setFocus()
            self.application.processEvents()
            window.include_hit_check.setChecked(True)
            self.assertEqual(table.item(multi_hit_row, 0).checkState(), Qt.CheckState.PartiallyChecked)
            QTest.keyClick(table, Qt.Key.Key_Space)
            self.assertEqual(table.item(multi_hit_row, 0).checkState(), Qt.CheckState.Checked)
            self.assertEqual(len(window._checked_hit_ids), 2)
            QTest.keyClick(table, Qt.Key.Key_Space)
            self.assertEqual(table.item(multi_hit_row, 0).checkState(), Qt.CheckState.Unchecked)
            self.assertEqual(len(window._checked_hit_ids), 0)

            table.setCurrentCell(other_row, 0)
            QTest.keyClick(table, Qt.Key.Key_Space)
            self.assertEqual(table.item(other_row, 0).checkState(), Qt.CheckState.Checked)
            self.assertEqual(table.item(multi_hit_row, 0).checkState(), Qt.CheckState.Unchecked)
            self.assertEqual(table.currentRow(), other_row)
            self.assertEqual(len(window._checked_hit_ids), 1)

            window.search_input.setFocus()
            QTest.keyClick(window.search_input, Qt.Key.Key_Space)
            self.assertEqual(len(window._checked_hit_ids), 1)
            window.close()

    def test_checked_files_bulk_preview_cancel_and_confirm(self) -> None:
        secrets = ("FirstSecret123", "SecondSecret456", "ThirdSecret789")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first = root / "one.env"
            second = root / "two.env"
            first.write_text(f"PASSWORD={secrets[0]}\nTOKEN={secrets[1]}\n", encoding="utf-8")
            second.write_text(f"PASSWORD={secrets[2]}\n", encoding="utf-8")
            window = SecretSweepWindow()
            window.path_input.setText(str(root))
            window.worker_choice.setCurrentIndex(window.worker_choice.findData(1))
            window._start_scan()
            worker = window._worker
            self.assertIsNotNone(worker)
            self.assertTrue(worker.wait(5000))
            self.application.processEvents()
            window._check_visible_files()
            self.assertEqual(window.findings_table.rowCount(), 2)
            approved = False

            def inspect_preview(dialog):
                self.assertIn("3 findings in 2 files", dialog.text())
                self.assertIn("No backups will be created", dialog.informativeText())
                for secret in secrets:
                    self.assertNotIn(secret, dialog.detailedText())
                    self.assertNotIn(secret, dialog.informativeText())
                self.assertEqual(dialog.detailedText().count("Before (masked):"), 3)
                self.assertIn("REDACTED_BY_SECRETSWEEP", dialog.informativeText())
                if approved:
                    next(button for button in dialog.buttons() if button.text() == "Confirm mask").click()
                return 0

            with patch.object(QMessageBox, "exec", inspect_preview):
                window._mask_selected()
            self.assertIn(secrets[0], first.read_text())
            self.assertFalse(Path(f"{first}.secretsweep.bak").exists())

            approved = True
            with (
                patch.object(QMessageBox, "exec", inspect_preview),
                patch("secretsweep.gui.QMessageBox.question", return_value=QMessageBox.StandardButton.Yes) as confirm,
                patch("secretsweep.gui.QMessageBox.information"),
            ):
                window._mask_selected()
                confirm.assert_called_once()
            refresh_worker = window._worker
            self.assertIsNotNone(refresh_worker)
            self.assertTrue(refresh_worker.wait(5000))
            self.application.processEvents()
            self.assertEqual(len(window._checked_hit_ids), 0)
            self.assertIn("updated 2 edited file", window.status_label.text().lower())
            self.assertEqual(window.findings_table.rowCount(), 0)
            for secret in secrets:
                self.assertNotIn(secret, first.read_text() + second.read_text())
            self.assertFalse(Path(f"{first}.secretsweep.bak").exists())
            self.assertFalse(Path(f"{second}.secretsweep.bak").exists())
            self.assertNotIn(secrets[0], window.scan_log.toPlainText())
            window.close()

    def test_bulk_selection_refuses_changed_file_before_writing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first = root / "one.env"
            second = root / "two.env"
            first.write_text("PASSWORD=FirstSecret123\n", encoding="utf-8")
            second.write_text("PASSWORD=SecondSecret456\n", encoding="utf-8")
            window = SecretSweepWindow()
            window.path_input.setText(str(root))
            window.worker_choice.setCurrentIndex(window.worker_choice.findData(1))
            window._start_scan()
            worker = window._worker
            self.assertIsNotNone(worker)
            self.assertTrue(worker.wait(5000))
            self.application.processEvents()
            window._check_visible_files()
            second.write_text("PASSWORD=ChangedSecret456\n", encoding="utf-8")
            with (
                patch("secretsweep.gui.QMessageBox.warning") as warning,
                patch.object(QMessageBox, "exec") as dialog_exec,
            ):
                window._mask_selected()
                warning.assert_called_once()
                dialog_exec.assert_not_called()
            self.assertIn("FirstSecret123", first.read_text())
            self.assertFalse(Path(f"{first}.secretsweep.bak").exists())
            window.close()

    def test_masking_status_and_bulk_refusal_explain_unsupported_format(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            supported = root / "one.env"
            unsupported = root / "two.unknown"
            for path in (supported, unsupported):
                path.write_text("PASSWORD=SyntheticCredential12345\n", encoding="utf-8")
            window = SecretSweepWindow()
            window.path_input.setText(str(root))
            window._start_scan()
            worker = window._worker
            self.assertIsNotNone(worker)
            self.assertTrue(worker.wait(5000))
            self.application.processEvents()
            unsupported_key = next(
                key for key, group in window._file_groups.items()
                if group[0].file_path == str(unsupported)
            )
            window.findings_table.selectRow(window._visible_row_by_key[unsupported_key])
            self.application.processEvents()
            self.assertIn("format", window.detail_mask_status.text())
            self.assertFalse(window.remediate_button.isEnabled())

            window._check_visible_files()
            with patch("secretsweep.gui.QMessageBox.warning") as warning, patch.object(QMessageBox, "exec") as preview:
                window._mask_selected()
                self.assertIn("1 of 2", warning.call_args.args[2])
                preview.assert_not_called()
            self.assertIn("SyntheticCredential12345", unsupported.read_text(encoding="utf-8"))
            self.assertIn("SyntheticCredential12345", supported.read_text(encoding="utf-8"))
            window.close()

    def test_bulk_preview_warns_about_selected_hits_hidden_by_filter(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "settings.env"
            path.write_text(
                "PASSWORD=FirstSyntheticValue123\n"
                "Authorization: Bearer SecondSyntheticValue456\n",
                encoding="utf-8",
            )
            window = SecretSweepWindow()
            window.path_input.setText(str(path))
            window._start_scan()
            worker = window._worker
            self.assertIsNotNone(worker)
            self.assertTrue(worker.wait(5000))
            self.application.processEvents()
            window.confidence_filter.setCurrentText("High")
            window._check_visible_files()

            def inspect_preview(dialog):
                self.assertIn("1 selected finding hidden by current filters", dialog.informativeText())
                self.assertIn("2 findings in 1 files", dialog.text())
                return 0

            with patch.object(QMessageBox, "exec", inspect_preview):
                window._mask_selected()
            self.assertIn("FirstSyntheticValue123", path.read_text(encoding="utf-8"))
            window.close()

    def test_one_hit_can_be_checked_without_masking_others_in_same_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "two.env"
            original = "PASSWORD=FirstSecret123\nTOKEN=SecondSecret456\n"
            path.write_text(original, encoding="utf-8")
            window = SecretSweepWindow()
            window.path_input.setText(str(path))
            window._start_scan()
            worker = window._worker
            self.assertIsNotNone(worker)
            self.assertTrue(worker.wait(5000))
            self.application.processEvents()
            window.findings_table.selectRow(0)
            self.application.processEvents()
            window.include_hit_check.setChecked(True)
            self.assertEqual(window.findings_table.item(0, 0).checkState(), Qt.CheckState.PartiallyChecked)
            self.assertEqual(len(window._checked_hit_ids), 1)

            def approve(dialog):
                self.assertIn("1 findings in 1 files", dialog.text())
                next(button for button in dialog.buttons() if button.text() == "Confirm mask").click()
                return 0

            with patch.object(QMessageBox, "exec", approve), patch("secretsweep.gui.QMessageBox.information"):
                window._mask_selected()
            refresh_worker = window._worker
            self.assertIsNotNone(refresh_worker)
            self.assertTrue(refresh_worker.wait(5000))
            self.application.processEvents()
            updated = path.read_text(encoding="utf-8")
            self.assertNotIn("FirstSecret123", updated)
            self.assertIn("SecondSecret456", updated)
            self.assertEqual([finding.secret_type for finding in window._findings], ["Credential"])
            self.assertEqual(window.findings_table.item(0, 4).text(), "1")
            self.assertFalse(Path(f"{path}.secretsweep.bak").exists())
            window.close()

    def test_single_mask_refreshes_file_and_allows_next_hit_without_full_rescan(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            changed = root / "changed.env"
            untouched = root / "untouched.env"
            changed.write_text("PASSWORD=FirstSecret123\nTOKEN=SecondSecret456\n", encoding="utf-8")
            untouched.write_text("PASSWORD=OtherSecret789\n", encoding="utf-8")
            window = SecretSweepWindow()
            window.path_input.setText(str(root))
            window.worker_choice.setCurrentIndex(window.worker_choice.findData(1))
            window._start_scan()
            worker = window._worker
            self.assertIsNotNone(worker)
            self.assertTrue(worker.wait(5000))
            self.application.processEvents()
            original_untouched = next(hit for hit in window._findings if hit.file_path == str(untouched))
            window.findings_table.selectRow(window._visible_row_by_key[window._file_key(window._findings[0])])
            self.application.processEvents()

            def approve(dialog):
                next(button for button in dialog.buttons() if button.text() == "Confirm mask").click()
                return 0

            with patch.object(QMessageBox, "exec", approve), patch("secretsweep.gui.QMessageBox.information"):
                window._preview_mask()
            refresh_worker = window._worker
            self.assertIsNotNone(refresh_worker)
            self.assertTrue(refresh_worker.wait(5000))
            self.application.processEvents()
            self.assertIn("updated 1 edited file", window.status_label.text().lower())
            self.assertIs(next(hit for hit in window._findings if hit.file_path == str(untouched)), original_untouched)
            remaining = [hit for hit in window._findings if hit.file_path == str(changed)]
            self.assertEqual(len(remaining), 1)
            self.assertIn("SecondSecret456", changed.read_text())
            window.findings_table.selectRow(window._visible_row_by_key[window._file_key(remaining[0])])
            self.application.processEvents()
            self.assertIs(window._selected, remaining[0])
            self.assertEqual(window.unmasked_value.toPlainText(), "SecondSecret456")
            with patch.object(QMessageBox, "exec", approve), patch("secretsweep.gui.QMessageBox.information"):
                window._preview_mask()
            next_refresh = window._worker
            self.assertIsNotNone(next_refresh)
            self.assertTrue(next_refresh.wait(5000))
            self.application.processEvents()
            self.assertNotIn("SecondSecret456", changed.read_text())
            self.assertEqual(len(window._findings), 1)
            self.assertIs(window._findings[0], original_untouched)
            window.close()

    def test_failed_edited_file_refresh_removes_stale_findings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "vanishing.env"
            path.write_text("PASSWORD=FirstSecret123\n", encoding="utf-8")
            window = SecretSweepWindow()
            window.path_input.setText(str(path))
            window._start_scan()
            worker = window._worker
            self.assertIsNotNone(worker)
            self.assertTrue(worker.wait(5000))
            self.application.processEvents()
            self.assertEqual(len(window._findings), 1)

            path.unlink()
            window._refresh_edited_files({str(path)})
            refresh_worker = window._worker
            self.assertIsNotNone(refresh_worker)
            self.assertTrue(refresh_worker.wait(5000))
            self.application.processEvents()
            self.assertEqual(window._findings, [])
            self.assertEqual(window.findings_table.rowCount(), 0)
            self.assertIn("could not be rechecked", window.scan_log.toPlainText())
            window.close()


if __name__ == "__main__":
    unittest.main()
