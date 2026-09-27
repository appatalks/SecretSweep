from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import sys
import subprocess
from datetime import datetime
from time import monotonic

from . import __version__
from .models import Confidence, Finding, ReviewState, ScanOptions, ScanProgress, ScanSummary
from .updates import RELEASE_API, install_arguments, newer_release
from .remediation import (
    RemediationError,
    apply_bulk_remediation,
    apply_remediation,
    masking_unavailable_reason,
    preview_bulk_remediation,
    preview_remediation,
    read_verified_value,
)
from .scanner import ScanControl, SecretScanner


try:
    from PySide6.QtCore import Qt, QProcess, QSettings, QThread, QTimer, QUrl, Signal
    from PySide6.QtGui import QColor, QFont, QKeySequence, QShortcut
    from PySide6.QtNetwork import QNetworkAccessManager, QNetworkReply, QNetworkRequest
    from PySide6.QtWidgets import (
        QApplication,
        QCheckBox,
        QComboBox,
        QDialog,
        QDialogButtonBox,
        QFileDialog,
        QFrame,
        QGridLayout,
        QHBoxLayout,
        QHeaderView,
        QLabel,
        QLineEdit,
        QMainWindow,
        QMessageBox,
        QPlainTextEdit,
        QProgressBar,
        QPushButton,
        QScrollArea,
        QSpinBox,
        QSplitter,
        QTableWidget,
        QTableWidgetItem,
        QTabWidget,
        QVBoxLayout,
        QWidget,
    )
except ImportError as error:
    raise SystemExit(
        "The SecretSweep desktop interface requires PySide6. "
        "Install it with: python -m pip install -e '.[gui]'"
    ) from error


APP_STYLE = """
QWidget {
    color: #1b2927;
    font-family: 'Noto Sans', 'DejaVu Sans', sans-serif;
    font-size: 13px;
}
QMainWindow, QWidget#appRoot {
    background: #eef2f0;
}
QFrame#surface, QWidget#surface {
    background: #ffffff;
    border: 1px solid #d6dfdb;
    border-radius: 7px;
}
QLabel#eyebrow {
    color: #55716a;
    font-size: 10px;
    font-weight: 700;
}
QLabel#pageTitle {
    color: #152421;
    font-size: 25px;
    font-weight: 800;
}
QLabel#sectionTitle {
    color: #21322e;
    font-size: 14px;
    font-weight: 700;
}
QLabel#muted {
    color: #62756f;
}
QLineEdit, QComboBox, QSpinBox {
    min-height: 34px;
    padding: 0 10px;
    color: #172522;
    background: #fbfcfb;
    border: 1px solid #c9d5d0;
    border-radius: 4px;
    selection-background-color: #bce6d5;
}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus {
    border: 1px solid #16845f;
}
QPushButton {
    min-height: 34px;
    padding: 0 13px;
    background: #e7eeeb;
    border: 1px solid #cbd7d2;
    border-radius: 4px;
    font-weight: 650;
}
QPushButton:hover {
    background: #dce8e2;
}
QPushButton:disabled {
    color: #87958f;
    background: #edf0ef;
    border-color: #d9e0dd;
}
QPushButton#primary {
    color: #ffffff;
    background: #147651;
    border-color: #147651;
}
QPushButton#primary:hover {
    background: #0d6342;
}
QPushButton#danger {
    color: #a83232;
    background: #fff8f6;
    border-color: #e6c8c2;
}
QPushButton#danger:hover {
    background: #fcebe7;
}
QCheckBox {
    spacing: 7px;
    color: #344943;
}
QCheckBox::indicator {
    width: 16px;
    height: 16px;
}
QProgressBar {
    max-height: 8px;
    text-align: center;
    background: #dce5e1;
    border: 0;
    border-radius: 4px;
}
QProgressBar::chunk {
    background: #19805b;
    border-radius: 4px;
}
QTableWidget {
    background: #ffffff;
    alternate-background-color: #f6f9f7;
    border: 0;
    gridline-color: #edf1ef;
    selection-background-color: #e0f0e9;
    selection-color: #163c2c;
}
QHeaderView::section {
    padding: 8px 12px;
    color: #63736e;
    background: #f7f9f8;
    border: 0;
    border-bottom: 1px solid #dce4e0;
    border-right: 2px solid #b3c4bc;
    font-size: 10px;
    font-weight: 750;
}
QHeaderView::section:hover {
    background: #eaf1ed;
}
QPlainTextEdit#scanLog {
    color: #c1ddd0;
    background: #172a27;
    border: 1px solid #253d38;
    border-radius: 5px;
    selection-background-color: #2e6251;
    font-family: 'DejaVu Sans Mono', monospace;
    font-size: 11px;
}
QLabel#confidenceHigh {
    color: #a22e2e;
    background: #fcebea;
    padding: 4px 8px;
    border-radius: 3px;
    font-weight: 750;
}
QLabel#confidenceMedium {
    color: #8a5a0c;
    background: #fff2d9;
    padding: 4px 8px;
    border-radius: 3px;
    font-weight: 750;
}
QLabel#confidenceLow {
    color: #295e7d;
    background: #e4f1f7;
    padding: 4px 8px;
    border-radius: 3px;
    font-weight: 750;
}
QLabel#previewValue {
    color: #17654a;
    background: #eef7f2;
    border: 1px solid #d7e9df;
    border-radius: 4px;
    padding: 9px;
    font-family: 'DejaVu Sans Mono', monospace;
}
QSplitter::handle {
    background: #dce4e0;
}
"""


class FindingsTable(QTableWidget):
    def keyPressEvent(self, event) -> None:
        if event.key() == Qt.Key.Key_Space and event.modifiers() == Qt.KeyboardModifier.NoModifier:
            item = self.item(self.currentRow(), 0)
            if item is not None:
                item.setCheckState(
                    Qt.CheckState.Unchecked
                    if item.checkState() == Qt.CheckState.Checked else Qt.CheckState.Checked
                )
            event.accept()
            return
        super().keyPressEvent(event)


class ScanWorker(QThread):
    log_message = Signal(str)
    findings_batch = Signal(object)
    progress_changed = Signal(object)
    scan_done = Signal(object)
    scan_failed = Signal(str)

    def __init__(
        self, options: ScanOptions, scanner: SecretScanner | None = None, *,
        reuse_fingerprint_key: bool = False,
    ) -> None:
        super().__init__()
        self.options = options
        self.control = ScanControl()
        self.scanner = scanner if scanner is not None else SecretScanner()
        self.reuse_fingerprint_key = reuse_fingerprint_key

    def run(self) -> None:
        pending_findings: list[Finding] = []
        last_update = monotonic()
        last_log = monotonic()

        def flush_findings() -> None:
            if pending_findings:
                self.findings_batch.emit(pending_findings.copy())
                pending_findings.clear()

        def on_finding(finding: Finding) -> None:
            pending_findings.append(finding)
            if len(pending_findings) >= 64:
                flush_findings()

        def on_progress(progress: ScanProgress) -> None:
            nonlocal last_update
            now = monotonic()
            if now - last_update >= 0.1:
                flush_findings()
                self.progress_changed.emit(progress)
                last_update = now

        def on_log(message: str) -> None:
            nonlocal last_log
            now = monotonic()
            repetitive = message.startswith(("Found ", "Skipped ", "Could not "))
            if not repetitive or now - last_log >= 0.5:
                self.log_message.emit(message)
                last_log = now

        try:
            summary = self.scanner.scan(
                self.options,
                control=self.control,
                on_log=on_log,
                on_finding=on_finding,
                on_progress=on_progress,
                reuse_fingerprint_key=self.reuse_fingerprint_key,
            )
            flush_findings()
            self.scan_done.emit(summary)
        except Exception as error:
            flush_findings()
            self.scan_failed.emit(type(error).__name__)


class SecretSweepWindow(QMainWindow):
    def __init__(self, settings: QSettings | None = None) -> None:
        super().__init__()
        self._settings = settings if settings is not None else QSettings("SecretSweep", "SecretSweep")
        self.setWindowTitle("SecretSweep")
        self.resize(1480, 940)
        self.setMinimumSize(980, 690)
        self._worker: ScanWorker | None = None
        self._scanner: SecretScanner | None = None
        self._active_scan_options: ScanOptions | None = None
        self._refresh_paths: set[str] = set()
        self._findings: list[Finding] = []
        self._file_groups: dict[str, list[Finding]] = {}
        self._summary: ScanSummary | None = None
        self._selected: Finding | None = None
        self._selected_group_key: str | None = None
        self._row_group_keys: list[str] = []
        self._visible_row_by_key: dict[str, int] = {}
        self._checked_hit_ids: set[str] = set()
        self._check_pressed_state: Qt.CheckState | None = None
        self._updating_review = False
        self._close_when_done = False
        self._scan_started_at: float | None = None
        self._scan_elapsed = 0.0
        self._latest_progress: ScanProgress | None = None
        self._update_network = QNetworkAccessManager(self)
        self._update_reply: QNetworkReply | None = None
        self._update_process = QProcess(self)
        self._update_tag: str | None = None
        self._update_process.readyReadStandardOutput.connect(self._discard_update_output)
        self._update_process.readyReadStandardError.connect(self._discard_update_output)
        self._update_process.errorOccurred.connect(self._update_error)
        self._update_process.finished.connect(self._update_finished)
        self._build_ui()
        self._sort_refresh = QTimer(self)
        self._sort_refresh.setSingleShot(True)
        self._sort_refresh.timeout.connect(self._refresh_table)
        self._summary_timer = QTimer(self)
        self._summary_timer.timeout.connect(self._update_summary_review)
        self._save_timer = QTimer(self)
        self._save_timer.setSingleShot(True)
        self._save_timer.timeout.connect(self._save_settings)
        self._load_settings()
        self._connect_signals()
        self._set_idle_state()

    def _build_ui(self) -> None:
        root = QWidget(objectName="appRoot")
        layout = QVBoxLayout(root)
        layout.setContentsMargins(22, 18, 22, 18)
        layout.setSpacing(12)

        layout.addWidget(self._build_header())
        self.tabs = QTabWidget()
        scan_tab = QWidget()
        scan_layout = QVBoxLayout(scan_tab)
        scan_layout.setContentsMargins(0, 12, 0, 0)
        scan_layout.setSpacing(12)
        scan_layout.addWidget(self._build_scan_target())
        scan_layout.addWidget(self._build_scan_actions())
        scan_layout.addWidget(self._build_filter_bar())

        findings_panel = self._build_findings_panel()
        self.details_panel = self._build_details_panel()
        result_splitter = QSplitter(Qt.Orientation.Horizontal)
        result_splitter.addWidget(findings_panel)
        result_splitter.addWidget(self.details_panel)
        result_splitter.setStretchFactor(0, 7)
        result_splitter.setStretchFactor(1, 3)
        result_splitter.setSizes([980, 380])

        log_panel = self._build_log_panel()
        vertical_splitter = QSplitter(Qt.Orientation.Vertical)
        vertical_splitter.addWidget(result_splitter)
        vertical_splitter.addWidget(log_panel)
        vertical_splitter.setChildrenCollapsible(False)
        vertical_splitter.setStretchFactor(0, 7)
        vertical_splitter.setStretchFactor(1, 2)
        vertical_splitter.setSizes([640, 190])
        scan_layout.addWidget(vertical_splitter, stretch=1)

        self.tabs.addTab(scan_tab, "Scan")
        self.summary_panel = self._build_summary_panel()
        self.tabs.addTab(self.summary_panel, "Summary Review")
        settings_tab = QWidget()
        settings_layout = QVBoxLayout(settings_tab)
        settings_layout.setContentsMargins(0, 12, 0, 0)
        settings_layout.addWidget(self._build_settings_panel())
        settings_layout.addStretch(1)
        self.tabs.addTab(settings_tab, "Settings")
        self.tabs.addTab(self._build_about_panel(), "About")
        layout.addWidget(self.tabs, stretch=1)

        self.setCentralWidget(root)
        self._scan_shortcut = QShortcut(QKeySequence("Ctrl+Return"), self)
        self._scan_shortcut.activated.connect(self._start_scan)

    def _build_about_panel(self) -> QWidget:
        panel = QWidget()
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(18, 24, 18, 18)
        layout.setSpacing(12)
        title = QLabel("About SecretSweep", objectName="pageTitle")
        layout.addWidget(title)
        self.about_version = QLabel(f"Version {__version__}")
        layout.addWidget(self.about_version)
        description = QLabel("Local secret inventory with read-only scanning and confirmed masking.")
        description.setWordWrap(True)
        layout.addWidget(description)
        layout.addSpacing(12)
        self.update_button = QPushButton("Check for updates")
        layout.addWidget(self.update_button, alignment=Qt.AlignmentFlag.AlignLeft)
        self.update_status = QLabel("Release channel: appatalks/SecretSweep on GitHub")
        self.update_status.setObjectName("muted")
        self.update_status.setWordWrap(True)
        layout.addWidget(self.update_status)
        layout.addStretch(1)
        return panel

    def _check_for_updates(self) -> None:
        if self._update_reply is not None or self._update_process.state() != QProcess.ProcessState.NotRunning:
            return
        if self._worker is not None and self._worker.isRunning():
            self.update_status.setText("Finish the scan before checking for updates.")
            return
        self.update_button.setEnabled(False)
        self.update_status.setText("Checking published releases...")
        request = QNetworkRequest(QUrl(RELEASE_API))
        request.setRawHeader(b"Accept", b"application/vnd.github+json")
        request.setRawHeader(b"User-Agent", b"SecretSweep")
        request.setTransferTimeout(10000)
        reply = self._update_network.get(request)
        self._update_reply = reply
        reply.finished.connect(lambda: self._release_checked(reply))

    def _release_checked(self, reply: QNetworkReply) -> None:
        if reply is not self._update_reply:
            return
        self._update_reply = None
        status = reply.attribute(QNetworkRequest.Attribute.HttpStatusCodeAttribute)
        error = reply.error()
        payload = bytes(reply.readAll())
        reply.deleteLater()
        self.update_button.setEnabled(True)
        if status == 404:
            self.update_status.setText("No published release is available yet.")
            return
        if error != QNetworkReply.NetworkError.NoError:
            self.update_status.setText("Could not check releases. Try again when online.")
            return
        try:
            tag = newer_release(payload, __version__)
        except (ValueError, UnicodeDecodeError):
            self.update_status.setText("Could not verify the published release.")
            return
        if tag is None:
            self.update_status.setText(f"Version {__version__} is up to date.")
            return
        self.update_status.setText(f"Version {tag[1:]} is available.")
        if self._worker is not None and self._worker.isRunning():
            self.update_status.setText("Finish the scan before installing an update.")
            return
        answer = QMessageBox.question(
            self,
            "Install SecretSweep update?",
            f"Install version {tag[1:]} from the published appatalks/SecretSweep release?\n\n"
            "This updates the current Python environment, not this source checkout. "
            "Restart SecretSweep when installation finishes.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer == QMessageBox.StandardButton.Yes:
            self._install_update(tag)

    def _install_update(self, tag: str) -> None:
        self._update_tag = tag
        self.update_button.setEnabled(False)
        self.update_status.setText(f"Installing version {tag[1:]}... Keep this window open.")
        self._update_process.setProgram(sys.executable)
        self._update_process.setArguments(install_arguments(tag))
        self._update_process.start()
        self._set_idle_state()

    def _discard_update_output(self) -> None:
        self._update_process.readAllStandardOutput()
        self._update_process.readAllStandardError()

    def _update_error(self, error: QProcess.ProcessError) -> None:
        if error == QProcess.ProcessError.FailedToStart:
            self._update_tag = None
            self.update_button.setEnabled(True)
            self.update_status.setText("Could not start pip in this Python environment.")
            self._set_idle_state()

    def _update_finished(self, exit_code: int, exit_status: QProcess.ExitStatus) -> None:
        tag = self._update_tag
        self._update_tag = None
        self.update_button.setEnabled(True)
        if tag is not None and exit_code == 0 and exit_status == QProcess.ExitStatus.NormalExit:
            self.update_status.setText(f"Version {tag[1:]} installed. Restart SecretSweep to use it.")
        elif tag is not None:
            self.update_status.setText("Update did not complete. Check the Python environment before retrying.")
        self._set_idle_state()

    def _build_header(self) -> QWidget:
        header = QWidget()
        row = QHBoxLayout(header)
        row.setContentsMargins(0, 0, 0, 4)
        brand = QLabel("SS")
        brand.setAlignment(Qt.AlignmentFlag.AlignCenter)
        brand.setFixedSize(38, 38)
        brand.setStyleSheet(
            "color:#ffffff;background:#147651;border-radius:7px;font-size:14px;font-weight:800;"
        )
        title_block = QVBoxLayout()
        title_block.setSpacing(1)
        title = QLabel("SecretSweep", objectName="pageTitle")
        eyebrow = QLabel("SECRET INVENTORY  /  READ-ONLY BY DEFAULT", objectName="eyebrow")
        title_block.addWidget(title)
        title_block.addWidget(eyebrow)
        row.addWidget(brand)
        row.addSpacing(10)
        row.addLayout(title_block)
        row.addStretch(1)
        self.finding_count = QLabel("0 files · 0 hits")
        self.finding_count.setObjectName("muted")
        row.addWidget(self.finding_count, alignment=Qt.AlignmentFlag.AlignVCenter)
        self.export_button = QPushButton("Export JSON")
        self.export_button.setToolTip("Export a masked JSON inventory without overwriting an existing file.")
        row.addWidget(self.export_button)
        return header

    def _build_scan_target(self) -> QWidget:
        panel = QFrame(objectName="surface")
        grid = QGridLayout(panel)
        grid.setContentsMargins(14, 12, 14, 12)
        grid.setHorizontalSpacing(9)
        grid.setVerticalSpacing(9)

        path_label = QLabel("Scan target")
        path_label.setObjectName("eyebrow")
        self.path_input = QLineEdit()
        self.path_input.setPlaceholderText("Choose a file, directory, removable disk, or mounted share")
        self.path_input.setClearButtonEnabled(True)
        self.path_input.setToolTip("A normal filesystem path; mounted and network filesystems are supported.")
        self.file_button = QPushButton("File…")
        self.directory_button = QPushButton("Folder…")
        self.directory_button.setObjectName("primary")
        grid.addWidget(path_label, 0, 0)
        grid.addWidget(self.path_input, 0, 1)
        grid.addWidget(self.file_button, 0, 2)
        grid.addWidget(self.directory_button, 0, 3)
        return panel

    def _build_settings_panel(self) -> QWidget:
        panel = QFrame(objectName="surface")
        grid = QGridLayout(panel)
        grid.setContentsMargins(16, 16, 16, 16)
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(12)
        self.recursive_check = QCheckBox("Recursive directory scan")
        self.recursive_check.setChecked(True)
        self.defaults_check = QCheckBox("Skip common noise directories")
        self.defaults_check.setChecked(True)
        self.defaults_check.setToolTip("Skips .git, node_modules, build outputs, virtual environments, and caches.")
        self.follow_links_check = QCheckBox("Follow symbolic links")
        self.follow_links_check.setToolTip("Off by default. Directory identities are tracked to stop link loops.")
        self.max_size_spin = QSpinBox()
        self.max_size_spin.setRange(1, 2048)
        self.max_size_spin.setValue(2)
        self.max_size_spin.setSuffix(" MiB max/file")
        self.max_size_spin.setToolTip("Larger files are skipped instead of being loaded into memory.")
        self.minimum_confidence = QComboBox()
        self.minimum_confidence.addItem("Any confidence", Confidence.LOW)
        self.minimum_confidence.addItem("Medium and high", Confidence.MEDIUM)
        self.minimum_confidence.addItem("High only", Confidence.HIGH)
        self.minimum_confidence.setToolTip(
            "Confidence ranks pattern evidence, not credential validity. High matches still need review."
        )
        self.worker_choice = QComboBox()
        self.worker_choice.addItem("Auto (up to 8)", 0)
        self.worker_choice.addItem("Leave 20% CPU headroom", -1)
        for count in (1, 2, 4, 8, 16, 32):
            self.worker_choice.addItem(f"{count} worker{'s' if count != 1 else ''}", count)
        self.worker_choice.setToolTip(
            "20% headroom uses floor(0.8 × available CPUs) processes (minimum 1); 1 runs sequentially."
        )
        self.read_choice = QComboBox()
        self.read_choice.addItem("Auto (up to 4)", 0)
        for count in (1, 2, 4, 8):
            self.read_choice.addItem(f"{count} read{'s' if count != 1 else ''}", count)
        self.read_choice.setToolTip("Concurrent file reads; choose 1 for slow or overloaded mounts.")
        self.include_input = QLineEdit()
        self.include_input.setPlaceholderText("Include globs (comma-separated, optional)")
        self.exclude_input = QLineEdit()
        self.exclude_input.setPlaceholderText("Additional exclude globs (comma-separated, optional)")
        grid.addWidget(self.recursive_check, 1, 0, 1, 2)
        grid.addWidget(self.defaults_check, 1, 2)
        grid.addWidget(self.follow_links_check, 1, 3)
        grid.addWidget(self.include_input, 2, 0, 1, 2)
        grid.addWidget(self.exclude_input, 2, 2, 1, 2)
        grid.addWidget(self.max_size_spin, 3, 0, 1, 2)
        workers_label = QLabel("Parallel workers")
        workers_label.setObjectName("muted")
        grid.addWidget(workers_label, 3, 2)
        grid.addWidget(self.worker_choice, 3, 3)
        auto_note = QLabel("Auto caps at 8 processes")
        auto_note.setObjectName("muted")
        confidence_label = QLabel("Minimum confidence")
        confidence_label.setObjectName("muted")
        grid.addWidget(auto_note, 4, 0, 1, 2)
        grid.addWidget(confidence_label, 4, 2)
        grid.addWidget(self.minimum_confidence, 4, 3)
        reads_label = QLabel("Concurrent file reads")
        reads_label.setObjectName("muted")
        grid.addWidget(reads_label, 5, 2)
        grid.addWidget(self.read_choice, 5, 3)
        return panel

    def _build_summary_panel(self) -> QWidget:
        panel = QFrame(objectName="surface")
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(9)
        layout.addWidget(QLabel("Summary Review", objectName="sectionTitle"))
        self.summary_state = QLabel("Ready")
        self.summary_state.setObjectName("muted")
        layout.addWidget(self.summary_state)
        self.summary_stats: dict[str, QLabel] = {}
        for key, title in (
            ("files", "Files scanned"),
            ("time", "Scan time"),
            ("hits", "Total hits"),
            ("high", "High confidence"),
            ("medium", "Medium confidence"),
            ("low", "Low confidence"),
            ("skipped", "Files skipped"),
            ("errors", "Read errors"),
        ):
            label = QLabel(f"{title}: 0")
            label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            self.summary_stats[key] = label
            layout.addWidget(label)
        layout.addStretch(1)
        return panel

    def _build_scan_actions(self) -> QWidget:
        row = QWidget()
        layout = QHBoxLayout(row)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        self.start_button = QPushButton("Start scan")
        self.start_button.setObjectName("primary")
        self.pause_button = QPushButton("Pause")
        self.cancel_button = QPushButton("Cancel")
        self.cancel_button.setObjectName("danger")
        layout.addWidget(self.start_button)
        layout.addWidget(self.pause_button)
        layout.addWidget(self.cancel_button)
        layout.addSpacing(10)
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 1)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(False)
        layout.addWidget(self.progress_bar, stretch=1)
        self.status_label = QLabel("Ready")
        self.status_label.setMinimumWidth(240)
        self.status_label.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        self.status_label.setObjectName("muted")
        layout.addWidget(self.status_label)
        return row

    def _build_filter_bar(self) -> QWidget:
        row = QWidget()
        layout = QHBoxLayout(row)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        title = QLabel("Findings")
        title.setObjectName("sectionTitle")
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Search path, type, detector, or explanation…")
        self.search_input.setClearButtonEnabled(True)
        self.confidence_filter = QComboBox()
        self.confidence_filter.addItem("All confidence")
        for confidence in Confidence:
            self.confidence_filter.addItem(confidence.value)
        self.state_filter = QComboBox()
        self.state_filter.addItem("All review states")
        for state in ReviewState:
            self.state_filter.addItem(state.value)
        self.sort_choice = QComboBox()
        self.sort_choice.addItems(("Scan order", "Confidence: high first", "Confidence: low first"))
        self.sort_choice.setToolTip("Sort files by the highest confidence finding in each file.")
        self.visible_count = QLabel("0 visible")
        self.visible_count.setObjectName("muted")
        self.check_visible_button = QPushButton("Select visible")
        self.check_visible_button.setToolTip("Check all files currently shown in the findings table.")
        self.mask_selected_button = QPushButton("Mask selected…")
        self.mask_selected_button.setToolTip("Preview and confirm masking every hit in the checked files.")
        layout.addWidget(title)
        layout.addSpacing(12)
        layout.addWidget(self.search_input, stretch=1)
        layout.addWidget(self.confidence_filter)
        layout.addWidget(self.state_filter)
        layout.addWidget(self.sort_choice)
        layout.addWidget(self.check_visible_button)
        layout.addWidget(self.mask_selected_button)
        layout.addWidget(self.visible_count)
        return row

    def _build_findings_panel(self) -> QWidget:
        panel = QFrame(objectName="surface")
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(0, 0, 0, 0)
        self.findings_table = FindingsTable(0, 5)
        self.findings_table.setHorizontalHeaderLabels(
            ["Select", "Confidence", "File path", "Secret types", "Hits"]
        )
        self.findings_table.setAlternatingRowColors(True)
        self.findings_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.findings_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.findings_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.findings_table.setSortingEnabled(False)
        self.findings_table.setMinimumHeight(160)
        self.findings_table.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
        self.findings_table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.findings_table.verticalHeader().setVisible(False)
        header = self.findings_table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setMinimumSectionSize(55)
        header.setToolTip("Drag a column divider to resize it.")
        for column, width in enumerate((72, 120, 460, 220, 72)):
            header.resizeSection(column, width)
        layout.addWidget(self.findings_table)
        return panel

    def _build_details_panel(self) -> QWidget:
        panel = QFrame(objectName="surface")
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)
        title = QLabel("Finding details", objectName="sectionTitle")
        layout.addWidget(title)
        self.detail_empty = QLabel("Select a finding to review its location and detector notes.")
        self.detail_empty.setObjectName("muted")
        self.detail_empty.setWordWrap(True)
        layout.addWidget(self.detail_empty)

        self.details_content = QWidget()
        detail_layout = QVBoxLayout(self.details_content)
        detail_layout.setContentsMargins(0, 0, 0, 0)
        detail_layout.setSpacing(9)
        self.detail_type = QLabel()
        self.detail_type.setWordWrap(True)
        self.detail_hit_count = QLabel()
        self.detail_hit_count.setObjectName("muted")
        self.hit_selector = QComboBox()
        self.hit_selector.setToolTip("Choose one specific finding in this file to review or mask.")
        self.include_hit_check = QCheckBox("Include this hit in bulk mask")
        self.include_hit_check.setToolTip("Select only this hit; the file checkbox selects all hits in the file.")
        self.detail_confidence = QLabel()
        self.detail_confidence.setToolTip(
            "Pattern-based confidence is a review aid, not a check that the credential is active."
        )
        self.detail_path = QLabel()
        self.detail_path.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.detail_path.setWordWrap(True)
        self.detail_location = QLabel()
        self.detail_location.setObjectName("muted")
        self.detail_detector = QLabel()
        self.detail_detector.setObjectName("muted")
        self.detail_explanation = QLabel()
        self.detail_explanation.setWordWrap(True)
        self.detail_explanation.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.detail_mask_status = QLabel()
        self.detail_mask_status.setWordWrap(True)
        self.detail_mask_status.setObjectName("muted")
        self.detail_preview = QLabel()
        self.detail_preview.setObjectName("previewValue")
        self.detail_preview.setWordWrap(True)
        self.mask_review_check = QCheckBox("Mask reviewed value")
        self.mask_review_check.setToolTip(
            "Hide the selected value on screen; scan reports and exports are always masked."
        )
        self.unmasked_label = QLabel("Unmasked selected value")
        self.unmasked_label.setObjectName("eyebrow")
        self.unmasked_value = QPlainTextEdit()
        self.unmasked_value.setReadOnly(True)
        self.unmasked_value.setUndoRedoEnabled(False)
        self.unmasked_value.setFixedHeight(110)
        self.unmasked_label.hide()
        self.unmasked_value.hide()
        self.detail_fingerprint = QLabel()
        self.detail_fingerprint.setObjectName("muted")
        self.detail_fingerprint.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.review_state = QComboBox()
        self.review_state.addItems([state.value for state in ReviewState])
        self.remediate_button = QPushButton("Preview mask…")
        self.remediate_button.setToolTip("Review a safe before/after preview before any file is modified.")
        self.reveal_button = QPushButton("Reveal value…")
        self.reveal_button.setToolTip("Temporarily show the full value of this verified finding on screen.")
        self.open_terminal_button = QPushButton("Open path in terminal")
        self.open_terminal_button.setToolTip("Open a new terminal in the directory containing this finding.")

        detail_layout.addWidget(self.detail_type)
        detail_layout.addWidget(self.detail_hit_count)
        detail_layout.addWidget(self.hit_selector)
        detail_layout.addWidget(self.include_hit_check)
        for label in (
            self.detail_confidence,
            self.detail_path,
            self.detail_location,
            self.detail_detector,
            self.detail_explanation,
            self.detail_mask_status,
            self.detail_preview,
            self.detail_fingerprint,
        ):
            detail_layout.addWidget(label)
        detail_layout.addWidget(self.mask_review_check)
        detail_layout.addWidget(self.unmasked_label)
        detail_layout.addWidget(self.unmasked_value)
        review_row = QHBoxLayout()
        review_row.addWidget(QLabel("Review state"))
        review_row.addWidget(self.review_state, stretch=1)
        detail_layout.addLayout(review_row)
        detail_layout.addStretch(1)
        action_row = QHBoxLayout()
        action_row.addWidget(self.open_terminal_button)
        action_row.addWidget(self.reveal_button)
        action_row.addWidget(self.remediate_button)
        detail_layout.addLayout(action_row)
        self.details_scroll = QScrollArea()
        self.details_scroll.setWidgetResizable(True)
        self.details_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.details_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.details_scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
        self.details_scroll.setWidget(self.details_content)
        layout.addWidget(self.details_scroll, stretch=1)
        self.details_scroll.hide()
        return panel

    def _build_log_panel(self) -> QWidget:
        panel = QFrame(objectName="surface")
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(12, 10, 12, 10)
        heading = QHBoxLayout()
        title = QLabel("Scan output", objectName="sectionTitle")
        privacy = QLabel("MASKED LOG  /  NO SECRET VALUES", objectName="eyebrow")
        heading.addWidget(title)
        heading.addStretch(1)
        heading.addWidget(privacy)
        layout.addLayout(heading)
        self.scan_log = QPlainTextEdit()
        self.scan_log.setObjectName("scanLog")
        self.scan_log.setReadOnly(True)
        self.scan_log.setMaximumBlockCount(500)
        self.scan_log.setPlaceholderText("Scan activity will appear here.")
        layout.addWidget(self.scan_log, stretch=1)
        return panel

    def _connect_signals(self) -> None:
        self.file_button.clicked.connect(self._choose_file)
        self.directory_button.clicked.connect(self._choose_directory)
        self.start_button.clicked.connect(self._start_scan)
        self.pause_button.clicked.connect(self._toggle_pause)
        self.cancel_button.clicked.connect(self._cancel_scan)
        self.export_button.clicked.connect(self._export_findings)
        self.findings_table.itemSelectionChanged.connect(self._select_finding)
        self.findings_table.itemChanged.connect(self._on_check_changed)
        self.findings_table.itemPressed.connect(self._check_cell_pressed)
        self.findings_table.itemClicked.connect(self._check_cell_clicked)
        self.check_visible_button.clicked.connect(self._check_visible_files)
        self.mask_selected_button.clicked.connect(self._mask_selected)
        self.hit_selector.currentIndexChanged.connect(self._select_hit)
        self.include_hit_check.toggled.connect(self._toggle_selected_hit)
        self.search_input.textChanged.connect(self._apply_filters)
        self.confidence_filter.currentTextChanged.connect(self._apply_filters)
        self.state_filter.currentTextChanged.connect(self._apply_filters)
        self.sort_choice.currentIndexChanged.connect(self._apply_filters)
        self.review_state.currentTextChanged.connect(self._set_review_state)
        self.remediate_button.clicked.connect(self._preview_mask)
        self.reveal_button.clicked.connect(self._reveal_value)
        self.mask_review_check.toggled.connect(self._toggle_review_mask)
        self.open_terminal_button.clicked.connect(self._open_path_in_terminal)
        self.update_button.clicked.connect(self._check_for_updates)
        for checkbox in (self.recursive_check, self.defaults_check, self.follow_links_check):
            checkbox.toggled.connect(self._schedule_settings_save)
        for field in (self.include_input, self.exclude_input):
            field.editingFinished.connect(self._schedule_settings_save)
        for choice in (self.minimum_confidence, self.worker_choice, self.read_choice):
            choice.currentIndexChanged.connect(self._schedule_settings_save)
        self.max_size_spin.valueChanged.connect(self._schedule_settings_save)

    def _load_settings(self) -> None:
        for key, checkbox in (
            ("recursive", self.recursive_check),
            ("default_excludes", self.defaults_check),
            ("follow_symlinks", self.follow_links_check),
        ):
            checkbox.setChecked(self._settings.value(key, checkbox.isChecked(), type=bool))
        self.include_input.setText(self._settings.value("include", "", type=str))
        self.exclude_input.setText(self._settings.value("exclude", "", type=str))
        self.max_size_spin.setValue(self._settings.value("max_size_mib", 2, type=int))
        for key, choice in (
            ("minimum_confidence", self.minimum_confidence),
            ("workers", self.worker_choice),
            ("read_workers", self.read_choice),
        ):
            saved = self._settings.value(key, choice.currentIndex(), type=int)
            if 0 <= saved < choice.count():
                choice.setCurrentIndex(saved)

    def _schedule_settings_save(self, *_args) -> None:
        self._save_timer.start(250)

    def _save_settings(self) -> None:
        self._settings.setValue("recursive", self.recursive_check.isChecked())
        self._settings.setValue("default_excludes", self.defaults_check.isChecked())
        self._settings.setValue("follow_symlinks", self.follow_links_check.isChecked())
        self._settings.setValue("include", self.include_input.text())
        self._settings.setValue("exclude", self.exclude_input.text())
        self._settings.setValue("max_size_mib", self.max_size_spin.value())
        self._settings.setValue("minimum_confidence", self.minimum_confidence.currentIndex())
        self._settings.setValue("workers", self.worker_choice.currentIndex())
        self._settings.setValue("read_workers", self.read_choice.currentIndex())
        self._settings.sync()

    def _set_idle_state(self) -> None:
        busy = self._worker is not None and self._worker.isRunning()
        updating = self._update_process.state() != QProcess.ProcessState.NotRunning
        mask_reason = masking_unavailable_reason(self._selected) if self._selected is not None else None
        self.start_button.setEnabled(not busy and not updating)
        self.pause_button.setEnabled(busy)
        self.cancel_button.setEnabled(busy)
        self.export_button.setEnabled(bool(self._findings))
        self.mask_selected_button.setEnabled(bool(self._checked_hit_ids) and not busy)
        self.check_visible_button.setEnabled(bool(self._row_group_keys) and not busy)
        self.remediate_button.setEnabled(self._selected is not None and mask_reason is None and not busy)
        self.remediate_button.setToolTip(mask_reason or "Review a verified before/after preview before modifying the file.")
        self.reveal_button.setEnabled(self._selected is not None and not busy)
        self.mask_review_check.setEnabled(self._selected is not None and not busy)
        self.open_terminal_button.setEnabled(self._selected is not None)
        for widget in (
            self.path_input,
            self.file_button,
            self.directory_button,
            self.recursive_check,
            self.defaults_check,
            self.follow_links_check,
            self.max_size_spin,
            self.worker_choice,
            self.read_choice,
            self.minimum_confidence,
            self.include_input,
            self.exclude_input,
        ):
            widget.setEnabled(not busy)

    def _choose_file(self) -> None:
        filename, _ = QFileDialog.getOpenFileName(self, "Choose a file to scan")
        if filename:
            self.path_input.setText(filename)

    def _choose_directory(self) -> None:
        directory = QFileDialog.getExistingDirectory(self, "Choose a directory to scan")
        if directory:
            self.path_input.setText(directory)

    @staticmethod
    def _patterns(value: str) -> tuple[str, ...]:
        return tuple(part.strip() for part in value.split(",") if part.strip())

    def _options(self) -> ScanOptions | None:
        value = self.path_input.text().strip()
        if not value:
            QMessageBox.warning(self, "Choose a scan target", "Select a file, directory, or mounted filesystem path.")
            return None
        path = Path(value).expanduser()
        confidence = (Confidence.LOW, Confidence.MEDIUM, Confidence.HIGH)[
            self.minimum_confidence.currentIndex()
        ]
        try:
            return ScanOptions(
                paths=(path,),
                recursive=self.recursive_check.isChecked(),
                include=self._patterns(self.include_input.text()),
                exclude=self._patterns(self.exclude_input.text()),
                use_default_excludes=self.defaults_check.isChecked(),
                follow_symlinks=self.follow_links_check.isChecked(),
                max_file_size=self.max_size_spin.value() * 1024 * 1024,
                minimum_confidence=confidence,
                workers=self.worker_choice.currentData(),
                read_workers=self.read_choice.currentData(),
            )
        except ValueError:
            QMessageBox.warning(self, "Invalid scan options", "Check the file size and scan patterns.")
            return None

    def _start_scan(self) -> None:
        if self._worker is not None or self._update_process.state() != QProcess.ProcessState.NotRunning:
            return
        options = self._options()
        if options is None:
            return
        self._active_scan_options = options
        self._findings = []
        self._file_groups = {}
        self._checked_hit_ids.clear()
        self._summary = None
        self._latest_progress = None
        self._scan_started_at = monotonic()
        self._scan_elapsed = 0.0
        self._sort_refresh.stop()
        self._selected = None
        self._selected_group_key = None
        self._update_finding_count()
        self._clear_details()
        self._refresh_table()
        self.scan_log.clear()
        self._append_log("Starting read-only scan.")
        self.summary_state.setText("Scanning")
        self._update_summary_review()
        self._summary_timer.start(1000)
        self.progress_bar.setRange(0, 0)
        self.status_label.setText("Reviewing filesystem…")
        self._worker = ScanWorker(options)
        self._worker.log_message.connect(self._append_log)
        self._worker.findings_batch.connect(self._add_findings)
        self._worker.progress_changed.connect(self._update_progress)
        self._worker.scan_done.connect(self._scan_finished)
        self._worker.scan_failed.connect(self._scan_failed)
        self._worker.finished.connect(self._scan_thread_finished)
        self._scanner = self._worker.scanner
        self._worker.start()
        self._set_idle_state()

    def _toggle_pause(self) -> None:
        if self._worker is None or not self._worker.isRunning():
            return
        if self.pause_button.text() == "Pause":
            self._worker.control.pause()
            self.pause_button.setText("Resume")
            self.status_label.setText("Paused")
            self._append_log("Scan paused; files remain unchanged.")
        else:
            self._worker.control.resume()
            self.pause_button.setText("Pause")
            self.status_label.setText("Scanning…")
            self._append_log("Scan resumed.")

    def _cancel_scan(self) -> None:
        if self._worker is not None and self._worker.isRunning():
            self._worker.control.cancel()
            self.status_label.setText("Cancelling…")

    def _append_log(self, message: str) -> None:
        safe_message = "".join(
            character if character.isprintable() or character == "\t" else " "
            for character in message
        )
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.scan_log.appendPlainText(f"{timestamp}  {safe_message}")
        if message.startswith("Reviewed "):
            self.status_label.setText("Scanning…")

    def _add_findings(self, findings: list[Finding]) -> None:
        updated_files: set[str] = set()
        for finding in findings:
            self._findings.append(finding)
            file_key = self._file_key(finding)
            group = self._file_groups.setdefault(file_key, [])
            if group and all(hit.finding_id in self._checked_hit_ids for hit in group):
                self._checked_hit_ids.add(finding.finding_id)
            group.append(finding)
            updated_files.add(file_key)
        self._update_finding_count()
        self._update_summary_review()
        self.export_button.setEnabled(True)
        self.check_visible_button.setEnabled(bool(self._row_group_keys))
        if self.sort_choice.currentIndex() != 0:
            self._sort_refresh.start(150)
            return
        self.findings_table.setUpdatesEnabled(False)
        for file_key in updated_files:
            group = self._file_groups[file_key]
            row = self._visible_row_by_key.get(file_key)
            if row is not None:
                self._update_table_row(row, file_key, group)
            elif self._passes_filter(group):
                self._append_table_row(file_key, group)
        self.findings_table.setUpdatesEnabled(True)
        self.visible_count.setText(f"{len(self._row_group_keys)} files visible")
        if self._selected_group_key in updated_files:
            selected_id = self._selected.finding_id if self._selected else None
            self._populate_hit_selector(self._file_groups[self._selected_group_key], selected_id)

    def _update_progress(self, progress: ScanProgress) -> None:
        self._latest_progress = progress
        self._update_summary_review()
        self.status_label.setText(
            f"{progress.files_scanned} inspected  ·  {progress.files_skipped} skipped  ·  "
            f"{progress.findings} findings"
        )

    def _scan_finished(self, summary: ScanSummary) -> None:
        self._summary_timer.stop()
        if self._scan_started_at is not None:
            self._scan_elapsed = monotonic() - self._scan_started_at
        self._scan_started_at = None
        if self._sort_refresh.isActive():
            self._sort_refresh.stop()
            self._refresh_table()
        self._summary = summary
        self.progress_bar.setRange(0, 1)
        self.progress_bar.setValue(1)
        state = "Cancelled" if summary.cancelled else "Complete"
        self.summary_state.setText(state)
        self._update_summary_review()
        self.status_label.setText(
            f"{state}: {summary.files_scanned} files, {len(summary.findings)} findings"
        )
        self._update_finding_count()
        self._append_log(
            f"Session summary: {summary.files_scanned} files inspected, "
            f"{summary.files_skipped} skipped, {summary.errors} access errors."
        )

    def _scan_failed(self, error_type: str) -> None:
        self._summary_timer.stop()
        if self._scan_started_at is not None:
            self._scan_elapsed = monotonic() - self._scan_started_at
        self._scan_started_at = None
        self._summary = ScanSummary(errors=1)
        self.summary_state.setText("Scan stopped")
        self._update_summary_review()
        self.progress_bar.setRange(0, 1)
        self.progress_bar.setValue(0)
        self.status_label.setText("Scan stopped")
        self._append_log(f"Scan stopped after an unexpected {error_type}; files were not modified.")

    def _scan_thread_finished(self) -> None:
        self._worker = None
        self._set_idle_state()
        self._update_unmasked_value()
        if self._close_when_done:
            self.close()

    def _refresh_edited_files(self, paths: set[str]) -> None:
        scanner = self._scanner
        options = self._active_scan_options
        if scanner is None or options is None or self._worker is not None or not paths:
            return
        self._refresh_paths = set(paths)
        self._clear_details()
        self._checked_hit_ids.clear()
        self.status_label.setText("Refreshing edited files…")
        refresh_options = ScanOptions(
            paths=tuple(Path(path) for path in sorted(paths)),
            max_file_size=options.max_file_size,
            minimum_confidence=options.minimum_confidence,
            workers=1,
            read_workers=1,
        )
        self._worker = ScanWorker(refresh_options, scanner, reuse_fingerprint_key=True)
        self._worker.scan_done.connect(self._refresh_finished)
        self._worker.scan_failed.connect(self._refresh_failed)
        self._worker.finished.connect(self._scan_thread_finished)
        self._worker.start()
        self._set_idle_state()

    def _refresh_finished(self, refreshed: ScanSummary) -> None:
        paths = self._refresh_paths
        self._refresh_paths = set()
        next_id = max((int(finding.finding_id[1:]) for finding in self._findings), default=0) + 1
        self._findings = [finding for finding in self._findings if finding.file_path not in paths]
        for finding in refreshed.findings:
            finding.finding_id = f"F{next_id:06d}"
            next_id += 1
            self._findings.append(finding)
        fingerprints: dict[str, set[str]] = {}
        for finding in self._findings:
            fingerprints.setdefault(finding.fingerprint, set()).add(finding.file_path)
        for finding in self._findings:
            finding.matching_file_count = len(fingerprints[finding.fingerprint])
        self._file_groups = {}
        for finding in self._findings:
            self._file_groups.setdefault(self._file_key(finding), []).append(finding)
        if self._summary is not None:
            self._summary.findings = self._findings
            self._summary.errors += refreshed.errors
            self._summary.files_skipped += refreshed.files_skipped
        self._refresh_table()
        self._update_finding_count()
        self._update_summary_review()
        self.status_label.setText(
            f"Updated {len(paths)} edited file(s); {len(self._findings)} findings remain"
        )
        if refreshed.errors or refreshed.files_skipped or refreshed.files_scanned != len(paths):
            self._append_log("Some edited files could not be rechecked; their old findings were removed.")

    def _refresh_failed(self, error_type: str) -> None:
        self._refresh_finished(ScanSummary(errors=1))
        self._append_log(f"Edited-file refresh stopped ({error_type}); old findings were removed.")

    @staticmethod
    def _file_key(finding: Finding) -> str:
        return os.path.normcase(os.path.abspath(finding.file_path))

    def _update_finding_count(self) -> None:
        self.finding_count.setText(f"{len(self._file_groups)} files · {len(self._findings)} hits")

    def _on_check_changed(self, item: QTableWidgetItem) -> None:
        if item.column() != 0:
            return
        file_key = item.data(Qt.ItemDataRole.UserRole)
        group_ids = {finding.finding_id for finding in self._file_groups[file_key]}
        if item.checkState() == Qt.CheckState.Checked:
            self._checked_hit_ids.update(group_ids)
        elif item.checkState() == Qt.CheckState.Unchecked:
            self._checked_hit_ids.difference_update(group_ids)
        self.mask_selected_button.setEnabled(bool(self._checked_hit_ids) and self._worker is None)
        if self._selected_group_key == file_key and self._selected is not None:
            previous = self.include_hit_check.blockSignals(True)
            self.include_hit_check.setChecked(self._selected.finding_id in self._checked_hit_ids)
            self.include_hit_check.blockSignals(previous)

    def _check_cell_pressed(self, item: QTableWidgetItem) -> None:
        self._check_pressed_state = item.checkState() if item.column() == 0 else None

    def _check_cell_clicked(self, item: QTableWidgetItem) -> None:
        if item.column() == 0 and item.checkState() == self._check_pressed_state:
            item.setCheckState(
                Qt.CheckState.Unchecked
                if item.checkState() == Qt.CheckState.Checked else Qt.CheckState.Checked
            )
        self._check_pressed_state = None

    def _check_visible_files(self) -> None:
        if self._worker is not None:
            return
        for file_key in self._row_group_keys:
            self._checked_hit_ids.update(finding.finding_id for finding in self._file_groups[file_key])
        for row in range(self.findings_table.rowCount()):
            self.findings_table.item(row, 0).setCheckState(Qt.CheckState.Checked)
        self.mask_selected_button.setEnabled(bool(self._checked_hit_ids))

    def _toggle_selected_hit(self, checked: bool) -> None:
        finding = self._selected
        if finding is None:
            return
        if checked:
            self._checked_hit_ids.add(finding.finding_id)
        else:
            self._checked_hit_ids.discard(finding.finding_id)
        row = self._visible_row_by_key.get(self._file_key(finding))
        if row is not None:
            self._update_table_row(row, self._file_key(finding), self._file_groups[self._file_key(finding)])
        self.mask_selected_button.setEnabled(bool(self._checked_hit_ids) and self._worker is None)

    def _update_summary_review(self) -> None:
        summary = self._summary
        progress = self._latest_progress
        elapsed = (
            monotonic() - self._scan_started_at
            if self._scan_started_at is not None else self._scan_elapsed
        )
        counts = {confidence: 0 for confidence in Confidence}
        for finding in self._findings:
            counts[finding.confidence] += 1
        values = {
            "files": summary.files_scanned if summary else progress.files_scanned if progress else 0,
            "time": f"{elapsed:.1f} s",
            "hits": len(self._findings),
            "high": counts[Confidence.HIGH],
            "medium": counts[Confidence.MEDIUM],
            "low": counts[Confidence.LOW],
            "skipped": summary.files_skipped if summary else progress.files_skipped if progress else 0,
            "errors": summary.errors if summary else 0,
        }
        for key, value in values.items():
            label = self.summary_stats[key]
            label.setText(f"{label.text().split(':', 1)[0]}: {value}")

    def _matches_finding(self, finding: Finding) -> bool:
        needle = self.search_input.text().strip().casefold()
        searchable = " ".join(
            (
                finding.finding_id,
                finding.file_path,
                finding.secret_type,
                finding.detector,
                finding.explanation,
                finding.source,
                finding.review_state.value,
            )
        ).casefold()
        if needle and needle not in searchable:
            return False
        confidence = self.confidence_filter.currentText()
        if confidence != "All confidence" and finding.confidence.value != confidence:
            return False
        state = self.state_filter.currentText()
        return state == "All review states" or finding.review_state.value == state

    def _passes_filter(self, findings: list[Finding]) -> bool:
        return any(self._matches_finding(finding) for finding in findings)

    def _refresh_table(self) -> None:
        signals_blocked = self.findings_table.blockSignals(True)
        self.findings_table.setUpdatesEnabled(False)
        self.findings_table.setRowCount(0)
        self._row_group_keys = []
        self._visible_row_by_key = {}
        groups = list(self._file_groups.items())
        if self.sort_choice.currentIndex() != 0:
            groups.sort(
                key=lambda group: max(finding.confidence.rank for finding in group[1]),
                reverse=self.sort_choice.currentIndex() == 1,
            )
        for file_key, findings in groups:
            if not self._passes_filter(findings):
                continue
            self._append_table_row(file_key, findings)
        self.findings_table.setUpdatesEnabled(True)
        self.findings_table.blockSignals(signals_blocked)
        self.visible_count.setText(f"{len(self._row_group_keys)} files visible")
        self.export_button.setEnabled(bool(self._findings))
        self.check_visible_button.setEnabled(bool(self._row_group_keys) and self._worker is None)
        self.mask_selected_button.setEnabled(bool(self._checked_hit_ids) and self._worker is None)
        selected_row = self._visible_row_by_key.get(self._selected_group_key)
        if selected_row is not None:
            self.findings_table.selectRow(selected_row)
            self._select_finding()
        elif self._selected_group_key is not None:
            self._clear_details()

    def _append_table_row(self, file_key: str, findings: list[Finding]) -> None:
        row = self.findings_table.rowCount()
        self.findings_table.insertRow(row)
        self._row_group_keys.append(file_key)
        self._visible_row_by_key[file_key] = row
        self._update_table_row(row, file_key, findings)

    def _update_table_row(self, row: int, file_key: str, findings: list[Finding]) -> None:
        confidence = max((finding.confidence for finding in findings), key=lambda item: item.rank)
        secret_types = list(dict.fromkeys(finding.secret_type for finding in findings))
        type_summary = ", ".join(secret_types[:2])
        if len(secret_types) > 2:
            type_summary += f" +{len(secret_types) - 2} more"
        values = (
            "",
            confidence.value,
            findings[0].file_path,
            type_summary,
            str(len(findings)),
        )
        colors = {
            Confidence.HIGH: "#a22e2e",
            Confidence.MEDIUM: "#8a5a0c",
            Confidence.LOW: "#295e7d",
        }
        signals_blocked = self.findings_table.blockSignals(True)
        for column, value in enumerate(values):
            item = self.findings_table.item(row, column)
            if item is None:
                item = QTableWidgetItem()
                item.setData(Qt.ItemDataRole.UserRole, file_key)
                if column == 0:
                    item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
                self.findings_table.setItem(row, column, item)
            item.setText(value)
            if column == 0:
                selected_count = sum(hit.finding_id in self._checked_hit_ids for hit in findings)
                item.setCheckState(
                    Qt.CheckState.Checked if selected_count == len(findings) else
                    Qt.CheckState.PartiallyChecked if selected_count else Qt.CheckState.Unchecked
                )
            if column == 2:
                item.setForeground(QColor("#1b2927"))
            if column == 1:
                item.setForeground(QColor(colors[confidence]))
            if column in (0, 1, 4):
                item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        self.findings_table.blockSignals(signals_blocked)

    def _apply_filters(self, *_args) -> None:
        self._refresh_table()

    def _select_finding(self) -> None:
        row = self.findings_table.currentRow()
        if row < 0 or row >= len(self._row_group_keys):
            return
        file_key = self._row_group_keys[row]
        previous_id = (
            self._selected.finding_id
            if self._selected_group_key == file_key and self._selected is not None
            else None
        )
        self._selected_group_key = file_key
        self._populate_hit_selector(self._file_groups[file_key], previous_id)

    def _populate_hit_selector(self, findings: list[Finding], selected_id: str | None = None) -> None:
        self.detail_hit_count.setText(f"{len(findings)} hit{'s' if len(findings) != 1 else ''} in this file")
        self.hit_selector.blockSignals(True)
        self.hit_selector.clear()
        selected_index = 0
        for index, finding in enumerate(findings):
            self.hit_selector.addItem(
                f"{finding.finding_id} · line {finding.line_number} · {finding.secret_type}"
            )
            if finding.finding_id == selected_id:
                selected_index = index
        self.hit_selector.setCurrentIndex(selected_index)
        self.hit_selector.setEnabled(len(findings) > 1)
        self.hit_selector.blockSignals(False)
        self._select_hit(selected_index)

    def _select_hit(self, index: int) -> None:
        if self._selected_group_key is None:
            return
        findings = self._file_groups.get(self._selected_group_key, [])
        if not 0 <= index < len(findings):
            return
        finding = findings[index]
        self._selected = finding
        previous = self.include_hit_check.blockSignals(True)
        self.include_hit_check.setChecked(finding.finding_id in self._checked_hit_ids)
        self.include_hit_check.blockSignals(previous)
        self.detail_empty.hide()
        self.details_scroll.show()
        self.detail_type.setText(f"{finding.finding_id}  ·  {finding.secret_type}")
        self.detail_confidence.setText(f"{finding.confidence.value} pattern confidence · not validity-checked")
        self.detail_confidence.setObjectName(f"confidence{finding.confidence.value}")
        self.detail_confidence.style().unpolish(self.detail_confidence)
        self.detail_confidence.style().polish(self.detail_confidence)
        self.detail_path.setText(finding.file_path)
        self.detail_location.setText(
            f"{finding.approximate_location}  ·  {finding.file_size_bytes:,} bytes"
        )
        self.detail_detector.setText(f"Detector: {finding.detector}  ·  Source: {finding.source}")
        self.detail_explanation.setText(finding.explanation)
        reason = masking_unavailable_reason(finding)
        self.detail_mask_status.setText(
            f"Mask unavailable: {reason}" if reason else "Mask preview available; file will be revalidated."
        )
        self.detail_preview.setText(finding.masked_preview)
        matching = [item for item in self._findings if item.fingerprint == finding.fingerprint]
        matching_files = len({item.file_path for item in matching})
        self.detail_fingerprint.setText(
            f"Same fingerprint in {max(matching_files, finding.matching_file_count)} file(s) this scan  ·  "
            f"{finding.fingerprint[:20]}…"
        )
        self._updating_review = True
        self.review_state.setCurrentText(finding.review_state.value)
        self._updating_review = False
        self._set_idle_state()
        self._update_unmasked_value()

    def _clear_details(self) -> None:
        self._clear_unmasked_value()
        self._selected = None
        self._selected_group_key = None
        self.detail_mask_status.clear()
        previous = self.include_hit_check.blockSignals(True)
        self.include_hit_check.setChecked(False)
        self.include_hit_check.blockSignals(previous)
        previous = self.mask_review_check.blockSignals(True)
        self.mask_review_check.setChecked(False)
        self.mask_review_check.blockSignals(previous)
        self.details_scroll.hide()
        self.detail_empty.show()
        self.remediate_button.setEnabled(False)
        self.reveal_button.setEnabled(False)
        self.open_terminal_button.setEnabled(False)

    def _set_review_state(self, value: str) -> None:
        if self._updating_review or self._selected is None:
            return
        self._selected.review_state = next(state for state in ReviewState if state.value == value)
        self._refresh_table()
        self._append_log(f"{self._selected.finding_id} review state: {value}.")

    def _clear_unmasked_value(self) -> None:
        self.unmasked_value.clear()
        self.unmasked_value.hide()
        self.unmasked_label.hide()

    def _toggle_review_mask(self, masked: bool) -> None:
        if masked:
            self._clear_unmasked_value()
            return
        self._update_unmasked_value()

    def _update_unmasked_value(self) -> None:
        self._clear_unmasked_value()
        finding = self._selected
        scanner = self._scanner
        if self.mask_review_check.isChecked() or finding is None or scanner is None or self._worker is not None:
            return
        try:
            self.unmasked_value.setPlainText(read_verified_value(finding, scanner))
        except RemediationError as error:
            self.mask_review_check.setChecked(True)
            QMessageBox.warning(self, "Cannot reveal finding", str(error))
            return
        self.unmasked_label.show()
        self.unmasked_value.show()

    def _open_path_in_terminal(self) -> None:
        if self._selected is None:
            return
        directory = Path(self._selected.file_path).expanduser().absolute().parent
        if not directory.is_dir():
            QMessageBox.warning(self, "Path unavailable", "The directory containing this finding is unavailable.")
            return

        if sys.platform.startswith("linux"):
            candidates = (
                "x-terminal-emulator",
                "gnome-terminal",
                "konsole",
                "xfce4-terminal",
                "mate-terminal",
                "kitty",
                "alacritty",
                "xterm",
            )
            executable = next((shutil.which(name) for name in candidates if shutil.which(name)), None)
            arguments: list[str] = []
        elif sys.platform == "darwin":
            executable = shutil.which("open")
            arguments = ["-a", "Terminal", str(directory)]
        elif os.name == "nt":
            executable = shutil.which("wt.exe")
            arguments = ["-d", str(directory)]
        else:
            executable = None
            arguments = []

        if executable is None:
            QMessageBox.information(
                self,
                "Terminal unavailable",
                "No supported terminal application was found on this system.",
            )
            return

        launch_options = {
            "cwd": str(directory),
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL,
        }
        if os.name == "posix":
            launch_options["start_new_session"] = True
        elif os.name == "nt":
            launch_options["creationflags"] = subprocess.CREATE_NEW_CONSOLE
        try:
            subprocess.Popen([executable, *arguments], **launch_options)
        except OSError as error:
            QMessageBox.warning(
                self,
                "Terminal could not start",
                f"The terminal could not be started ({type(error).__name__}).",
            )
            return
        self.status_label.setText("Terminal opened at finding directory")

    def _reveal_value(self) -> None:
        finding = self._selected
        scanner = self._scanner
        if finding is None or scanner is None or self._worker is not None:
            return
        confirmation = QMessageBox.question(
            self,
            "Reveal sensitive value?",
            "Show the full value of this selected finding on screen? "
            "Anyone who can see the display will be able to read it.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if confirmation != QMessageBox.StandardButton.Yes:
            return
        try:
            value = read_verified_value(finding, scanner)
        except RemediationError as error:
            QMessageBox.warning(self, "Cannot reveal finding", str(error))
            return

        dialog = QDialog(self)
        dialog.setWindowTitle(f"Reveal {finding.finding_id}")
        dialog.setMinimumSize(480, 240)
        layout = QVBoxLayout(dialog)
        warning = QLabel("Unmasked value is visible only while this dialog is open. Close it to hide the value.")
        warning.setWordWrap(True)
        layout.addWidget(warning)
        value_view = QPlainTextEdit()
        value_view.setReadOnly(True)
        value_view.setPlainText(value)
        value = None
        layout.addWidget(value_view)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        try:
            dialog.exec()
        finally:
            value_view.clear()
            dialog.deleteLater()

    def _mask_selected(self) -> None:
        scanner = self._scanner
        if scanner is None or self._worker is not None or not self._checked_hit_ids:
            return
        selected = [
            finding for finding in self._findings
            if finding.finding_id in self._checked_hit_ids
        ]
        blocked = [
            (finding, reason)
            for finding in selected
            if (reason := masking_unavailable_reason(finding)) is not None
        ]
        if blocked:
            examples = "\n".join(
                f"{finding.finding_id} in {finding.file_path}: {reason}"
                for finding, reason in blocked[:3]
            )
            QMessageBox.warning(
                self, "Bulk mask refused",
                f"{len(blocked)} of {len(selected)} selected findings cannot be masked. "
                f"No files were changed.\n\n{examples}",
            )
            return
        try:
            plan = preview_bulk_remediation(selected, scanner)
        except RemediationError as error:
            QMessageBox.warning(self, "Bulk mask refused", str(error))
            return

        dialog = QMessageBox(self)
        dialog.setIcon(QMessageBox.Icon.Warning)
        dialog.setWindowTitle("Preview selected masks")
        dialog.setText(
            f"Mask {plan.finding_count} findings in {plan.file_count} files?"
        )
        examples = "\n".join(
            f"{preview.file_path} · {preview.finding_id}: {preview.before} → {preview.after}"
            for preview in plan.previews[:3]
        )
        hidden_count = sum(not self._matches_finding(finding) for finding in selected)
        hidden_warning = (
            f"{hidden_count} selected finding{'s' if hidden_count != 1 else ''} "
            "hidden by current filters; review every selected hit below.\n\n"
            if hidden_count else ""
        )
        dialog.setInformativeText(
            "Only the selected values will change. No backups will be created; "
            "SecretSweep cannot undo these edits.\n\n"
            f"{hidden_warning}"
            f"{examples}\n\n"
            "Expand details to review every masked before/after change."
        )
        dialog.setDetailedText("\n\n".join(
            f"{preview.file_path} · {preview.finding_id} · {preview.location}\n"
            f"Before (masked): {preview.before}\nAfter: {preview.after}"
            for preview in plan.previews
        ))
        apply_button = dialog.addButton("Confirm mask", QMessageBox.ButtonRole.DestructiveRole)
        dialog.addButton(QMessageBox.StandardButton.Cancel)
        dialog.exec()
        if dialog.clickedButton() != apply_button:
            return
        if plan.file_count > 1:
            response = QMessageBox.question(
                self,
                "Confirm bulk modification",
                f"Confirm masking {plan.finding_count} findings across {plan.file_count} files? "
                "This is not a single atomic transaction across all files. No backups will be created.",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if response != QMessageBox.StandardButton.Yes:
                return
        try:
            result = apply_bulk_remediation(plan, scanner, confirmed=True, create_backup=False)
        except RemediationError as error:
            self.mask_review_check.setChecked(True)
            self._clear_unmasked_value()
            self._refresh_edited_files({finding.file_path for finding in selected})
            QMessageBox.warning(self, "Bulk mask stopped", str(error))
            return

        self.mask_review_check.setChecked(True)
        self._clear_unmasked_value()
        self._append_log(
            f"Masked {result.finding_count} selected findings in {result.file_count} files; "
            "no backups created. Refreshing edited files."
        )
        self._refresh_edited_files({finding.file_path for finding in selected})
        QMessageBox.information(
            self, "Bulk redaction complete",
            f"Masked {result.finding_count} findings in {result.file_count} files. "
            "No backups were created. Edited files are being refreshed."
        )

    def _preview_mask(self) -> None:
        finding = self._selected
        if finding is None or self._worker is not None:
            return
        scanner = self._scanner
        if scanner is None:
            QMessageBox.information(
                self,
                "Rescan before remediation",
                "Start a fresh scan, then select the finding to prepare a verified mask preview.",
            )
            return
        try:
            preview = preview_remediation(finding, scanner)
        except RemediationError as error:
            QMessageBox.warning(self, "Remediation refused", str(error))
            return
        dialog = QMessageBox(self)
        dialog.setIcon(QMessageBox.Icon.Warning)
        dialog.setWindowTitle("Review redaction")
        dialog.setText("Only this selected finding will be masked. The scan itself made no changes.")
        dialog.setInformativeText(
            f"File: {preview.file_path}\n"
            f"Finding: {preview.finding_id} · {preview.secret_type}\n"
            f"Location: {preview.location}\n\n"
            f"Before (masked preview): {preview.before}\n"
            f"After: {preview.after}\n\n"
            "Only a short masked preview is shown; the full value is never displayed.\n"
            "No backup will be created. SecretSweep cannot undo this replacement."
        )
        apply_button = dialog.addButton("Confirm mask", QMessageBox.ButtonRole.DestructiveRole)
        dialog.addButton(QMessageBox.StandardButton.Cancel)
        dialog.exec()
        if dialog.clickedButton() != apply_button:
            return
        try:
            result = apply_remediation(
                finding,
                scanner,
                dry_run=False,
                confirmed=True,
                create_backup=False,
            )
        except RemediationError as error:
            QMessageBox.warning(self, "Remediation refused", str(error))
            return
        self._append_log(f"{finding.finding_id} masked in {finding.file_path}; no backup created.")
        self._refresh_edited_files({finding.file_path})
        QMessageBox.information(
            self,
            "Redaction complete",
            "The selected value was masked with no backup. Edited-file findings are being refreshed.",
        )

    def _export_findings(self) -> None:
        if not self._findings:
            return
        filename, _ = QFileDialog.getSaveFileName(
            self,
            "Export masked finding inventory",
            "secretsweep-findings.json",
            "JSON files (*.json)",
        )
        if not filename:
            return
        path = Path(filename)
        report = {
            "application": "SecretSweep",
            "version": __version__,
            "summary": {
                "files_discovered": self._summary.files_discovered if self._summary else 0,
                "files_scanned": self._summary.files_scanned if self._summary else 0,
                "files_skipped": self._summary.files_skipped if self._summary else 0,
                "errors": self._summary.errors if self._summary else 0,
                "cancelled": self._summary.cancelled if self._summary else False,
            },
            "findings": [finding.to_dict() for finding in self._findings],
        }
        try:
            with path.open("x", encoding="utf-8", newline="\n") as stream:
                json.dump(report, stream, indent=2, ensure_ascii=True)
                stream.write("\n")
        except FileExistsError:
            QMessageBox.warning(
                self,
                "Export not overwritten",
                "That file already exists. Choose a new path; SecretSweep does not overwrite exports.",
            )
            return
        except OSError as error:
            QMessageBox.warning(self, "Export failed", f"Could not create the report ({type(error).__name__}).")
            return
        self._append_log(f"Exported {len(self._findings)} masked findings to {path}.")
        self.status_label.setText("Masked JSON exported")

    def closeEvent(self, event) -> None:
        self._clear_unmasked_value()
        if self._update_process.state() != QProcess.ProcessState.NotRunning:
            QMessageBox.information(self, "Update in progress", "Wait for the update to finish before closing.")
            event.ignore()
            return
        if self._update_reply is not None:
            reply = self._update_reply
            self._update_reply = None
            reply.abort()
            reply.deleteLater()
        if self._worker is not None and self._worker.isRunning():
            self._close_when_done = True
            self._worker.control.cancel()
            self.status_label.setText("Cancelling scan before closing…")
            event.ignore()
            return
        self._save_timer.stop()
        self._save_settings()
        super().closeEvent(event)


def main() -> int:
    application = QApplication(sys.argv)
    application.setApplicationName("SecretSweep")
    application.setFont(QFont("Noto Sans", 10))
    application.setStyleSheet(APP_STYLE)
    window = SecretSweepWindow()
    window.show()
    return application.exec()


if __name__ == "__main__":
    raise SystemExit(main())
