# SecretSweep Development

- Keep scanning read-only. Never modify a file as a side effect of discovery.
- Keep CLI and GUI detection behavior in `secretsweep.scanner` and its modular detectors; do not duplicate detection logic in an interface.
- Do not include secret values in findings, logs, previews, exceptions, or exports. Keep fingerprints keyed and scoped to a single scan.
- In the GUI only, the separate selected-hit review field may show the full value by default after revalidating the file and finding. Keep the "Mask reviewed value" toggle unchecked by default; checking it clears the value. Clear plaintext on selection changes, rescans, refusal, and window close. Never store it in findings, caches, normal previews, logs, or exports.
- Remediation must revalidate the scanned file and selected finding, present a safe preview, require explicit confirmation, and use atomic per-file replacement. No backups are created by default. Only the CLI `mask --backup` flag may request one before an apply; the GUI must not create backups.
- Bulk masking must preflight every selected finding and file before writes, show file and finding counts, and require an additional confirmation for multiple files. Without a backup there is no built-in undo. Never imply multi-file replacement is atomic as a group.
- Add focused tests for detector behavior, output redaction, scanner safeguards, and remediation refusal cases.
- Run the full test suite with `pytest -q` before completing changes.