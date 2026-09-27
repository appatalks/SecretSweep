# SecretSweep technical guide

[Back to the overview](README.md)

## Scanning

Scan a file or a directory from the CLI:

```sh
secretsweep scan /path/to/files
secretsweep scan /path/to/files --format json
secretsweep scan /path/to/files --exclude '*.bak' --include '*.env'
secretsweep scan /path/to/files --confidence medium --max-size 16MiB --workers 4 --fail-on high
```

Directory scans recurse by default; `--no-recursive` limits them to direct files. Common noise directories such as `.git`, `node_modules`, virtual environments, caches, and build outputs are excluded by default. Use `--no-default-excludes` to include them. Symbolic links are skipped unless `--follow-symlinks` is selected. `--max-size` accepts bytes or units such as `512KB`, `2MiB`, and `1GB`. The scanner skips binary or unsupported encodings, bounds file size, detects changes during reads, and handles inaccessible or disappearing files individually. Mounted and network filesystems can be scanned through ordinary paths; their availability and performance depend on the mount.

### Throughput controls

SecretSweep reviews a bounded initial batch of up to 256 eligible filesystem targets, then continues discovery while scanning. This avoids a second traversal and an unbounded index on large or network-mounted paths. Reads are pipelined through up to 4 threads by default with a bounded 32 MiB read-ahead budget and ordered finding output. Use `--read-workers 1` for sequential reads or `--read-workers N` to tune slow mounts; discovery remains sequential.

Detector analysis uses separate worker processes when at least two files are eligible. Auto uses up to 8 CPUs available to the process; `--workers headroom` uses `max(1, floor(0.8 x available CPUs))` so at least 20% remain outside the detector pool. Use `--workers 1` for sequential detection or `--workers N` to set a process count. Single-file scans stay in-process to avoid startup overhead. More concurrent reads can help storage latency but may slow cache-friendly files or overload a network mount. The GUI has separate read and detector controls.

## Findings and reports

Detectors cover known token formats, credential-field assignments, bearer tokens, database URLs, private-key markers, and entropy/context signals. Context-free high-entropy findings require at least 32 characters and higher entropy; checksum and digest fields, including credential-named hash fields, are excluded from that generic fallback. Compound names such as `API_TOKEN` are matched as assignments without including the field name in the maskable span. Confidence ranks pattern evidence, not credential validity: AWS access key IDs alone and bearer-like values without an Authorization header are Medium; example-style bearer values and placeholder-like database URL passwords are Low; incomplete or mismatched private-key markers are Medium and cannot be masked automatically. Use `--confidence medium` or the GUI's minimum-confidence setting to reduce low-confidence noise; higher thresholds can also hide real findings.

Reports include detector-specific masked previews, scan-scoped HMAC fingerprints, and counts of files sharing a fingerprint in that scan. Longer values show a few characters at each end; context-free entropy findings show a short prefix. Values between 8 and 15 characters show at most two leading characters; shorter values and private-key blocks remain fully hidden. Treat even partially masked reports as sensitive. Fingerprints can group matching values within a scan but are not stable between scans. Full secret plaintext is not stored in findings, normal logs, or exports.

Review states are **Needs review**, **Confirmed secret**, **False positive**, and **Intentionally retained**. They are held in the current session and included in exports; review labels do not train or suppress future scans. SecretSweep does not persist plaintext or an on-disk secret index.

JSON reports can be saved with `--output`; the CLI refuses to overwrite an existing export. For automation, `--fail-on low|medium|high` returns status 1 when a finding meets that threshold; status 2 indicates an operational error or remediation refusal.

## CLI masking

Use a finding ID from a scan. Without `--apply`, masking is a dry run:

```sh
secretsweep mask /path/to/files --finding F000001
secretsweep mask /path/to/files --finding F000001 --apply
secretsweep mask /path/to/files --finding F000001 --apply --backup
```

The CLI shows the file, finding, and redacted before/after preview. Interactive use requires typing `REDACT`; non-interactive use requires `--confirm`. Masking revalidates the file and selected finding before editing. Stale findings, symlinks, binary or unsupported text, oversized files, and unsupported formats are refused. CLI users should rescan after edits.

No backup is created by default and there is no built-in undo. Only CLI `mask --apply --backup` creates a copy containing the original secret before atomic replacement; a dry run with `--backup` creates nothing. Protect or remove backup files according to your retention policy.

## Desktop GUI

Install with `python -m pip install -e '.[gui]'`, then run `secretsweep-gui`. If the virtual environment is not activated, run `./.venv/bin/secretsweep-gui` from the project directory. Close and relaunch an existing window after code changes; controls in a running process do not update.

The **Scan** tab contains path selection, scan controls, a findings table, and **Finding details** beside the table. Select a file and then a hit to review or remediate it. **Summary Review** shows files scanned, elapsed time, high/medium/low hits, skipped files, and read errors. **Open path in terminal** opens the containing directory without clearing findings or the summary. Findings and details scroll when they exceed the available space.

The **Settings** tab contains recursive, exclusion, size, confidence, detector-worker, and read-worker options. These options persist through Qt settings; paths, findings, revealed values, and logs do not. Pausing and cancelling never change files. Cancellation promptly discards queued results, although an active detector process may briefly finish; a blocked network filesystem call cannot always be interrupted.

The **About** tab shows the installed application version and checks published releases on `appatalks/SecretSweep` when requested. A newer stable `vX.Y.Z` tag requires explicit confirmation before installing from the tagged GitHub source into the current Python environment with pip. This requires network access, pip, and Git; it does not update an editable source checkout or require elevated privileges. Keep the window open during installation and restart the app afterward. An update is not available until a GitHub release has been published.

### Reviewing a hit

The selected hit's full value appears by default in a separate read-only field after the file and finding are revalidated. Check **Mask reviewed value** to hide it; this option starts unchecked and resets for a new scan. Changing selection clears the previous plaintext before loading the next hit; closing the window clears it. **Reveal value...** also offers a temporary viewing dialog. Avoid displaying plaintext while screen sharing. Findings, normal previews, logs, and JSON exports never contain it. Changed files and symlinks are refused during review.

### Masking several hits

Check file rows on **Scan** (or use **Select visible**), then choose **Mask selected...**. With the findings table focused, Space checks or unchecks the highlighted file row. A checked file includes every hit in it, even when the table is filtered. To include just one hit, select it in Finding details and check **Include this hit in bulk mask**; partially selected files show a partial checkbox.

Review the masked before/after list and file/hit totals. The selected-hit details explain static masking restrictions; bulk masking reports blocked counts before preview and warns if selected hits are hidden by current filters. Applying requires confirmation and, for multiple files, an additional confirmation. The operation preflights all selected findings and files and refuses stale, overlapping, unsafe, or unsupported targets before writing. The GUI never creates backups and cannot undo a confirmed mask. Each file is replaced atomically, but multiple files are **not** one atomic transaction: if a later file fails, earlier ones may already have changed. After success, the GUI rechecks only the edited files in the background and updates their findings; other files stay actionable. If a recheck fails, stale findings from edited files are removed. Existing backups from earlier runs are not deleted automatically.

## Format limits

Remediation replaces only selected values in a curated set of text formats, including common source and web files, Terraform/HCL, shell and PowerShell files, configuration dotfiles such as `.npmrc` and `.netrc`, and extensionless `credentials` files. A verified, complete private-key block in another extensionless file can also be masked. Other extensionless files and unknown formats are refused. JSON-derived notebook and line formats remain unsupported: an apparent text match alone cannot guarantee a safe replacement in those containers. Scanning never triggers remediation.

## Releasing

The current source version is `0.0.2` in package metadata, the CLI, the About tab, and JSON exports. After merging the release contents, publish a GitHub release tagged `v0.0.2` from that commit to make it discoverable by the update check. Pushing a branch or changing the version locally does not publish a release or modify an existing installation.

## Tests and benchmarks

Run the tests with:

```sh
python -m unittest discover -s tests -v
```

With the development dependencies installed (`python -m pip install -e '.[dev,gui]'`), the full pytest suite can also be run with `python -m pytest -q`. On a headless Linux system, set `QT_QPA_PLATFORM=offscreen` for GUI tests.

To compare complete scan throughput with disposable synthetic files on the project filesystem:

```sh
python benchmarks/scan_throughput.py --fixture-dir . --repeats 5
python benchmarks/scan_throughput.py --fixture-dir . --repeats 5 --read-workers 1
```

The benchmark checks that every fixture is scanned and reports median times for 1, 2, 4, 8, and headroom detector workers. Compare the commands to measure automatic versus sequential file reads. It does not scan real credentials. Cache-friendly results may differ from network mounts or cold storage, so no single setting is always fastest.