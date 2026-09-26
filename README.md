# SecretSweep

![Illustration of SecretSweep scanning files and presenting redacted findings for review](assets/secretsweep-splash.png)

SecretSweep finds potential credentials in local and mounted files. The CLI and desktop GUI share one scanning engine. Scanning is read-only; masking is a separate action that requires review and confirmation.

## Get started

Requires Python 3.10 or newer. From the project directory:

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e .
secretsweep scan /path/to/files
```

For the desktop GUI, install the optional dependency and launch it:

```sh
python -m pip install -e '.[gui]'
secretsweep-gui
```

## Scan and review

Scan one file or a directory. Directory scans recurse by default. For example:

```sh
secretsweep scan /path/to/files --format json
secretsweep scan /path/to/files --confidence medium
```

The GUI groups findings by file on the **Scan** tab, shows a **Summary Review**, keeps scan controls in **Settings**, and shows the version and update check in **About**. Confidence is a heuristic: review findings before acting on them. Reports and exports contain masked previews, not full secret values. The GUI's selected-hit review field displays the full value by default after revalidation; avoid leaving it visible while screen sharing.

## Mask deliberately

Use a finding ID from a scan. The first command previews a redacted edit without changing the file; the second requires explicit confirmation before applying it:

```sh
secretsweep mask /path/to/files --finding F000001
secretsweep mask /path/to/files --finding F000001 --apply
```

**No backup is created by default, and there is no built-in undo.** Only CLI `mask --apply --backup` creates a backup of the original file; the GUI never creates backups. Remediation revalidates the file and finding and refuses unsafe or unsupported targets. Never treat a finding as an instruction to mask without reviewing it.

## Documentation

- [Technical guide](readme-2.md): scan options, detectors, GUI workflow, remediation safeguards, and limitations.
- [Tests and benchmarks](readme-2.md#tests-and-benchmarks): validation and performance commands.
