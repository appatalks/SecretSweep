"""Benchmark complete read-only scans on disposable synthetic files."""

from __future__ import annotations

import argparse
from pathlib import Path
import statistics
import tempfile
from time import perf_counter

from secretsweep.models import ScanOptions
from secretsweep.scanner import SecretScanner, resolve_worker_count


WORKLOADS = (("small files", 256, 1024), ("larger files", 48, 128 * 1024))
DEFAULT_WORKERS = (1, 2, 4, 8, -1)


def create_fixtures(root: Path, count: int, size: int) -> None:
    filler = b"description = ordinary test material with no credentials\n"
    for index in range(count):
        header = f"DATABASE_PASSWORD=BenchmarkOnlyValue{index:06d}\n".encode("ascii")
        payload = (header + filler * (1 + size // len(filler)))[:size]
        (root / f"sample-{index:05d}.env").write_bytes(payload)


def measure(
    root: Path, count: int, workers: tuple[int, ...], repeats: int, read_workers: int
) -> dict[int, float]:
    elapsed: dict[int, list[float]] = {worker: [] for worker in workers}
    for repeat in range(repeats):
        order = workers if repeat % 2 == 0 else tuple(reversed(workers))
        for worker in order:
            started = perf_counter()
            summary = SecretScanner().scan(
                ScanOptions(paths=(root,), workers=worker, read_workers=read_workers)
            )
            duration = perf_counter() - started
            if summary.files_scanned != count or summary.errors or summary.cancelled:
                raise RuntimeError("Benchmark scan did not inspect every fixture")
            elapsed[worker].append(duration)
    return {worker: statistics.median(samples) for worker, samples in elapsed.items()}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--read-workers", type=int, default=0)
    parser.add_argument(
        "--fixture-dir",
        type=Path,
        help="Directory for temporary fixtures (defaults to the system temporary directory).",
    )
    arguments = parser.parse_args()
    if arguments.repeats < 1:
        parser.error("--repeats must be positive")
    if arguments.read_workers < 0:
        parser.error("--read-workers must be zero (automatic) or greater")

    with tempfile.TemporaryDirectory(
        prefix=".secretsweep-benchmark-", dir=arguments.fixture_dir
    ) as temporary:
        for label, count, size in WORKLOADS:
            root = Path(temporary) / label.replace(" ", "-")
            root.mkdir()
            create_fixtures(root, count, size)
            timings = measure(root, count, DEFAULT_WORKERS, arguments.repeats, arguments.read_workers)
            print(
                f"{label}: {count} files, {size} bytes/file, {arguments.repeats} runs per setting, "
                f"read workers: {arguments.read_workers or 'auto (up to 4)'}"
            )
            for workers, elapsed in sorted(timings.items(), key=lambda pair: pair[1]):
                preset = "headroom" if workers == -1 else str(workers)
                print(
                    f"  {preset:>8} ({resolve_worker_count(workers):>2} processes): "
                    f"{elapsed:.3f}s median, {count / elapsed:.0f} files/s"
                )


if __name__ == "__main__":
    main()