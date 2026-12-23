"""Run the Python version of Speakeasy on a corpus and keep the JSON reports, for compare.py."""

import argparse
import concurrent.futures
import gzip
import hashlib
import json
import lzma
import os
import subprocess
import sys
import time
from pathlib import Path

LIMITS = ["--limits-instructions", "3000000", "--limits-per-run-time", "0", "--no-auto-mount"]


def read_sample(path: Path) -> bytes:
    data = path.read_bytes()
    return lzma.decompress(data) if path.suffix == ".xz" else data


def get_pe_kind(data: bytes) -> str | None:
    """Get "native" for a PE file that Speakeasy can emulate, else None."""
    if data[:2] != b"MZ" or len(data) < 0x40:
        return None
    nt = int.from_bytes(data[0x3C:0x40], "little")
    if data[nt : nt + 4] != b"PE\0\0":
        return None
    machine = int.from_bytes(data[nt + 4 : nt + 6], "little")
    return "native" if machine in (0x14C, 0x8664) else None


def collect_samples(sources: list[Path], corpus: Path) -> list[Path]:
    """Copy each distinct PE file of the sources to the corpus, named by its SHA-256."""
    corpus.mkdir(parents=True, exist_ok=True)
    for source in sources:
        for path in sorted(source.rglob("*")):
            if ".git" in path.parts or path.is_symlink() or not path.is_file():
                continue
            try:
                data = read_sample(path)
            except (OSError, lzma.LZMAError):
                continue
            if get_pe_kind(data) is None:
                continue
            target = corpus / hashlib.sha256(data).hexdigest()
            if not target.exists():
                target.write_bytes(data)
    return sorted((p for p in corpus.iterdir()), key=lambda p: p.stat().st_size)


def run_sample(command: list[str], sample: Path, out: Path, timeout: float) -> dict:
    result = out / f"{sample.name}.json.gz"
    meta_path = out / f"{sample.name}.meta"
    if meta_path.exists():
        return json.loads(meta_path.read_text())
    report = out / f"{sample.name}.tmp"
    start = time.monotonic()
    try:
        done = subprocess.run(
            [*command, "-t", str(sample), "-o", str(report), "--no-mp", *LIMITS],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=timeout,
            env={**os.environ, "PYTHONHASHSEED": "0"},
        )
        meta = {"sample": sample.name, "exit": done.returncode, "stderr": done.stderr.decode("utf-8", "replace")[-2000:]}
    except subprocess.TimeoutExpired:
        meta = {"sample": sample.name, "exit": "timeout", "stderr": ""}
    meta["seconds"] = round(time.monotonic() - start, 3)
    if report.exists():
        with gzip.open(result, "wb", compresslevel=3) as f:
            f.write(report.read_bytes())
        report.unlink()
        meta["report"] = result.name
    meta_path.write_text(json.dumps(meta))
    return meta


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", type=Path, required=True, help="Directory of the samples, named by SHA-256")
    parser.add_argument("--collect", type=Path, nargs="*", default=[], help="Directories to copy PE files from")
    parser.add_argument("--out", type=Path, required=True, help="Directory of the reports")
    parser.add_argument("--command", default=f"{sys.executable} -m speakeasy.cli", help="Speakeasy command to run")
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--timeout", type=float, default=600)
    parser.add_argument("--only", nargs="*", help="Prefixes of the SHA-256 of the samples to run")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    samples = collect_samples(args.collect, args.corpus)
    if args.only:
        samples = [s for s in samples if any(s.name.startswith(p) for p in args.only)]
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        jobs = [pool.submit(run_sample, args.command.split(), s, args.out, args.timeout) for s in samples]
        for n, job in enumerate(concurrent.futures.as_completed(jobs), 1):
            meta = job.result()
            sys.stdout.write(f"{n}/{len(jobs)} {meta['sample'][:16]} exit={meta['exit']} {meta['seconds']}s\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
