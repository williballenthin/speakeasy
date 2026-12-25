#!/usr/bin/env python3
"""
Build the speakeasy program with profile-guided optimization.

The script builds an instrumented program, emulates the training programs with it, and builds the program again with the
profile of these runs. It prints the path of the result.
"""

import argparse
import concurrent.futures
import logging
import lzma
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

logger = logging.getLogger(__name__)

CRATE = Path(__file__).resolve().parent.parent
TRAINING_PROGRAMS = CRATE.parent / "tests" / "bins"
EXE = ".exe" if os.name == "nt" else ""
MAX_SECONDS = 10


def get_rustc_output(*args: str) -> str:
    return subprocess.run(["rustc", *args], cwd=CRATE, check=True, capture_output=True, text=True).stdout


def get_host() -> str:
    for line in get_rustc_output("-vV").splitlines():
        if line.startswith("host: "):
            return line.removeprefix("host: ")
    raise ValueError("rustc does not report its host")


def get_profdata_tool(host: str) -> Path:
    """
    Get the path of the `llvm-profdata` that fits the compiler.

    Raises:
        FileNotFoundError: if the toolchain has no `llvm-tools` component.
    """
    sysroot = Path(get_rustc_output("--print", "sysroot").strip())
    path = sysroot / "lib" / "rustlib" / host / "bin" / f"llvm-profdata{EXE}"
    if not path.exists():
        raise FileNotFoundError(f"{path} does not exist, run: rustup component add llvm-tools")
    return path


def build(host: str, flags: str) -> Path:
    """Build the program for `host`. The explicit target keeps `flags` away from the build scripts."""
    target_dir = CRATE / "target" / "pgo"
    env = {
        **os.environ,
        "CARGO_TARGET_DIR": str(target_dir),
        "RUSTFLAGS": f"{os.environ.get('RUSTFLAGS', '')} {flags}".strip(),
    }
    command = ["cargo", "build", "--locked", "--profile", "dist", "--bin", "speakeasy", "--target", host]
    subprocess.run(command, cwd=CRATE, env=env, check=True, stdout=sys.stderr)
    return target_dir / host / "dist" / f"speakeasy{EXE}"


def write_programs(sources: list[Path], directory: Path) -> list[Path]:
    programs = []
    for index, source in enumerate(sources):
        program = directory / str(index) / source.name.removesuffix(".xz")
        program.parent.mkdir()
        data = source.read_bytes()
        program.write_bytes(lzma.decompress(data) if source.suffix == ".xz" else data)
        programs.append(program)
    return programs


def emulate(speakeasy: Path, program: Path, profiles: Path) -> None:
    """
    Emulate a program, which adds its profile to the directory `profiles`.

    Raises:
        subprocess.CalledProcessError: if the emulator fails.
    """
    report = program.parent / "report.json"
    subprocess.run(
        [speakeasy, "-t", program, "-o", report, "--limits-total-time", str(MAX_SECONDS)],
        cwd=program.parent,
        env={**os.environ, "LLVM_PROFILE_FILE": str(profiles / "%m-%p.profraw")},
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def build_with_profile(sources: list[Path]) -> Path:
    host = get_host()
    profdata_tool = get_profdata_tool(host)
    with tempfile.TemporaryDirectory(prefix="speakeasy-pgo-") as name:
        directory = Path(name)
        profiles = directory / "profiles"
        logger.info("building the instrumented program")
        instrumented = shutil.copy2(build(host, f"-Cprofile-generate={profiles}"), directory)
        inputs = directory / "programs"
        inputs.mkdir()
        programs = write_programs(sources, inputs)
        logger.info("emulating %d training programs", len(programs))
        with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as executor:
            list(executor.map(lambda program: emulate(Path(instrumented), program, profiles), programs))
        profile = directory / "speakeasy.profdata"
        subprocess.run([profdata_tool, "merge", "-o", profile, *sorted(profiles.glob("*.profraw"))], check=True)
        logger.info("building the optimized program")
        return build(host, f"-Cprofile-use={profile}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "programs",
        nargs="*",
        type=Path,
        help="training programs, which can be .xz files (default: the programs in tests/bins)",
    )
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    try:
        print(build_with_profile(args.programs or sorted(TRAINING_PROGRAMS.glob("*.xz"))))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"error: {error}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
