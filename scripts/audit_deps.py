"""Audit the base and optional runtime dependencies of a built wheel."""

import argparse
import json
import sys
from email.parser import BytesParser
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
from typing import TypedDict
from zipfile import ZipFile

from packaging.utils import canonicalize_name


class Metadata(TypedDict):
    name: str
    version: str


class Distribution(TypedDict):
    metadata: Metadata


class InstallReport(TypedDict):
    install: list[Distribution]


def wheel_profile(wheel: Path) -> tuple[str, str]:
    with ZipFile(wheel) as archive:
        (member,) = (name for name in archive.namelist() if name.endswith(".dist-info/METADATA"))
        raw_metadata = archive.read(member)
    metadata = BytesParser().parsebytes(raw_metadata)
    name = str(metadata["Name"])
    extras = ",".join(metadata.get_all("Provides-Extra", ()))
    return name, f"{wheel}[{extras}]" if extras else str(wheel)


def audit(wheel_spec: str, package: str, directory: Path) -> None:
    report_file = directory / "resolution.json"
    run(
        [
            sys.executable,
            "-m",
            "pip",
            "--disable-pip-version-check",
            "install",
            "--quiet",
            "--dry-run",
            "--ignore-installed",
            "--report",
            str(report_file),
            wheel_spec,
        ],
        check=True,
    )
    report: InstallReport = json.loads(report_file.read_text())
    target = canonicalize_name(package)
    resolved = {
        canonicalize_name(item["metadata"]["name"]): item["metadata"]["version"]
        for item in report["install"]
    }
    if target not in resolved:
        raise ValueError(f"Resolution report did not include {package}.")
    del resolved[target]
    if not resolved:
        print("No runtime dependencies to audit.", flush=True)
        return

    requirements = directory / "runtime.txt"
    pins = sorted(resolved.items())
    requirements.write_text("".join(f"{name}=={version}\n" for name, version in pins))
    run(
        [
            sys.executable,
            "-m",
            "pip_audit",
            "--strict",
            "--disable-pip",
            "--no-deps",
            "--progress-spinner",
            "off",
            "-r",
            str(requirements),
        ],
        check=True,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path)
    args = parser.parse_args()
    wheel = args.wheel.resolve(strict=True)
    package, optional = wheel_profile(wheel)
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        print("Auditing base runtime dependencies.", flush=True)
        audit(str(wheel), package, directory)
        if optional != str(wheel):
            print("Auditing runtime dependencies with all optional capabilities.", flush=True)
            audit(optional, package, directory)


if __name__ == "__main__":
    main()
