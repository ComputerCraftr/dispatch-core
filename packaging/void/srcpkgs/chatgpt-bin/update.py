#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Check the signed ChatGPT release index or explicitly verify, update or build.

Checking and updating the template require Python 3.10+, curl and GnuPG on
Unix. Builds require x86_64 glibc Void. Installation is a separate XBPS operation.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
from dataclasses import dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory

TEMPLATE = Path(__file__).resolve().with_name("template")
ROOT = TEMPLATE.parents[2]
HOST = ROOT / "hostdir"
REPO = HOST / "binpkgs/nonfree"
BASE = "https://persistent.oaistatic.com/codex-app-prod/linux/arch"
KEY = "3BFA0E4AE8B8CC16A2D9BA684A3B4A566C4660E4"
VERSION = r"[0-9]+(?:\.[0-9]+)+"


@dataclass(frozen=True, order=True)
class Release:
    version: tuple[int, ...]
    revision: int

    @classmethod
    def parse(cls, value: str) -> Release:
        match = re.fullmatch(rf"({VERSION})[-_]([1-9][0-9]*)", value)
        if not match:
            raise ValueError(f"Unsupported ChatGPT release {value!r}")
        return cls(tuple(map(int, match[1].split("."))), int(match[2]))

    @property
    def number(self) -> str:
        return ".".join(map(str, self.version))

    @property
    def package(self) -> str:
        return f"chatgpt-bin-{self.number}_{self.revision}"

    @property
    def archive(self) -> str:
        return f"chatgpt-bin-{self.number}-{self.revision}-x86_64.pkg.tar.zst"


def download(remote: str, destination: Path, *, progress: bool = False) -> None:
    # curl's standard meter includes transferred bytes, rate, elapsed time and ETA.
    if progress:
        print(
            f"Downloading {destination.name}. Retrying up to twice if the transfer "
            "stays below 1 KiB/s for 60 seconds.",
            flush=True,
        )
    subprocess.run(
        [
            "curl",
            "--disable",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--fail",
            "--max-time",
            "900",
            "--connect-timeout",
            "15",
            "--speed-limit",
            "1024",
            "--speed-time",
            "60",
            "--retry",
            "2",
            "--retry-all-errors",
            "--show-error",
            *([] if progress else ["--silent"]),
            "--output",
            destination,
            f"{BASE}/{remote}",
        ],
        check=True,
    )


def gpg_command(stage: Path) -> list[str]:
    return [
        "gpg",
        "--homedir",
        str(stage),
        "--batch",
        "--no-auto-key-retrieve",
        "--no-auto-key-import",
    ]


def verified_index(stage: Path) -> tuple[Release, str]:
    print("Checking OpenAI's signed release index...", flush=True)
    key = stage / "key.gpg"
    download("26.1201.41126/repository-signing-key.gpg", key)
    gpg = gpg_command(stage)
    listing = subprocess.check_output(
        [*gpg, "--with-colons", "--show-keys", key], text=True
    )
    primary = False
    fingerprints: list[str] = []
    for line in listing.splitlines():
        fields = line.split(":")
        if fields[0] == "pub":
            primary = True
        elif primary and fields[0] == "fpr":
            fingerprints.append(fields[9])
            primary = False
    if fingerprints != [KEY]:
        raise ValueError("Unexpected OpenAI signing key")
    subprocess.run([*gpg, "--quiet", "--import", key], check=True)
    index = stage / "repository.db"
    download("x86_64/openai-chatgpt.db", index)
    verify(stage, "x86_64/openai-chatgpt.db", index)
    with tarfile.open(index) as db:
        entries = [
            entry
            for entry in db
            if entry.isfile() and re.fullmatch(r"chatgpt-bin-[^/]+/desc", entry.name)
        ]
        if len(entries) != 1:
            raise ValueError("Expected one ChatGPT release in the signed index")
        desc = db.extractfile(entries[0])
        if desc is None:
            raise ValueError("Missing package metadata")
        metadata = desc.read().decode()

    def field(name: str) -> str:
        values: list[str] = re.findall(rf"^%{name}%\n([^\n]+)$", metadata, re.MULTILINE)
        if len(values) != 1:
            raise ValueError(f"Expected one {name} field")
        return values[0]

    release = Release.parse(field("VERSION"))
    checksum = field("SHA256SUM")
    if field("FILENAME") != release.archive or not re.fullmatch(
        "[a-f0-9]{64}", checksum
    ):
        raise ValueError("Invalid archive name or checksum")
    return release, checksum


def verify(stage: Path, remote: str, source: Path) -> None:
    signature = stage / f"{source.name}.sig"
    download(f"{remote}.sig", signature)
    subprocess.run(
        [*gpg_command(stage), "--verify", signature, source],
        check=True,
    )


def sha256(source: Path) -> str:
    digest = hashlib.sha256()
    with source.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def cache_archive(stage: Path, release: Release, checksum: str) -> None:
    cached = HOST / "sources" / f"chatgpt-bin-{release.number}" / release.archive
    remote = f"{release.number}/x86_64/{release.archive}"
    source = cached
    if not cached.is_file() or sha256(cached) != checksum:
        source = stage / release.archive
        download(remote, source, progress=True)
        print("Checking archive checksum...", flush=True)
        if sha256(source) != checksum:
            raise ValueError("Archive checksum mismatch")
    print("Verifying archive signature...", flush=True)
    verify(stage, remote, source)
    if source != cached:
        cached.parent.mkdir(parents=True, exist_ok=True)
        source.replace(cached)


def query(*args: str) -> str:
    if not shutil.which("xbps-query"):
        return ""
    result = subprocess.run(
        ["xbps-query", *args, "-p", "pkgver", "chatgpt-bin"],
        text=True,
        capture_output=True,
        check=False,
    )
    return result.stdout.strip() if result.returncode == 0 else ""


def local_package() -> str:
    return query("-Ri", f"--repository={REPO}")


def write_template(contents: str) -> None:
    with NamedTemporaryFile("w", dir=TEMPLATE.parent, delete=False) as stream:
        temp = Path(stream.name)
        try:
            stream.write(contents)
            stream.flush()
            shutil.copymode(TEMPLATE, temp)
            temp.replace(TEMPLATE)
        finally:
            temp.unlink(missing_ok=True)


def build(stage: Path) -> None:
    master = ROOT / "masterdir-x86_64"
    legacy = ROOT / "masterdir/.xbps_chroot_init"
    if (
        not master.exists()
        and legacy.is_file()
        and legacy.read_text().strip() == "x86_64"
    ):
        master = legacy.parent
    marker = ".xbps_chroot_init"
    if (master / marker).is_file() and (
        not all(
            os.access(master / exe, os.X_OK) for exe in ("bin/bash", "bin/xbps-install")
        )
        or not all((master / d).is_dir() for d in ("etc", "var/db/xbps"))
    ):
        print(
            f"Using a temporary build root because {master} is incomplete.", flush=True
        )
        master = stage / "masterdir"
    config = ROOT / "etc/conf"
    with NamedTemporaryFile("w", dir=config.parent, prefix="conf.chatgpt-") as stream:
        if config.is_file():
            stream.write(config.read_text())
        stream.write("\nXBPS_ALLOW_RESTRICTED=yes\n")
        if shutil.which("bwrap"):
            stream.write("XBPS_CHROOT_CMD=${XBPS_CHROOT_CMD:-bwrap}\n")
        stream.flush()
        args: list[str | Path] = [
            "./xbps-src",
            "-m",
            master,
            "-H",
            HOST,
            "-c",
            Path(stream.name).name[5:],
        ]
        if not (master / marker).is_file():
            subprocess.run([*args, "binary-bootstrap"], cwd=ROOT, check=True)
        for name in ("dev", "sys", "tmp", "proc", "host", "boot", "void-packages"):
            (master / name).mkdir(exist_ok=True)
        subprocess.run([*args, "pkg", "chatgpt-bin"], cwd=ROOT, check=True)


def update(stage: Path, mode: str) -> None:
    release, checksum = verified_index(stage)
    original = TEMPLATE.read_text()
    updated = original
    previous: dict[str, str] = {}
    for name, value in (
        ("version", release.number),
        ("revision", str(release.revision)),
        ("checksum", checksum),
    ):
        pattern = rf"^{name}=(.*)$"
        matches = re.findall(pattern, original, re.MULTILINE)
        if len(matches) != 1:
            raise ValueError(f"Expected one {name} assignment in {TEMPLATE}")
        previous[name] = matches[0]
        updated = re.sub(pattern, f"{name}={value}", updated, flags=re.MULTILINE)
    current = Release.parse(f"{previous['version']}_{previous['revision']}")
    installed = query()
    available = local_package()
    target = release.package
    print(
        f"Upstream: {target}\nTemplate: {current.package}\nLocal package: {available or 'none'}"
        f"\nInstalled: {installed or 'none'}",
        flush=True,
    )
    if mode == "check":
        return
    if current > release:
        raise ValueError("Signed repository would downgrade the template")
    if mode not in {"verify-only", "template-only", "build-only"}:
        raise ValueError("Unknown operation")
    if mode == "build-only" and updated != original:
        raise ValueError("Review the new template separately before building")
    cache_archive(stage, release, checksum)
    if mode == "verify-only":
        return
    if mode == "template-only":
        if updated != original:
            write_template(updated)
        return
    package = REPO / f"{target}.x86_64.xbps"
    if os.path.lexists(package):
        raise ValueError("Use a clean builder without existing package output")
    build(stage)
    if local_package() != target or not package.is_file() or package.is_symlink():
        raise ValueError("XBPS did not register the expected package")
    print(f"Built {package} SHA256 {sha256(package)}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, epilog="Default: check the signed index only."
    )
    modes = parser.add_mutually_exclusive_group()
    for option, help_text in (
        ("check", "Report versions only"),
        (
            "verify-only",
            "Check and cache the signed archive without changing the template",
        ),
        (
            "template-only",
            "Verify the archive and update the template without building",
        ),
        ("build-only", "Build without installing"),
    ):
        modes.add_argument(
            f"--{option}",
            dest="mode",
            action="store_const",
            const=option,
            help=help_text,
        )
    args = parser.parse_args()
    mode: str = args.mode or "check"
    if os.geteuid() == 0:
        parser.error("Run as a regular user")
    if not (ROOT / "xbps-src").is_file() or not (ROOT / "etc").is_dir():
        parser.error("Copy the recipe to a clean void-packages checkout first")
    if mode == "build-only":
        if (
            subprocess.check_output(["xbps-uhelper", "arch"], text=True).strip()
            != "x86_64"
        ):
            parser.error("Building requires x86_64 Void with glibc")
    HOST.mkdir(exist_ok=True)
    with (HOST / ".chatgpt-update.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            parser.error("Another ChatGPT update is in progress")
        with TemporaryDirectory(dir=HOST, prefix=".chatgpt-update.") as stage:
            update(Path(stage), mode)


def terminate(signum: int, frame: object) -> None:
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate)
    try:
        main()
    except (
        OSError,
        ValueError,
        tarfile.TarError,
        subprocess.CalledProcessError,
    ) as error:
        sys.exit(f"chatgpt-bin: {error}")
