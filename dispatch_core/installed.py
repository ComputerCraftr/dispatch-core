# SPDX-License-Identifier: BSD-3-Clause
"""Installed commands use the immutable final interpreter, never a staging path."""

import shlex
from collections.abc import Callable
from pathlib import Path


def launcher(final: Path) -> bytes:
    python = shlex.quote(str(final / "bin/python"))
    return f'#!/bin/sh\nexec {python} -IBu -m dispatch_core.cli "$@"\n'.encode()


def headless_launcher(final: Path) -> bytes:
    """Forward the single configured argument to the immutable interpreter."""
    python = shlex.quote(str(final / "bin/python"))
    return f'#!/bin/sh\nexec {python} -IBu -m dispatch_core.headless "$@"\n'.encode()


def verify_headless_launcher(final: Path) -> None:
    """Refuse an old or modified version lacking the required immutable wrapper."""
    import os
    import stat

    path = final / "bin/dispatch-headless"
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
        or not info.st_mode & 0o100
        or info.st_nlink != 1
        or path.read_bytes() != headless_launcher(final)
    ):
        raise ValueError("missing or modified headless launcher")


def callbacks(
    home: Path,
    config: Path,
    data: Path,
    state: Path,
    service: Path,
    final: Path,
    root: str,
) -> dict[Path, bytes]:
    """Render the optional owner-selected launchd jobs and private wake policy."""
    import json
    import plistlib

    if not Path(root).is_absolute() or Path(root).resolve(strict=True) != Path(root):
        raise ValueError("invalid headless journal root")
    policy = config / "armed-wake.json"
    headless = config / "headless.json"
    wrapper = final / "bin/dispatch-headless"
    python = final / "bin/python"
    env = ["/usr/bin/env", "-i", "HOME=" + str(home), "PATH=/usr/bin:/bin"]

    def job(label: str, command: list[str]) -> dict[str, object]:
        return {
            "Label": label,
            "ProgramArguments": [*env, *command],
            "RunAtLoad": True,
            "StandardErrorPath": str(state / (label + ".log")),
            "StandardOutPath": str(state / (label + ".log")),
        }

    wake = job(
        "org.dispatch-core.headless-wake",
        [
            str(python),
            "-IBu",
            "-m",
            "dispatch_core.wake",
            "--serve",
            "--config",
            str(policy),
        ],
    )
    wake["KeepAlive"] = {"SuccessfulExit": False}
    approval = job(
        "org.dispatch-core.approved-targets",
        [str(python), "-IBu", "-m", "dispatch_core.approval", str(headless)],
    )
    approval["WatchPaths"] = [str(config / "approved"), str(data / "intake")]
    return {
        policy: (
            json.dumps(
                {
                    "schema": "dispatch-wake-v1",
                    "continuation_config": str(headless),
                    "root": root,
                    "timeout": 180,
                    "retry_seconds": 15,
                    "notice_owner": "local",
                    "argv": [str(wrapper), str(headless)],
                },
                sort_keys=True,
            )
            + "\n"
        ).encode(),
        service / "org.dispatch-core.headless-wake.plist": plistlib.dumps(
            wake, sort_keys=True
        ),
        service / "org.dispatch-core.approved-targets.plist": plistlib.dumps(
            approval, sort_keys=True
        ),
    }


def service_down(service: Path, data: Path, platform: str, supervise: object) -> None:
    """Require every managed launchd role or runit service to be stopped."""
    from collections.abc import Callable
    from typing import cast

    run = cast(Callable[..., tuple[int, bytes]], supervise)
    if platform == "darwin":
        status, output = run(["/bin/launchctl", "list"], home=data)
        if status != 0:
            raise ValueError("launchd state is unknown")
        labels = {
            "org.dispatch-core.service",
            "org.dispatch-core.headless-wake",
            "org.dispatch-core.approved-targets",
        }
        if any(
            line.split()[-1:] and line.split()[-1] in labels
            for line in output.decode("utf-8").splitlines()
        ):
            raise ValueError("managed launchd service must be stopped")
    elif platform == "linux":
        if not (service / "run").exists():
            if (service / "supervise").exists():
                raise ValueError("unrecognized runit supervision state")
            return
        status, output = run(["/usr/bin/sv", "status", str(service)], home=data)
        if status != 0 or not output.startswith(b"down:"):
            raise ValueError("managed runit service must be confirmed down")
    else:
        raise ValueError("unsupported platform")


def _tls_environment(
    policy: dict[str, object], state: Path
) -> tuple[list[str], dict[Path, bytes]]:
    from . import hybrid

    extra: dict[Path, bytes] = {}
    environment: list[str] = []
    if hybrid.required(policy):
        profile = state / "dispatch-openssl.cnf"
        extra[profile] = hybrid.PROFILE
        environment.append("OPENSSL_CONF=" + str(profile))
    return environment, extra


def service_files(
    home: Path,
    platform: str,
    config: Path,
    data: Path,
    state: Path,
    service_dir: Path,
    python: Path,
    final: Path,
    reader: Callable[[Path], dict[str, object]],
) -> dict[Path, bytes]:
    import plistlib
    import shlex

    # Pin the environment directory. Resolving bin/python itself would
    # escape the venv and lose its installed capability modules.
    if python not in (data / "venv/bin/python", final / "bin/python"):
        raise ValueError("service interpreter is outside the selected environment")
    python = final / "bin/python"
    cfg = config / ("receive.json" if platform == "darwin" else "worker.json")
    policy = reader(cfg)
    command = [str(python), "-IBu", "-m", "dispatch_core.cli", "--config", str(cfg)]
    if platform == "linux" and (
        (config / "poller.json").exists() or (config / "poller.json").is_symlink()
    ):
        policy = reader(config / "poller.json")
        command = [
            str(python),
            "-IBu",
            "-m",
            "dispatch_core.poller",
            "--config",
            str(config / "poller.json"),
        ]
    else:
        command += ["receive"] if platform == "darwin" else ["worker", "--serve"]
    environment, extra = _tls_environment(policy, state)
    if platform == "darwin":
        from .launchd import template

        document = plistlib.loads(
            template(
                "org.dispatch-core.service", python, python, cfg, state / "service.log"
            )
        )
        document["ProgramArguments"] = [
            "/usr/bin/env",
            "-i",
            "HOME=" + str(home),
            "PATH=/usr/bin:/bin",
            "PYTHONDONTWRITEBYTECODE=1",
            *environment,
            *command,
        ]
        result = {
            service_dir / ("org.dispatch-core.service" + ".plist"): plistlib.dumps(
                document, sort_keys=True
            )
        }
        headless = config / "headless.json"
        if headless.exists() or headless.is_symlink():
            root = reader(headless).get("root")
            if not isinstance(root, str):
                raise ValueError("invalid headless root")
            result.update(
                callbacks(
                    home,
                    config,
                    data,
                    state,
                    service_dir,
                    final,
                    root,
                )
            )
        return result | extra
    run = (
        "#!/bin/sh\numask 077\nexec /usr/bin/env -i "
        + " ".join(
            shlex.quote(arg)
            for arg in [
                "HOME=" + str(home),
                "PATH=/usr/bin:/bin",
                *environment,
                *command,
            ]
        )
        + "\n"
    )
    service = (
        str(service_dir)
        .replace("%", "%%")
        .replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("$", "\\$")
        .replace("`", "\\`")
    )
    desktop = (
        '[Desktop Entry]\nType=Application\nName=Dispatch Core\nTerminal=false\nExec=/usr/bin/runsv "'
        + service
        + '"\n'
    )
    result = {service_dir / "run": run.encode(), **extra}
    tree = home / "service/dispatch-core"
    desktop_path = config.parent / "autostart/dispatch-core.desktop"
    if tree.exists() or tree.is_symlink():
        if not tree.is_symlink() or tree.resolve(strict=True) != service_dir:
            raise ValueError("unrecognized supervision tree entry")
        if desktop_path.exists() or desktop_path.is_symlink():
            raise ValueError("both supervision tree and desktop autostart exist")
    else:
        result[desktop_path] = desktop.encode()
    return result
