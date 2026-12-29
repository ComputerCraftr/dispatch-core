# SPDX-License-Identifier: BSD-3-Clause
"""Private scratch and explicitly verified orphan controls."""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import cast
from unittest.mock import patch

from dispatch_core import cli, scratch
from dispatch_core.host_lease import linux_reaper
from dispatch_core.worker import Claim, Worker


class ScratchTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "linux", "requires child adoption")
    def test_sweep_after_killed_owner_and_adopted_child(self) -> None:
        self.assertTrue(linux_reaper.acquire())
        self.addCleanup(linux_reaper.restore)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            worker = Worker(root, {"hold": lambda _p, _c: b"ok"})
            worker.enqueue("adoption", "hold", b"input")
            with subprocess.Popen(
                [
                    sys.executable,
                    "-B",
                    str(Path(__file__).with_name("scratch_owner.py")),
                    str(root),
                ],
                env={
                    **os.environ,
                    "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
                },
                stdout=subprocess.PIPE,
            ) as owner:
                assert owner.stdout is not None
                child, name, pid = json.loads(owner.stdout.readline())
                directory = Path(name)
                self.assertEqual(pid, owner.pid)
                owner.kill()
                owner.wait(timeout=10)
                self.assertEqual(os.waitpid(child, os.WNOHANG), (0, 0))
                try:
                    self.assertEqual(
                        scratch.sweep_verified(worker, lambda _: False), (0, 1)
                    )
                    self.assertTrue(directory.exists())
                finally:
                    os.kill(child, signal.SIGKILL)
                    reaped, status = os.waitpid(child, 0)
                self.assertEqual(os.waitstatus_to_exitcode(status), -signal.SIGKILL)
                self.assertEqual(
                    scratch.sweep_verified(
                        worker,
                        lambda c: (
                            c.pid == pid
                            and reaped == child
                            and not linux_reaper.has_children()
                        ),
                    ),
                    (1, 0),
                )
                self.assertFalse(directory.exists())
                self.assertEqual(worker.result("adoption"), ("queued", None))
                self.assertEqual(scratch.sweep_verified(worker, lambda _: True), (0, 0))

    def test_sigkill_orphan_requires_fence_and_independent_retirement(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            worker = Worker(root, {"fixture": lambda _p, _c: b"ok"})
            worker.enqueue("one", "fixture", b"x")
            # This surviving supervisor directly owns and reaps the controlled dummy.
            dummy = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(60)"]
            )
            script = """import json,sys,time\nfrom dataclasses import asdict\nfrom pathlib import Path\nfrom dispatch_core.host_lease import linux_reaper
from dispatch_core.worker import Worker\nfrom dispatch_core import cli, scratch\nw=Worker(Path(sys.argv[1]), {"fixture":lambda p,c:b"ok"})\nclaim,_,_=w._claim()\nd,r=scratch.create(w.root,claim,Path(sys.argv[2]))\nprint(json.dumps({"claim":asdict(claim),"directory":str(d),"record":str(r)}),flush=True)\ntime.sleep(60)\n"""
            owner = subprocess.Popen(
                [sys.executable, "-B", "-c", script, str(root), os.getcwd()],
                stdout=subprocess.PIPE,
                text=True,
            )
            try:
                assert owner.stdout is not None
                data = json.loads(owner.stdout.readline())
                claim = Claim(**data["claim"])
                directory, record = Path(data["directory"]), Path(data["record"])
                owner.send_signal(signal.SIGKILL)
                owner.wait(timeout=10)
                with self.assertRaises(ValueError):
                    scratch.retry_retired(
                        worker, claim, directory, record, lambda _: False
                    )
                self.assertTrue(directory.exists())
                with self.assertRaises(ValueError):
                    scratch.retry_retired(
                        worker,
                        replace(claim, nonce="f" * 48),
                        directory,
                        record,
                        lambda _: True,
                    )
                for stale in (
                    replace(claim, start="stale"),
                    replace(claim, boot="stale"),
                    replace(claim, epoch=claim.epoch + 1),
                    replace(claim, pid=0),
                ):
                    with self.subTest(stale=stale), self.assertRaises(ValueError):
                        scratch.retry_retired(
                            worker, stale, directory, record, lambda _: True
                        )
                self.assertTrue(directory.exists())
                dummy.terminate()
                dummy.wait(timeout=10)
                scratch.retry_retired(
                    worker,
                    claim,
                    directory,
                    record,
                    lambda seen: seen == claim and dummy.poll() is not None,
                )
                self.assertFalse(directory.exists())
                self.assertFalse(record.exists())
                self.assertTrue(record.with_suffix(".retired").is_file())
                self.assertEqual(worker.result("one"), ("queued", None))
            finally:
                if owner.poll() is None:
                    owner.kill()
                    owner.wait(timeout=10)
                if dummy.poll() is None:
                    dummy.kill()
                    dummy.wait(timeout=10)
                if owner.stdout:
                    owner.stdout.close()

    @unittest.skipUnless(sys.platform == "linux", "exclusive Linux tree retirement")
    def test_real_child_receives_private_temporary_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp).resolve()
            code = "import os; print(os.environ['TMPDIR']); assert os.environ['TMP']==os.environ['TEMP']==os.environ['TMPDIR']"
            retired: list[bool] = []
            started: list[bool] = []
            capture = cast(
                Callable[
                    [tuple[str, ...], Path, float, Path, list[bool], list[bool]], bytes
                ],
                vars(cli)["_capture"],
            )
            output = capture(
                (sys.executable, "-c", code),
                directory,
                time.monotonic() + 10,
                directory,
                retired,
                started,
            )
            self.assertEqual(output.decode().strip(), str(directory))
            self.assertEqual(started, [True])

    def test_interrupted_removal_resumes_from_intent(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            worker = Worker(root, {"fixture": lambda _p, _c: b"ok"})
            worker.enqueue("one", "fixture", b"x")
            get_claim = cast(
                Callable[[Worker], tuple[Claim, str, bytes] | None],
                vars(Worker)["_claim"],
            )
            claimed = get_claim(worker)
            assert claimed is not None
            claim = claimed[0]
            directory, record = scratch.create(root, claim, Path(os.getcwd()))
            original_remove = shutil.rmtree

            def interrupted(path: Path) -> None:
                original_remove(path)
                raise OSError("simulated crash after removal")

            with patch("dispatch_core.scratch.shutil.rmtree", side_effect=interrupted):
                with self.assertRaises(OSError):
                    scratch.retire(root, claim, directory, record)
            self.assertEqual(scratch.sweep_verified(worker), (0, 1))
            self.assertTrue(record.with_suffix(".intent").exists())
            self.assertFalse(record.with_suffix(".retired").exists())
            with patch("dispatch_core.worker.os.kill", side_effect=ProcessLookupError):
                self.assertEqual(scratch.sweep_verified(worker), (1, 0))
            self.assertEqual(worker.result("one"), ("running", None))
            self.assertTrue(record.with_suffix(".retired").exists())
            self.assertFalse(record.exists())

    def test_receipt_history_does_not_count_as_active_journals(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            worker = Worker(root, {"fixture": lambda _p, _c: b"ok"})
            history = [root / f"{n}.retired" for n in range(4100)]
            with patch.object(Path, "iterdir", return_value=iter(history)):
                self.assertEqual(
                    scratch.sweep_verified(worker, lambda _: False), (0, 0)
                )

    def test_create_failure_removes_unpublished_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            worker = Worker(root, {"fixture": lambda _p, _c: b"ok"})
            worker.enqueue("one", "fixture", b"x")
            get_claim = cast(
                Callable[[Worker], tuple[Claim, str, bytes] | None],
                vars(Worker)["_claim"],
            )
            claimed = get_claim(worker)
            assert claimed is not None
            (root / "scratch-records").mkdir(mode=0o700)
            directory = root / "dispatch-task-fixture"
            directory.mkdir(mode=0o700)
            with (
                patch(
                    "dispatch_core.scratch.tempfile.mkdtemp",
                    return_value=str(directory),
                ),
                patch("dispatch_core.scratch.os.open", side_effect=OSError("injected")),
                self.assertRaises(OSError),
            ):
                scratch.create(root, claimed[0], Path(os.getcwd()))
            self.assertFalse(directory.exists())
            self.assertEqual(list((root / "scratch-records").iterdir()), [])

    def test_untrusted_entries_refuse_deletion(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            worker = Worker(root, {"fixture": lambda _p, _c: b"ok"})
            worker.enqueue("one", "fixture", b"x")
            get_claim = cast(
                Callable[[Worker], tuple[Claim, str, bytes] | None],
                vars(Worker)["_claim"],
            )
            result = get_claim(worker)
            assert result is not None
            claim = result[0]
            directory, record = scratch.create(root, claim, Path(os.getcwd()))
            self.assertEqual(scratch.sweep_verified(worker, lambda _: True), (0, 1))
            self.assertTrue(directory.exists())
            with self.assertRaises(ValueError):
                worker.retry(replace(claim, pid=0), verify_retired=lambda _: True)
            link = directory / "unknown"
            link.symlink_to(root)
            with self.assertRaises(ValueError):
                scratch.retire(root, claim, directory, record)
            self.assertTrue(directory.exists())
            link.unlink()
            scratch.retire(root, claim, directory, record)
