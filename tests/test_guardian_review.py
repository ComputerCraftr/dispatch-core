# SPDX-License-Identifier: BSD-3-Clause
"""Protected review uses only separately enrolled and captured inputs."""

import hashlib
import os
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from dispatch_core import guardian_review as review
from verified_tooling.git_support import guardian_observer as observer
from verified_tooling.git_support.source_revision import wire
from verified_tooling.process import guardian_service as service


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


class GuardianReviewTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "results").mkdir()
        self.request = wire(
            {
                "source": "1" * 40,
                "tree": "2" * 40,
                "base": "3" * 40,
                "pin": "4" * 40,
                "root": "/source",
                "scratch": "/scratch",
                "sessions": ["One"],
                "threads": 4,
                "session_timeout": 300,
                "timeout": 680,
            }
        )
        self.permit = service.Permit(
            "a" * 64,
            1,
            "boot",
            123,
            456,
            digest(self.request),
            time.monotonic_ns() + 10**10,
            "b" * 64,
            "c" * 64,
        )
        (self.root / "boot").write_text("boot")
        (self.root / "observations").mkdir()
        self.enterContext(patch.object(service, "BOOT", self.root / "boot"))
        self.deps, self.kernel, self.afp = b"deps", b"kernel", b"afp"
        self.scope: dict[str, object] = {
            "source": "1" * 40,
            "tree": "2" * 40,
            "base": "3" * 40,
            "pin": "4" * 40,
            "dependencies_sha256": digest(self.deps),
            "sessions": [{"name": "One", "theories": ["One.A"]}],
        }
        self.observation: dict[str, object] = {
            "request_sha256": self.permit.request,
            "task": self.permit.task,
            "generation": 1,
            "runtime_sha256": self.permit.runtime,
            "snapshot_sha256": self.permit.snapshot,
            "dependencies_sha256": digest(self.deps),
            "dependency_exit": 0,
            "sessions": [
                {
                    "name": "One",
                    "kernel_theories": ["One.A"],
                    "afp_theories": ["One.A"],
                    "kernel_exit": 0,
                    "afp_exit": 0,
                    "afp_findings": 0,
                    "kernel_capture_sha256": digest(self.kernel),
                    "afp_capture_sha256": digest(self.afp),
                }
            ],
        }
        self.stack = self.enterContext(
            patch.multiple(service, STATE=self.root, SLOT=self.root / "slot")
        )
        self.enterContext(patch.object(review, "SCOPE", self.root / "scopes"))
        self.enterContext(patch.object(service, "trusted"))
        self.enterContext(patch.object(service, "permit", return_value=self.permit))
        self.enterContext(patch.object(os, "geteuid", return_value=0))
        self.enterContext(patch.object(os, "chown"))
        self.enterContext(patch.object(review, "_stage"))
        self.accept = self.enterContext(patch.object(service, "accept_review"))
        self.enterContext(patch.object(review, "_document", side_effect=self.document))
        self.enterContext(patch.object(review, "_read", side_effect=self.read))

    def document(self, path: Path) -> dict[str, object]:
        if path == self.root / "scopes" / ("1" * 40):
            return self.scope
        if (
            path
            == self.root / "observations" / self.permit.request / "observation.json"
        ):
            return self.observation
        raise FileNotFoundError(path)

    def read(self, path: Path, _limit: int) -> bytes:
        if path == self.root / "slot/input/request":
            return self.request
        if path.parent == self.root / "observations" / self.permit.request:
            return {
                "dependencies": self.deps,
                "0.kernel": self.kernel,
                "0.afp": self.afp,
            }[path.name]
        raise FileNotFoundError(path)

    def test_protected_complete_capture_accepts_once(self) -> None:
        review.require_scope(self.request)
        review.review(self.permit, 42)
        self.accept.assert_called_once()
        self.assertEqual(self.accept.call_args.args, (self.permit,))
        with self.assertRaises(FileExistsError):
            review.review(self.permit, 42)

    def test_bad_scope_and_capture_refuse(self) -> None:
        for changed in ("tree", "pin", "base"):
            with self.subTest(field=changed):
                old = self.scope[changed]
                self.scope[changed] = "9" * 40
                with self.assertRaises(ValueError):
                    review.require_scope(self.request)
                self.scope[changed] = old
        self.scope["sessions"] = [{"name": "Other", "theories": ["One.A"]}]
        with self.assertRaises(ValueError):
            review.require_scope(self.request)
        self.scope["sessions"] = [{"name": "One", "theories": ["One.A"]}]
        self.observation["generation"] = 2
        with self.assertRaises(ValueError):
            review.review(self.permit, 42)
        self.observation["generation"] = 1
        self.afp = b"altered"
        with self.assertRaises(ValueError):
            review.review(self.permit, 42)
        self.accept.assert_not_called()

    def native(self) -> observer.Observation:
        p = self.permit
        row = observer.SessionObservation(
            "One",
            ("One.A",),
            ("One.A",),
            0,
            0,
            0,
            digest(self.kernel),
            digest(self.afp),
        )
        return observer.Observation(
            p.request,
            p.task,
            p.generation,
            p.runtime,
            p.snapshot,
            digest(self.deps),
            0,
            (row,),
        )

    def test_native_publish_once_without_accepting(self) -> None:
        target = self.root / "observations" / self.permit.request

        def publish() -> None:
            review.publish_native(
                self.permit, self.native(), self.deps, iter([(self.kernel, self.afp)])
            )

        publish()
        with self.assertRaises(FileExistsError):
            publish()
        self.assertEqual(
            (target / "observation.json").read_bytes(), wire(self.observation)
        )
        self.assertEqual((target / "0.kernel").read_bytes(), self.kernel)
        self.assertEqual((target / "0.afp").read_bytes(), self.afp)
        self.accept.assert_not_called()

    def test_native_bad_generation_and_corrupt_capture_do_not_commit(self) -> None:
        target = self.root / "observations" / self.permit.request
        with self.assertRaises(ValueError):
            review.publish_native(
                self.permit, replace(self.native(), generation=2), self.deps, iter([])
            )
        self.assertFalse(target.exists())
        with self.assertRaisesRegex(ValueError, "invalid native capture"):
            review.publish_native(
                self.permit, self.native(), self.deps, iter([(self.kernel, b"wrong")])
            )
        self.assertFalse((target / "observation.json").exists())
        self.accept.assert_not_called()

    def test_revoked_before_native_commit_holds_raw_evidence(self) -> None:
        target = self.root / "observations" / self.permit.request
        with patch.object(
            service, "permit", side_effect=[self.permit, PermissionError("revoked")]
        ):
            with self.assertRaisesRegex(PermissionError, "revoked"):
                review.publish_native(
                    self.permit,
                    self.native(),
                    self.deps,
                    iter([(self.kernel, self.afp)]),
                )
        self.assertEqual((target / "dependencies").read_bytes(), self.deps)
        self.assertFalse((target / "observation.json").exists())
        self.accept.assert_not_called()
