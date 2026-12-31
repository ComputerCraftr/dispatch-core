# SPDX-License-Identifier: BSD-3-Clause
"""Protected review uses only separately enrolled and captured inputs."""

import hashlib
import os
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

from dispatch_core import guardian_capture as bridge
from dispatch_core import guardian_isolation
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

    def armed(self) -> tuple[bridge.Capture, Mock, Path]:
        folder = self.root / "slot/input"
        folder.mkdir(parents=True)
        (folder / "request").write_bytes(self.request)
        (self.root / "slot/native").mkdir()
        graph = wire(
            [
                "isabelle-dependencies-v1",
                ["One"],
                [["One", list[str](), "1" * 64, [["One.A", list[str]()]]]],
            ]
        ).rstrip()
        self.scope["dependencies_sha256"] = digest(graph)
        uuid = "4efed636-41ee-4724-a3ac-329a48381f02"
        packet = wire(
            [
                "isabelle-target-v1",
                "One",
                uuid,
                0,
                list(bridge.MANDATORY),
                0,
                0,
                [["One.A", "a" * 64, "b" * 64, list[str]()]],
            ]
        ).rstrip()
        peer = Mock(spec=bridge.Verifier)
        peer.result.return_value = bridge.NativeResult(graph, 0, ((uuid, packet),))
        peer.read_build_uuid.return_value = uuid
        fence = self.permit.request.encode() + b":" + b"8" * 64
        self.enterContext(
            patch.object(service, "running_execution", return_value=fence)
        )
        self.enterContext(
            patch.object(service, "retired_execution", return_value=fence)
        )
        self.authenticate = Mock(return_value=os.getuid())
        self.enterContext(
            patch.object(
                guardian_isolation, "verifier_command", return_value=("fixed",)
            )
        )
        capture = bridge.Capture(self.permit, peer, self.authenticate, os.getuid())
        database = self.root / "slot/native" / (self.permit.task + "-1") / "One.db"
        peer.arm.assert_called_once_with(
            ("fixed",), capture.session_setup, capture.seal, ("One",), self.authenticate
        )
        source = self.root / "export"
        raw = b"private record"
        source.write_bytes(raw)
        stream = self.enterContext(source.open("rb"))
        peer.database.return_value = stream.fileno(), digest(raw)
        return capture, peer, database

    def test_live_setup_to_retired_private_database(self) -> None:
        capture, peer, db = self.armed()
        capture.session_setup("One")
        capture.seal()
        peer.read_build_uuid.assert_called_once()
        self.assertEqual(db.read_bytes(), b"private record")
        self.assertEqual(db.stat().st_mode & 0o777, 0o400)
        self.authenticate.side_effect = PermissionError("already reaped")
        peer.reset_mock()
        capture.publish(self.permit)
        self.assertFalse(peer.mock_calls)
        self.assertTrue(
            (
                self.root / "observations" / self.permit.request / "observation.json"
            ).is_file()
        )
        self.accept.assert_not_called()
        with self.assertRaises(ValueError):
            capture.publish(self.permit)

    def test_absent_live_callback_refuses_cached_record(self) -> None:
        capture, peer, _ = self.armed()
        with self.assertRaisesRegex(ValueError, "missing fresh"):
            capture.seal()
        peer.read_build_uuid.assert_not_called()

    def test_unmatched_database_identity_blocks_publication(self) -> None:
        capture, peer, _ = self.armed()
        capture.session_setup("One")
        peer.read_build_uuid.return_value = "other"
        capture.seal()
        with self.assertRaisesRegex(ValueError, "identity mismatch"):
            capture.publish(self.permit)
        self.assertFalse(any((self.root / "observations").iterdir()))

    def test_revoked_verifier_blocks_publication(self) -> None:
        capture, _, _ = self.armed()
        capture.session_setup("One")
        self.authenticate.side_effect = [os.getuid(), PermissionError("lost peer")]
        with self.assertRaisesRegex(PermissionError, "lost peer"):
            capture.seal()
        with self.assertRaisesRegex(ValueError, "missing sealed"):
            capture.publish(self.permit)
        self.assertFalse(any((self.root / "observations").iterdir()))

    def test_stale_generation_never_queries_verifier(self) -> None:
        capture, peer, _ = self.armed()
        capture.session_setup("One")
        capture.seal()
        peer.reset_mock()
        with self.assertRaisesRegex(ValueError, "changed capture"):
            capture.publish(replace(self.permit, generation=2))
        peer.result.assert_not_called()

    def test_late_private_capture_cannot_publish(self) -> None:
        capture, _, _ = self.armed()
        capture.session_setup("One")
        with patch.object(time, "monotonic_ns", return_value=self.permit.deadline_ns):
            with self.assertRaisesRegex(ValueError, "expired"):
                capture.seal()
        self.assertFalse(any((self.root / "observations").iterdir()))

    def test_changed_retirement_rejects_native_packet(self) -> None:
        capture, _, _ = self.armed()
        capture.session_setup("One")
        capture.seal()
        with patch.object(service, "retired_execution", return_value=b"other"):
            with self.assertRaisesRegex(ValueError, "different execution"):
                capture.publish(self.permit)
        self.assertFalse(any((self.root / "observations").iterdir()))

    def test_mismatched_export_hash_holds_incomplete_copy(self) -> None:
        capture, peer, _ = self.armed()
        capture.session_setup("One")
        peer.database.return_value = (peer.database.return_value[0], "0" * 64)
        with self.assertRaisesRegex(ValueError, "changed native database"):
            capture.seal()
        peer.read_build_uuid.assert_not_called()
        with self.assertRaisesRegex(ValueError, "missing sealed"):
            capture.publish(self.permit)

    def test_database_replacement_before_retirement_blocks_review(self) -> None:
        capture, _, db = self.armed()
        capture.session_setup("One")
        capture.seal()
        old = db.with_suffix(".old")
        db.rename(old)
        db.write_bytes(old.read_bytes())
        db.chmod(0o400)
        with self.assertRaisesRegex(ValueError, "changed sealed"):
            capture.publish(self.permit)
