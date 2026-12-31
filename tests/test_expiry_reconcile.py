# SPDX-License-Identifier: BSD-3-Clause
"""Exact broker expiry, local owner fencing and durable tree evidence."""

from __future__ import annotations

import base64
import hmac
import json
import os
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import MagicMock, patch

from dispatch_core import poller, routing
from dispatch_core.worker import Budget, Worker


class ExpiryTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.broker = self.root / "broker"
        self.broker.mkdir(mode=0o700)
        self.journal = self.broker / "dispatch.sqlite"
        self.key = os.urandom(32)
        self.peer = "f" * 64
        self.binding = "e" * 64
        self.params = routing.encode(
            {
                "source": "a" * 40,
                "tree": "b" * 40,
                "pin": "c" * 40,
                "bundle": "d" * 64,
                "cpu": 1,
                "memory": 1,
                "disk": 1,
                "timeout": 30,
            }
        )
        self.lanes = ("dead-v1", "unknown-v1", "live-v1")
        self.handler = routing.handler(
            self.journal, list(self.lanes), self.key, self.peer
        )
        self.start = 1_700_000_000_000_000_000

    def create_offer(self, lane: str, ticket: str) -> routing.Offer:
        task = routing.identity(lane, ticket, self.binding, self.params)
        offer = routing.Offer(lane, ticket, task, self.binding, self.params)
        routing.queue(self.journal, offer, "policy")
        packet = routing.POLL + routing.encode(
            {
                "nonce": os.urandom(32).hex(),
                "worker": self.peer,
                "lanes": [lane],
                "bindings": [self.binding],
                "limits": [routing.digest(routing.encode([1, 1, 1, 30]))],
                "capacity": [3, 3, 3],
                "slots": 1,
            }
        )
        with patch("dispatch_core.routing.time.time_ns", return_value=self.start):
            reply = self.handler(packet)
        self.assertEqual(
            reply[:32], hmac.digest(self.key, packet + reply[32:], "sha256")
        )
        return routing.parse_offer(reply[32:])

    def expire_only_old(self, active: routing.Offer) -> None:
        body = routing.encode(
            {"offer": json.loads(routing.encode_offer(active)), "sequence": 1}
        )
        with patch(
            "dispatch_core.routing.time.time_ns",
            return_value=self.start + 30_000_000_000,
        ):
            packet = routing.HEARTBEAT + body
            self.assertEqual(
                self.handler(packet),
                hmac.digest(self.key, routing.HEARTBEAT + packet, "sha256"),
            )
        with patch(
            "dispatch_core.routing.time.time_ns",
            return_value=self.start + 46_000_000_000,
        ):
            self.assertEqual(routing.expire(self.journal), 1)

    def query(
        self, offer: routing.Offer, nonce: str = "1" * 64, *, now: int | None = None
    ) -> bytes:
        packet = routing.EXPIRY + routing.encode(
            {"offer": json.loads(routing.encode_offer(offer)), "nonce": nonce}
        )
        with patch(
            "dispatch_core.routing.time.time_ns",
            return_value=now or self.start + 46_000_000_000,
        ):
            reply = self.handler(packet)
        self.assertEqual(
            reply[:32], hmac.digest(self.key, packet + reply[32:], "sha256")
        )
        return struct.pack("!I", len(packet)) + packet + reply

    def check_isolated_refresh(
        self, worker: Worker, offers: list[routing.Offer]
    ) -> None:
        from dispatch_core import cli, setup, workloads

        config = self.root / "renew.json"
        settings = poller.Settings(
            self.root / "worker.json", self.root, self.lanes, 2, 1, 5, "a" * 64
        )
        setup.publish_file(
            config, routing.encode({"renew_lanes": list(self.lanes)}), 0o600
        )
        lane = self.lanes[2]
        contract = {"lane": lane, "revision": 2}
        path = self.root / "live.json"
        setup.publish_file(path, routing.encode(contract), 0o600)
        binding = workloads.fingerprint(contract)
        targets = {lane: dict(contract=str(path), contract_sha256=binding)}
        setup.publish_file(
            settings.worker_config,
            routing.encode(dict(root=str(worker.root), targets=targets)),
            0o600,
        )
        bindings = {self.lanes[0]: "a" * 64, self.lanes[1]: self.binding, lane: binding}
        with (
            patch.object(
                poller, "require_drained_lane", wraps=poller.require_drained_lane
            ) as drain,
            patch("dispatch_core.renewal.renew") as renew,
            patch("dispatch_core.cli.target_binding", return_value=binding),
            patch("dispatch_core.cli.configured_worker", return_value=worker),
        ):
            before = cli.routed_capacity(config)
            poller.refresh_drained_lanes(config, settings, bindings, 0, True, offers)
            renew.assert_not_called()
            deadline = poller.refresh_drained_lanes(
                config, settings, bindings, 0, False, offers
            )
            poller.refresh_drained_lanes(
                config, settings, bindings, deadline, False, offers
            )
            drain.assert_called_once_with(settings.worker_config, lane)
            renew.assert_called_once_with(config, lane, refresh=True)
            self.assertEqual(cli.routed_capacity(config), before)
            self.assertEqual(poller.pending(self.root / "poller.sqlite"), offers)

    def test_stopped_installer_quarantines_dead_legacy_owner_without_tree_proof(
        self,
    ) -> None:
        from dispatch_core import cli, database, quarantine, setup
        from dispatch_core.worker import Resources

        dead = self.create_offer(self.lanes[0], "1" * 64)
        live = self.create_offer(self.lanes[2], "2" * 64)
        self.expire_only_old(live)
        root = self.root / "worker"
        root.mkdir(mode=0o700)
        budget = Budget(max_jobs=2, cpu=2, memory=2, disk=2)
        release = threading.Event()

        def hold(payload: bytes, _claim: object) -> bytes:
            if not release.wait(30):
                raise TimeoutError("live callback did not release")
            return payload

        worker = Worker(
            root,
            {self.binding: hold},
            budget=budget,
            lease_check=lambda: None,
            lease_commit_check=lambda: None,
        )
        payload = routing.worker_input(dead.binding, dead.parameters)
        worker.enqueue(
            dead.task,
            dead.binding,
            payload,
            resources=Resources(cpu=1, memory=1, disk=1),
        )
        owner_code = """import sys
from pathlib import Path
from dispatch_core.worker import Worker,Budget
from dispatch_core import scratch
r=Path(sys.argv[1]); b=sys.argv[2]
w=Worker(r,{b:lambda p,c:p},budget=Budget(max_jobs=2,cpu=2,memory=2,disk=2),lease_check=lambda:None,lease_commit_check=lambda:None)
c,_,_=w._claim(); d,p=scratch.create(r,c,Path.cwd()); scratch.retire(r,c,d,p)
print(c.task,flush=True)
"""
        owner = subprocess.run(
            [sys.executable, "-B", "-c", owner_code, str(root), self.binding],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
            check=True,
            timeout=20,
        )
        self.assertIn(dead.task, owner.stdout)
        claim = worker.held_claim(dead.task)
        self.assertIsNotNone(claim)
        assert claim is not None
        records = root / "scratch-records"
        retired = records / (claim.nonce + ".retired")
        self.assertTrue(retired.is_file())
        self.assertFalse((records / (claim.nonce + ".tree")).exists())
        saved = retired.read_bytes()
        journal = root / "dispatch.sqlite"
        poller_journal = self.root / "poller.sqlite"
        poller.remember(poller_journal, dead)
        offers = poller.pending(poller_journal)
        self.assertEqual(offers, [dead])
        config = self.root / "poller.json"
        config.write_text(
            json.dumps({"local_pin": self.peer, "server_name": "fixture"})
        )
        config.chmod(0o600)
        connection = ("127.0.0.1", 1, None, "a" * 64, self.key)
        ack = self.query(dead)
        with database.transaction(journal) as db:
            before = db.execute(
                "SELECT phase,generation,evidence,output FROM work JOIN worker_jobs USING(id) WHERE id=?",
                (dead.task,),
            ).fetchone()
        with patch("dispatch_core.routing.sender.connection", return_value=connection):
            with (
                patch(
                    "dispatch_core.routing.lease_status", side_effect=OSError("offline")
                ),
                self.assertRaises(OSError),
            ):
                quarantine.prepare(config, worker, offers)
            forged = ack[:-1] + bytes([ack[-1] ^ 1])
            with (
                patch(
                    "dispatch_core.routing.lease_status",
                    return_value=("expired", forged),
                ),
                self.assertRaises(ValueError),
            ):
                quarantine.prepare(config, worker, offers)
            with database.transaction(journal) as db:
                self.assertEqual(
                    db.execute(
                        "SELECT route_phase,receipt_key FROM worker_jobs WHERE id=?",
                        (dead.task,),
                    ).fetchone(),
                    (None, None),
                )
        with (
            patch("dispatch_core.routing.sender.connection", return_value=connection),
            patch("dispatch_core.routing.lease_status", return_value=("expired", ack)),
        ):
            snapshot = quarantine.prepare(config, worker, offers)
            self.assertIsInstance(snapshot, tuple)
            with self.assertRaises(ValueError), setup.held_journals((journal,)):
                self.fail("default installer accepted a running claim")
            with setup.held_journals((journal,), holds=snapshot):
                pass
            with database.transaction(journal) as db:
                after = db.execute(
                    "SELECT phase,generation,evidence,output FROM work JOIN worker_jobs USING(id) WHERE id=?",
                    (dead.task,),
                ).fetchone()
                phase = db.execute(
                    "SELECT route_phase FROM worker_jobs WHERE id=?", (dead.task,)
                ).fetchone()
            self.assertEqual(after, before)
            self.assertEqual(phase, ("quarantined",))
            self.check_isolated_refresh(worker, offers)
            self.assertEqual(worker.result(dead.task), ("running", None))
            self.assertEqual(retired.read_bytes(), saved)
            self.assertFalse((records / (claim.nonce + ".tree")).exists())
            with patch("dispatch_core.cli.configured_worker", return_value=worker):
                self.assertEqual(cli.routed_capacity(config), (1, (1, 1, 1)))
            self.assertEqual(
                quarantine.prepare(
                    config,
                    Worker(
                        root,
                        {self.binding: hold},
                        budget=budget,
                        lease_check=lambda: None,
                        lease_commit_check=lambda: None,
                    ),
                    poller.pending(poller_journal),
                ),
                snapshot,
            )

            live_payload = routing.worker_input(live.binding, live.parameters)
            worker.enqueue(
                live.task,
                live.binding,
                live_payload,
                resources=Resources(cpu=1, memory=1, disk=1),
            )
            poller.remember(poller_journal, live)
            running = worker.start_once()
            assert running is not None
            live_claim, thread = running
            self.addCleanup(thread.join, 5)
            self.addCleanup(release.set)
            self.assertEqual(live_claim.task, live.task)
            with self.assertRaises(ValueError):
                quarantine.prepare(config, worker, poller.pending(poller_journal))
            self.assertEqual(worker.result(dead.task), ("running", None))
            self.assertEqual(retired.read_bytes(), saved)
            release.set()
            thread.join(5)
            self.assertFalse(thread.is_alive())

    def test_exact_expiry_is_authenticated_and_rejects_stale_results(self) -> None:
        expired = self.create_offer(self.lanes[0], "1" * 64)
        live = self.create_offer(self.lanes[2], "2" * 64)
        self.expire_only_old(live)
        self.assertNotEqual(self.query(expired), self.query(expired, "2" * 64))
        live_reply = self.query(live)
        self.assertIn(b'"state":"active"', live_reply)
        with self.assertRaises(ValueError):
            self.query(replace(expired, claim_gen=expired.claim_gen + 1))
        body = routing.encode(
            {
                "offer": json.loads(routing.encode_offer(expired)),
                "passed": True,
                "output": b"late".hex(),
            }
        )
        with self.assertRaisesRegex(ValueError, "expired"):
            self.handler(routing.RESULT + body)
        heartbeat = routing.HEARTBEAT + routing.encode(
            {"offer": json.loads(routing.encode_offer(expired)), "sequence": 2}
        )
        with self.assertRaisesRegex(ValueError, "stale heartbeat"):
            self.handler(heartbeat)

    def test_missing_or_unauthenticated_status_never_launches_and_delivery_is_first(
        self,
    ) -> None:
        offer = self.create_offer(self.lanes[0], "1" * 64)
        worker = MagicMock()
        worker.result.return_value = ("queued", None)
        settings = MagicMock()
        settings.max_processes = 1
        children: dict[str, subprocess.Popen[bytes]] = {}
        with (
            patch("dispatch_core.poller.cli.enqueue_routed"),
            patch(
                "dispatch_core.poller.routing.lease_status",
                side_effect=OSError("offline"),
            ),
            patch("dispatch_core.poller.subprocess.Popen") as spawn,
        ):
            poller.run_offers(
                self.root / "config",
                settings,
                self.root / "poller",
                worker,
                [offer],
                children,
                {},
                MagicMock(),
            )
            spawn.assert_not_called()
        worker.result.return_value = ("qualified", b"real")
        with (
            patch("dispatch_core.poller.cli.enqueue_routed"),
            patch("dispatch_core.poller.deliver", return_value=True),
            patch("dispatch_core.poller.routing.lease_status") as status,
        ):
            poller.run_offers(
                self.root / "config",
                settings,
                self.root / "poller",
                worker,
                [offer],
                {},
                {},
                MagicMock(),
            )
            status.assert_not_called()

    def test_active_status_is_request_authenticated(self) -> None:
        offer = self.create_offer(self.lanes[0], "1" * 64)
        config = self.root / "config.json"
        config.write_text(
            json.dumps({"local_pin": self.peer, "server_name": "fixture"})
        )
        config.chmod(0o600)
        connection = ("127.0.0.1", 1, None, "a" * 64, self.key)

        def send(
            _address: object,
            _context: object,
            _name: object,
            _pin: object,
            packet: bytes,
            **_kwargs: object,
        ) -> bytes:
            return self.handler(packet)

        with (
            patch("dispatch_core.routing.sender.connection", return_value=connection),
            patch("dispatch_core.routing.transport.transmit", side_effect=send),
            patch(
                "dispatch_core.routing.time.time_ns",
                return_value=self.start + 1_000_000_000,
            ),
        ):
            state, evidence = routing.lease_status(config, offer)
            self.assertEqual(state, "active")
            with self.assertRaisesRegex(ValueError, "did not attest expiry"):
                routing.verify_expiry(config, offer, evidence)
        with (
            patch("dispatch_core.routing.sender.connection", return_value=connection),
            patch("dispatch_core.routing.transport.transmit", return_value=b"x" * 40),
            self.assertRaises(ValueError),
        ):
            routing.lease_status(config, offer)

    def test_queued_expiry_is_idempotent_and_never_runs(self) -> None:
        expired = self.create_offer(self.lanes[0], "1" * 64)
        with patch(
            "dispatch_core.routing.time.time_ns",
            return_value=self.start + 46_000_000_000,
        ):
            self.assertEqual(routing.expire(self.journal), 1)
        root = self.root / "worker"
        root.mkdir(mode=0o700)
        ran: list[bool] = []

        def callback(payload: bytes, _claim: object) -> bytes:
            ran.append(True)
            return payload

        worker = Worker(root, {self.binding: callback})
        payload = json.dumps(
            {
                "schema": "dispatch-routed-v1",
                "binding": expired.binding,
                "parameters": base64.b64encode(expired.parameters).decode(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        worker.enqueue(expired.task, self.binding, payload)
        config = self.root / "poller.json"
        config.write_text(
            json.dumps({"local_pin": self.peer, "server_name": "fixture"})
        )
        config.chmod(0o600)
        ack = self.query(expired)
        connection = ("127.0.0.1", 1, None, "a" * 64, self.key)
        journal = self.root / "poller.sqlite"
        poller.remember(journal, expired)
        with patch("dispatch_core.routing.sender.connection", return_value=connection):
            worker.retire_queued_expiry(
                config=config, offer=expired, acknowledgement=ack
            )
            worker.retire_queued_expiry(
                config=config, offer=expired, acknowledgement=ack
            )
        self.assertEqual(worker.result(expired.task), ("expired", None))
        self.assertEqual(poller.pending(journal), [expired])
        settings = poller.Settings(config, self.root, self.lanes, 1, 1.0, 2.0, "a" * 64)
        with (
            patch("dispatch_core.poller.read_settings", return_value=settings),
            patch("dispatch_core.poller.cli.configured_worker", return_value=worker),
            patch("dispatch_core.poller.routing.lease_status") as status,
        ):
            self.assertEqual(poller.reconcile_only(config), {"closed": 1, "held": 0})
            self.assertEqual(poller.reconcile_only(config), {"closed": 0, "held": 0})
            status.assert_not_called()
        self.assertEqual(worker.result(expired.task), ("expired", None))
        self.assertEqual(poller.pending(journal), [])
        self.assertIsNone(worker.run_once())
        self.assertEqual(ran, [])

    @unittest.skipUnless(sys.platform == "linux", "exclusive Linux subreaper proof")
    def test_dead_proven_claim_reconciles_while_live_claim_stays_held(self) -> None:
        dead = self.create_offer(self.lanes[0], "1" * 64)
        live = self.create_offer(self.lanes[2], "2" * 64)
        self.expire_only_old(live)
        root = self.root / "worker"
        root.mkdir(mode=0o700)
        budget = Budget(max_jobs=2, cpu=2, memory=2, disk=2)
        release = threading.Event()

        def hold(payload: bytes, _claim: object) -> bytes:
            if not release.wait(30):
                raise TimeoutError("test callback did not release")
            return payload

        worker = Worker(root, {self.binding: hold}, budget=budget)
        for offer in (dead, live):
            payload = json.dumps(
                {
                    "schema": "dispatch-routed-v1",
                    "binding": offer.binding,
                    "parameters": base64.b64encode(offer.parameters).decode(),
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
            worker.enqueue(offer.task, self.binding, payload)
        code = """import json,sys\nfrom pathlib import Path\nfrom dataclasses import asdict\nfrom dispatch_core.worker import Worker,Budget\nfrom dispatch_core import scratch\nfrom verified_tooling.process.process_group import run_group\nr=Path(sys.argv[1]); b=sys.argv[2]; w=Worker(r,{b:lambda p,c:p},budget=Budget(max_jobs=2,cpu=2,memory=2,disk=2))\nc,_,_=w._claim(); d,p=scratch.create(r,c,Path.cwd()); done=[]\nassert run_group([sys.executable,'-c','print(1)'],on_tree_retired=lambda:done.append(True))==0 and done==[True]\nscratch.retire(r,c,d,p); scratch.record_tree_retired(r,c,len(done))\nprint(json.dumps(asdict(c)),flush=True)\n"""
        owner = subprocess.run(
            [sys.executable, "-B", "-c", code, str(root), self.binding],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
            check=True,
            timeout=20,
        )
        dead_claim = worker.held_claim(dead.task)
        self.assertIsNotNone(dead_claim)
        self.assertIn(dead.task, owner.stdout)
        running = worker.start_once()
        assert running is not None
        live_claim, thread = running
        self.addCleanup(thread.join, 5)
        self.addCleanup(release.set)
        self.assertEqual(live_claim.task, live.task)
        config = self.root / "poller.json"
        config.write_text(
            json.dumps({"local_pin": self.peer, "server_name": "fixture"})
        )
        config.chmod(0o600)
        ack = self.query(dead)
        connection = ("127.0.0.1", 1, None, "a" * 64, self.key)
        with patch("dispatch_core.routing.sender.connection", return_value=connection):
            assert dead_claim is not None
            with self.assertRaises(ValueError):
                worker.retire_broker_expiry(
                    replace(dead_claim, epoch=dead_claim.epoch + 1),
                    config=config,
                    offer=dead,
                    acknowledgement=ack,
                )
            with self.assertRaises(ValueError):
                worker.retire_broker_expiry(
                    live_claim, config=config, offer=dead, acknowledgement=ack
                )
            with self.assertRaises(ValueError):
                worker.retire_broker_expiry(
                    dead_claim,
                    config=config,
                    offer=dead,
                    acknowledgement=ack[:-1] + bytes([ack[-1] ^ 1]),
                )
            marker = root / "scratch-records" / (dead_claim.nonce + ".tree")
            saved = marker.with_suffix(".held")
            marker.rename(saved)
            try:
                with self.assertRaises(FileNotFoundError):
                    worker.retire_broker_expiry(
                        dead_claim, config=config, offer=dead, acknowledgement=ack
                    )
                self.assertEqual(worker.result(dead.task), ("running", None))
            finally:
                saved.rename(marker)
            with patch(
                "dispatch_core.routing.time.time_ns",
                return_value=self.start + 76_000_000_000,
            ):
                self.assertEqual(routing.expire(self.journal), 1)
            live_ack = self.query(live, now=self.start + 76_000_000_000)
            with self.assertRaisesRegex(ValueError, "owner remains live"):
                worker.retire_broker_expiry(
                    live_claim, config=config, offer=live, acknowledgement=live_ack
                )
            worker.retire_broker_expiry(
                dead_claim, config=config, offer=dead, acknowledgement=ack
            )
            worker.retire_broker_expiry(
                dead_claim, config=config, offer=dead, acknowledgement=ack
            )
        self.assertEqual(worker.result(dead.task), ("expired", None))
        self.assertEqual(worker.result(live.task), ("running", None))
        release.set()
        thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(worker.result(live.task)[0], "qualified")
