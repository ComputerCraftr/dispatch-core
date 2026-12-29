# SPDX-License-Identifier: BSD-3-Clause
"""Authenticated bounded attachment transport and policy controls."""

import base64
import hashlib
import json
import os
import socket
import ssl
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from lease_fixture import monitored_worker
from test_roundtrip import identity
from wake_fixture import copied_consumer

from dispatch_core import (
    approval,
    cli,
    database,
    kinds,
    lease_guard,
    outbox,
    routing,
    setup,
    transport,
    workloads,
)


def parameters(payload: bytes) -> dict[str, object]:
    return {
        "source": "a" * 40,
        "tree": "b" * 40,
        "pin": "c" * 40,
        "bundle": hashlib.sha256(payload).hexdigest(),
        "attachment": base64.b64encode(payload).decode("ascii"),
        "cpu": 1,
        "memory": 1024,
        "disk": 4096,
        "timeout": 30,
    }


class AttachmentTests(unittest.TestCase):
    def test_canonical_base64_digest_and_bounds(self) -> None:
        payload = bytes(range(256)) * 80
        value = parameters(payload)
        raw = routing.encode(value)
        self.assertEqual(routing.parameters(raw), raw)
        for change in (
            {"attachment": "@@@"},
            {"attachment": ""},
            {"attachment": "YQ"},
            {"bundle": "0" * 64},
            {"attachment": base64.b64encode(payload + b"x").decode()},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                routing.parameters(routing.encode(value | change))
        without = dict(value)
        del without["attachment"]
        self.assertEqual(
            routing.parameters(routing.encode(without)), routing.encode(without)
        )

    def test_worker_requires_explicit_attachment_policy(self) -> None:
        raw = routing.encode(parameters(b"source"))
        worker = Mock()
        resource = SimpleNamespace(cpu=1, memory=1024, disk=4096)
        base = {"resources": resource, "timeout": 30, "priority": 0}
        for flag, allowed in ((None, False), ("sha256-bytes-v1", True)):
            policy = base | ({"attachment": flag} if flag else {})
            with patch.object(
                cli,
                "_configured",
                return_value=(worker, {"unit-v1": (policy, "f" * 64)}),
            ):
                if allowed:
                    self.assertEqual(
                        cli.enqueue_routed(
                            Path("/unused"), "unit-v1", "f" * 64, "a" * 64, raw
                        ),
                        "a" * 64,
                    )
                    envelope = json.loads(worker.enqueue.call_args.args[2])
                    self.assertEqual(base64.b64decode(envelope["parameters"]), raw)
                else:
                    with self.assertRaisesRegex(ValueError, "not authorized"):
                        cli.enqueue_routed(
                            Path("/unused"), "unit-v1", "f" * 64, "a" * 64, raw
                        )

    def test_only_preapproved_producer_may_publish_attachment(self) -> None:
        payload = parameters(b"producer")
        identity_data = {
            name: payload[name]
            for name in ("source", "tree", "pin", "bundle", "attachment")
        }
        raw = {"owner": "local"}
        policy = {
            "caps": {k: payload[k] for k in ("cpu", "memory", "disk", "timeout")},
            "source_argv": ["/bin/true"],
            "executable_sha256": "a" * 64,
            "source_mode": "current",
            "binding": "b" * 64,
            "project": "/trusted",
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            config = root / "headless.json"
            with (
                patch.object(setup, "private_json", return_value=raw),
                patch.object(
                    setup, "run_tool", return_value=routing.encode(identity_data)
                ),
                patch.object(outbox, "stage", return_value=root / "staged") as stage,
                patch.object(
                    approval,
                    "approved",
                    return_value=SimpleNamespace(task="accepted"),
                ),
            ):
                with patch.object(workloads, "resolve", return_value=policy):
                    with self.assertRaisesRegex(ValueError, "not authorized"):
                        kinds.submit(config, "unit-v1")
                    stage.assert_not_called()
                with patch.object(
                    workloads,
                    "resolve",
                    return_value=policy | {"attachment": "sha256-bytes-v1"},
                ):
                    self.assertEqual(kinds.submit(config, "unit-v1"), "accepted")
                    record = json.loads(stage.call_args.args[2])
                    self.assertEqual(
                        record["parameters"]["attachment"], identity_data["attachment"]
                    )

    @unittest.skipUnless(sys.platform == "linux", "requires whole-tree retirement")
    def test_actual_worker_supplies_original_parameters_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            runtime = Path(copied_consumer(root))
            payload = bytes(range(256)) * 80
            raw = routing.parameters(routing.encode(parameters(payload)))
            program = "import os,json,base64,hashlib; x=json.load(open(os.environ['DISPATCH_PARAMETERS_FILE'])); print(hashlib.sha256(base64.b64decode(x['attachment'])).hexdigest())"
            validation = "import os,json,sys; x=json.load(open(os.environ['DISPATCH_PARAMETERS_FILE'])); assert open(sys.argv[1]).read().strip()==x['bundle']; print('verified')"
            templates = {
                "argv": ["{runtime}", "-B", "-c", program, "{project}"],
                "validator": [
                    "{runtime}",
                    "-B",
                    "-c",
                    validation,
                    "{output}",
                    "{project}",
                ],
            }
            contract: dict[str, object] = {
                "schema": "dispatch-workload-v1",
                "lane": "unit-v1",
                "revision": 1,
                "capability": "unit-v1",
                "inputs": {},
                "caps": {"cpu": 1, "memory": 1024, "disk": 4096, "timeout": 30},
                "priority": 0,
                "exclusive": [],
                "producer": "c" * 64,
                "executor": workloads.capability_digest(templates, runtime, root),
                "attachment": "sha256-bytes-v1",
            }
            contract_path = root / "contract.json"
            setup.publish_file(contract_path, routing.encode(contract), 0o600)
            local = {
                **templates,
                "contract": str(contract_path),
                "contract_sha256": workloads.fingerprint(contract),
                "capability": "unit-v1",
                "project": str(root),
                "runtime": str(runtime),
                "executable_sha256": hashlib.sha256(runtime.read_bytes()).hexdigest(),
            }
            config = root / "worker.json"
            setup.publish_file(
                config,
                routing.encode(
                    {
                        "schema": "dispatch-config-v1",
                        "root": str(root),
                        "budget": {
                            "max_jobs": 1,
                            "cpu": 1,
                            "memory": 1024,
                            "disk": 4096,
                        },
                        "targets": {"unit-v1": local},
                    }
                ),
                0o600,
            )
            binding = workloads.fingerprint(contract)
            cli.enqueue_routed(config, "unit-v1", binding, "a" * 64, raw)
            worker = monitored_worker(self, config)
            self.assertIsNotNone(worker.run_once(expected_task="a" * 64))
            self.assertEqual(worker.result("a" * 64), ("qualified", b"verified\n"))

    def test_real_mtls_large_offer_heartbeat_status_result_and_replay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            server, client = (
                ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER),
                ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT),
            )
            server_cert, server_pin = identity(root, "server", server)
            client_cert, client_pin = identity(root, "client", client)
            server.verify_mode = ssl.CERT_REQUIRED
            server.load_verify_locations(cafile=client_cert)
            client.load_verify_locations(cafile=server_cert)
            payload = bytes(range(256)) * 80
            raw = routing.parameters(routing.encode(parameters(payload)))
            binding, ticket = "e" * 64, "f" * 64
            task = routing.identity("unit-v1", ticket, binding, raw)
            original = routing.Offer("unit-v1", ticket, task, binding, raw)
            journal, spool, cfg = (
                root / "dispatch.sqlite",
                root / "outbox",
                root / "sender.json",
            )
            spool.mkdir(mode=0o700)
            setup.publish_file(
                cfg,
                routing.encode(
                    {
                        "server_name": "server",
                        "local_pin": client_pin,
                        "worker_config": "worker",
                        "spool": str(spool),
                    }
                ),
                0o600,
            )
            routing.queue(journal, original, "d" * 64)
            key = os.urandom(32)
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen()
                service = transport.Intake(
                    server,
                    listener,
                    {
                        client_pin: (
                            routing.handler(journal, ["unit-v1"], key, client_pin),
                        )
                    },
                )
                service.start()
                try:
                    peer, port = listener.getsockname()
                    with (
                        patch(
                            "dispatch_core.sender.connection",
                            return_value=(peer, port, client, server_pin, key),
                        ),
                        patch("dispatch_core.cli.target_binding", return_value=binding),
                        patch(
                            "dispatch_core.cli.routed_caps",
                            return_value=(1, 1024, 4096, 30),
                        ),
                    ):
                        offer = routing.discover(
                            cfg, ("unit-v1",), free_slots=1, capacity=(1, 1024, 4096)
                        )
                        self.assertIsNotNone(offer)
                        assert offer is not None
                        self.assertEqual(offer.parameters, raw)
                        self.assertGreater(len(routing.encode_offer(offer)), 8192)
                        routing.heartbeat(cfg, offer)
                        started = time.monotonic_ns()
                        state, evidence = routing.lease_status(cfg, offer)
                        self.assertEqual(state, "active")
                        self.assertGreater(
                            lease_guard.deadline_from_verified(evidence, started), 0
                        )
                        routing.finish(cfg, offer, True, b"verified")
                        routing.finish(cfg, offer, True, b"verified")
                        with database.transaction(journal) as db:
                            (result,) = db.execute(
                                "SELECT payload FROM receipts WHERE task=? AND gate='result'",
                                (task,),
                            ).fetchone()
                        self.assertNotIn(base64.b64encode(payload), result)
                        terminal = json.loads(result)
                        self.assertNotIn("parameters", terminal["offer"])
                        self.assertEqual(bytes.fromhex(terminal["output"]), b"verified")
                        stale = dict(terminal["offer"], claim_gen=offer.claim_gen + 1)
                        with self.assertRaisesRegex(ValueError, "stale"):
                            routing.handler(journal, ["unit-v1"], key, client_pin)(
                                routing.RESULT
                                + routing.encode(
                                    {
                                        "offer": stale,
                                        "passed": True,
                                        "output": b"verified".hex(),
                                    }
                                )
                            )
                        next_ticket = "1" * 64
                        next_task = routing.identity(
                            "unit-v1", next_ticket, binding, raw
                        )
                        routing.queue(
                            journal,
                            routing.Offer(
                                "unit-v1", next_ticket, next_task, binding, raw
                            ),
                            "d" * 64,
                        )
                        doomed = routing.discover(
                            cfg, ("unit-v1",), free_slots=1, capacity=(1, 1024, 4096)
                        )
                        self.assertIsNotNone(doomed)
                        assert doomed is not None
                        with database.transaction(journal) as db:
                            db.execute(
                                "UPDATE route_leases SET deadline=? WHERE task=?",
                                (time.time_ns() - 1, next_task),
                            )
                        self.assertEqual(routing.expire(journal), 1)
                        state, evidence = routing.lease_status(cfg, doomed)
                        self.assertEqual(state, "expired")
                        routing.verify_expiry(cfg, doomed, evidence)
                        with database.transaction(journal) as db:
                            (expired,) = db.execute(
                                "SELECT payload FROM receipts WHERE task=? AND gate='result'",
                                (next_task,),
                            ).fetchone()
                        self.assertNotIn(base64.b64encode(payload), expired)
                        self.assertNotIn("parameters", json.loads(expired)["offer"])
                finally:
                    service.stop()
