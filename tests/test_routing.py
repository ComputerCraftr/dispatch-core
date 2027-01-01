# SPDX-License-Identifier: BSD-3-Clause
"""Check durable two-lane admission, replay and terminal identities."""

import hmac
import io
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from lease_fixture import monitored_worker

from dispatch_core import (
    approval,
    cli,
    database,
    kinds,
    notifications,
    routing,
    setup,
    workloads,
)
from dispatch_core.worker import RetiredFailure


class Routes(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.config = self.root / "headless.json"
        self.journal = self.root / "dispatch.sqlite"
        self.lanes = ["docs-v1", "unit-v1"]
        self.key = os.urandom(32)
        self.peer = "f" * 64
        self.bindings: dict[str, str] = {}
        self.timeout = 30
        self.claims: dict[str, bytes] = {}
        self.handler = routing.handler(self.journal, self.lanes, self.key, self.peer)
        (self.root / "approved").mkdir()
        setup.publish_file(
            self.config, routing.encode(dict(root=str(self.root))), 0o600
        )
        setup.publish_file(
            self.root / "receive.json",
            routing.encode(
                dict(
                    rules=[
                        dict(kind="routes", journal=str(self.journal), lanes=self.lanes)
                    ]
                )
            ),
            0o600,
        )

    def submit(self, lane: str) -> approval.Approval:
        params = dict(
            source="a" * 40,
            tree="b" * 40,
            pin="c" * 40,
            bundle="d" * 64,
            cpu=1,
            memory=1024,
            disk=4096,
            timeout=self.timeout,
        )
        binding, ticket = self.bindings.get(lane, "e" * 64), os.urandom(32).hex()
        task = routing.identity(lane, ticket, binding, routing.encode(params))
        exe = Path("/usr/bin/true").resolve()
        if not exe.exists():
            exe = Path("/bin/true").resolve()
        check = dict(
            argv=[str(exe)],
            executable_sha256=routing.digest(exe.read_bytes()),
            stdout_sha256=routing.digest(b""),
        )
        policy = dict(
            schema="dispatch-approval-v1",
            lane=lane,
            approved=True,
            task=task,
            ticket=ticket,
            binding=binding,
            parameters=params,
            checks=[check],
            project=str(self.root),
            admit_by=int(time.time()) + 60,
        )
        path = self.root / "approved" / (task + ".json")
        setup.publish_file(path, routing.encode(policy), 0o600)
        return approval.approved(self.config, path, submit=True)

    def request(self, lane: str) -> bytes:
        packet = routing.POLL + routing.encode(
            dict(
                nonce=os.urandom(32).hex(),
                lanes=[lane],
                bindings=[self.bindings.get(lane, "e" * 64)],
                limits=[routing.digest(routing.encode([1, 1024, 4096, self.timeout]))],
                capacity=[1, 1024, 4096],
                worker=self.peer,
                slots=1,
            )
        )
        result = self.handler(packet)
        self.assertEqual(
            result[:32], hmac.digest(self.key, packet + result[32:], "sha256")
        )
        if result[32:]:
            self.claims[routing.parse_offer(result[32:]).task] = result[32:]
        return result[32:]

    def end(self, item: approval.Approval, passed: bool, payload: bytes) -> str:
        packet = routing.RESULT + routing.encode(
            dict(
                offer=json.loads(self.claims[item.task]),
                passed=passed,
                output=payload.hex(),
            )
        )
        self.assertEqual(
            self.handler(packet),
            hmac.digest(self.key, routing.RESULT + packet, "sha256"),
        )

        return routing.digest(packet)

    def test_two_submissions_red_and_green_and_conflicting_replay(self) -> None:
        self.assertFalse(self.request(self.lanes[0]))
        first, second = map(self.submit, self.lanes)
        for item, lane in zip((first, second), self.lanes, strict=True):
            raw = self.request(lane)
            self.assertEqual(raw, self.request(lane))
            self.assertEqual(routing.parse_offer(raw).task, item.task)
        with self.assertRaises(ValueError):
            self.end(first, True, b"")
        self.end(first, True, b"passed")
        self.end(first, True, b"passed")
        with self.assertRaises(ValueError):
            self.end(first, False, b"passed")
        self.end(
            second, False, RetiredFailure("execution_nonzero", b"failed").receipt()
        )
        for lane in self.lanes:
            self.assertFalse(self.request(lane))
        with database.transaction(self.journal) as db:
            pending = notifications.all_items(db)
            self.assertEqual(len(pending), 2)
            for entry in pending:
                notifications.attempt(db, entry)
        for entry in pending:
            active = approval.approved(
                self.config, self.root / (entry.event + ".json"), submit=False
            )
            self.assertEqual(active.passed, active.task == first.task)
            approval.advance(self.config, active)
        with database.transaction(self.journal) as db:
            self.assertEqual(
                dict(db.execute("SELECT task,outcome FROM routes")),
                {first.task: "qualified", second.task: "failed"},
            )

    @unittest.skipUnless(sys.platform == "linux", "requires verified adoption")
    def test_blind_timeout_then_next_job(self) -> None:
        self.timeout = 1
        exe = str(Path(sys.executable).resolve())
        config = self.root / "worker.json"
        worker_root = self.root / "worker"
        worker_root.mkdir(mode=0o700)
        targets = {
            lane: dict(
                argv=[exe, "-B", "-c", program],
                validator=[
                    exe,
                    "-B",
                    "-c",
                    "import sys; print(open(sys.argv[1]).read().strip())",
                    "{output}",
                ],
                cwd=str(self.root),
                timeout=self.timeout,
                priority=0,
                resources=dict(cpu=1, memory=1024, disk=4096, exclusive=[]),
            )
            for lane, program in zip(
                self.lanes,
                ("import time; time.sleep(60)", "print('passed')"),
                strict=True,
            )
        }
        setup.publish_file(
            config,
            routing.encode(
                dict(
                    schema="dispatch-config-v1",
                    root=str(worker_root),
                    budget=dict(max_jobs=1, cpu=1, memory=1024, disk=4096),
                    targets=targets,
                )
            ),
            0o600,
        )
        self.bindings = {lane: cli.target_binding(config, lane) for lane in self.lanes}
        items = [self.submit(lane) for lane in self.lanes]
        worker = monitored_worker(self, config)
        for lane, item, phase in zip(
            self.lanes, items, ("failed", "qualified"), strict=True
        ):
            offer = routing.parse_offer(self.request(lane))
            cli.enqueue_routed(
                config, lane, offer.binding, offer.task, offer.parameters
            )
            with self.assertRaisesRegex(ValueError, "monitored lease"):
                cli.start_worker(config).run_once(expected_task=offer.task)
            self.assertEqual(worker.result(offer.task), ("queued", None))
            claim = worker.run_once(expected_task=offer.task)
            assert claim is not None
            self.assertEqual(claim.task, offer.task)
            actual, payload = worker.result(offer.task)
            self.assertEqual(actual, phase)
            assert payload is not None
            if phase == "failed":
                self.assertEqual(json.loads(payload)["category"], "execution_timeout")
            else:
                self.assertEqual(payload, b"passed\n")
            self.assertEqual(cli.routed_capacity(config)[0], 0)
            for _ in range(2):
                proof = self.end(item, phase == "qualified", payload)
                worker.acknowledge_delivery(offer.task, phase, payload, proof)
            self.assertEqual(cli.routed_capacity(config)[0], 1)
            self.assertFalse(self.request(lane))
        with database.transaction(self.journal) as db:
            self.assertEqual(len(notifications.all_items(db)), 2)

    def pulse(self, offer: routing.Offer, sequence: int) -> None:
        packet = routing.HEARTBEAT + routing.encode(
            {"offer": json.loads(routing.encode_offer(offer)), "sequence": sequence}
        )
        self.assertEqual(
            self.handler(packet),
            hmac.digest(self.key, routing.HEARTBEAT + packet, "sha256"),
        )

    def test_lease_fences_heartbeat_and_expiry_and_never_expires_waiters(self) -> None:
        first, second = map(self.submit, self.lanes)
        with patch.object(time, "time_ns", return_value=1_000_000_000) as now:
            offer = routing.parse_offer(self.request(self.lanes[0]))
            now.return_value = 40_000_000_000
            self.pulse(offer, 1)
            with self.assertRaises(ValueError):
                self.pulse(offer, 1)
            now.return_value = 50_000_000_000
            self.assertEqual(routing.expire(self.journal), 0)
            self.pulse(offer, 2)
            now.return_value = 76_000_000_000
            with self.assertRaises(ValueError):
                self.end(first, True, b"late")
            with self.assertRaises(ValueError):
                self.pulse(offer, 3)
            self.assertEqual(routing.expire(self.journal), 1)
            self.assertEqual(routing.expire(self.journal), 0)
            with self.assertRaises(ValueError):
                self.end(first, False, b"late")
            self.assertFalse(self.request(self.lanes[0]))
            self.assertEqual(
                routing.parse_offer(self.request(self.lanes[1])).task, second.task
            )
        with database.transaction(self.journal) as db:
            events = notifications.all_items(db)
            self.assertEqual(
                [(x.task, x.state) for x in events], [(first.task, "pending")]
            )
            raw = db.execute(
                "SELECT payload FROM receipts WHERE task=?", (first.task,)
            ).fetchone()[0]
            self.assertEqual(
                json.loads(bytes.fromhex(json.loads(raw)["output"]))["category"],
                "lease_expired",
            )
            self.assertEqual(
                db.execute(
                    "SELECT phase FROM work WHERE id=?", (first.task,)
                ).fetchone(),
                ("failed",),
            )

    def test_stale_heartbeat_cannot_extend_new_generation(self) -> None:
        self.submit(self.lanes[0])
        old = routing.parse_offer(self.request(self.lanes[0]))
        routing.reclaim(self.journal, old, verify_retired=lambda _: True)
        current = routing.parse_offer(self.request(self.lanes[0]))
        with self.assertRaises(ValueError):
            self.pulse(old, 4)
        self.pulse(current, 1)

    def install_kind(self) -> Path:
        (self.root / "approved").chmod(0o700)
        (self.root / "kinds").mkdir(mode=0o700)
        lane = self.lanes[0]
        path = self.root / "kinds" / (lane + ".json")
        exe = self.root / "probe.py"
        exe.write_text(
            "#!/usr/bin/python3\nimport json,sys,pathlib\n"
            "s=pathlib.Path(__file__).with_name('source').read_text() if sys.argv[3]=='current' else sys.argv[4]\n"
            "print(json.dumps(dict(source=s,tree='b'*40,pin='c'*40,bundle='d'*64)))\n"
        )
        exe.chmod(0o700)
        producer = {"source_argv": ["{runtime}", "{project}", "{floor}"]}
        self.executor = {
            "argv": ["{runtime}", "{project}", "{floor}", "audit"],
            "validator": ["{runtime}", "{project}", "{floor}", "verify", "{output}"],
        }
        contract = dict(
            schema="dispatch-workload-v1",
            lane=lane,
            revision=1,
            capability="audit-v1",
            inputs={"floor": "baseline"},
            priority=2,
            exclusive=[],
            producer=workloads.capability_digest(producer, exe, self.root),
            executor=workloads.capability_digest(self.executor, exe, self.root),
            caps=dict(cpu=1, memory=1024, disk=4096, timeout=self.timeout),
        )
        manifest = self.root / "authority.json"
        setup.publish_file(manifest, routing.encode(contract), 0o600)
        self.contract_digest = workloads.fingerprint(contract)
        policy = dict(
            contract=str(manifest),
            contract_sha256=self.contract_digest,
            capability="audit-v1",
            project=str(self.root),
            runtime=str(exe),
            executable_sha256=routing.digest(exe.read_bytes()),
            **producer,
        )
        setup.publish_file(path, routing.encode(policy), 0o600)
        return path

    def test_installed_capability_must_match_the_producer_contract(self) -> None:
        path = self.install_kind()
        local = setup.private_json(path)
        del local["source_argv"]
        target = local | self.executor
        lane = self.lanes[0]
        worker = self.root / "worker.json"
        config = dict(
            schema="dispatch-config-v1",
            root=str(self.root),
            budget=dict(max_jobs=1, cpu=1, memory=1024, disk=4096),
            targets={lane: target},
        )
        setup.publish_file(worker, routing.encode(config), 0o600)
        self.bindings[lane] = cli.target_binding(worker, lane)
        self.assertEqual(cli.routed_caps(worker, lane), (1, 1024, 4096, self.timeout))
        (self.root / "source").write_text("1" * 40)
        task = kinds.submit(self.config, lane)
        self.assertEqual(routing.parse_offer(self.request(lane)).task, task)
        swapped = self.root / "replacement"
        swapped.write_text("#!/usr/bin/python3\nprint(1)\n")
        swapped.chmod(0o700)
        overrides: list[dict[str, object]] = [
            {
                "runtime": str(swapped),
                "executable_sha256": routing.digest(swapped.read_bytes()),
            },
            {"project": str(self.root.parent)},
            {"capability": "other-v1"},
            {"contract_sha256": "f" * 64},
            {"argv": ["{runtime}", "{project}", "{floor}", "other"]},
            {"validator": ["{runtime}", "{project}", "{floor}", "{output}"]},
            {"timeout": 20},
            {"executable_sha256": "0" * 64},
        ]
        for override in overrides:
            bad = config | {"targets": {lane: target | override}}
            setup.publish_file(worker, routing.encode(bad), 0o600)
            with self.assertRaises(ValueError):
                cli.target_binding(worker, lane)
        setup.publish_file(worker, routing.encode(config), 0o600)
        manifest = self.root / "authority.json"
        original = setup.private_json(manifest)
        changes: list[dict[str, object]] = [
            {"revision": 2},
            {"inputs": {"floor": "other"}},
            {"caps": {"cpu": 8}},
        ]
        for invalid in (
            {"caps": dict(cpu=2**62, memory=1, disk=1, timeout=30)},
            {"exclusive": ["b", "a"]},
        ):
            candidate = original | invalid
            setup.publish_file(manifest, routing.encode(candidate), 0o600)
            for role, params in ((True, setup.private_json(path)), (False, target)):
                with self.assertRaises(ValueError):
                    workloads.resolve(
                        lane,
                        params | {"contract_sha256": workloads.fingerprint(candidate)},
                        producer=role,
                    )
        for change in changes:
            setup.publish_file(manifest, routing.encode(original | change), 0o600)
            with self.assertRaises(ValueError):
                cli.configured_worker(worker)
            with self.assertRaises(ValueError):
                kinds.submit(self.config, lane)

    def test_history_requires_explicit_binding_and_verified_identity(self) -> None:
        path = self.install_kind()
        lane = self.lanes[0]
        (self.root / "source").write_text("2" * 40)
        with self.assertRaises(ValueError):
            kinds.submit(self.config, lane, "1" * 40)
        manifest = self.root / "authority.json"
        policy = setup.private_json(manifest) | dict(source_mode="verified-history")
        setup.publish_file(manifest, routing.encode(policy), 0o600)
        self.bindings[lane] = workloads.fingerprint(policy)
        setup.publish_file(
            path,
            routing.encode(
                setup.private_json(path) | dict(contract_sha256=self.bindings[lane])
            ),
            0o600,
        )
        with self.assertRaises(ValueError):
            kinds.submit(self.config, lane, "--arbitrary")
        task = kinds.submit(self.config, lane, "1" * 40)
        offer = routing.parse_offer(self.request(lane))
        self.assertEqual(offer.task, task)
        self.assertEqual(json.loads(offer.parameters)["source"], "1" * 40)

    def test_armed_renewal_waits_for_exact_registered_producer(self) -> None:
        path = self.install_kind()
        lane = self.lanes[0]
        local = setup.private_json(path)
        previous = Path(str(local["contract"]))
        old = setup.private_json(previous)
        new = old | {"revision": 2}
        binding = workloads.fingerprint(new)
        next_path = previous.with_name(binding + ".json")
        authority = self.root / "pending.json"
        rule = dict(
            peer=self.peer,
            previous_release="3" * 64,
            release="4" * 64,
            previous_package="5" * 64,
            package="5" * 64,
            templates=self.executor,
            contract={key: value for key, value in new.items() if key != "executor"},
        )
        trusted = dict(
            active=str(path), previous=str(previous), producer=str(path), policy=rule
        )
        setup.publish_file(authority, routing.encode(trusted), 0o600)
        receive = self.root / "receive.json"
        cfg = setup.private_json(receive)
        cfg.update(
            peer_pin=self.peer, renewals=[dict(lane=lane, authority=str(authority))]
        )
        setup.publish_file(receive, routing.encode(cfg), 0o600)
        (self.root / "source").write_text("2" * 40)
        args = [
            "dispatch",
            "--config",
            str(self.config),
            "route",
            "--kind",
            lane,
            "--ready-only",
            "--on-renewal",
        ]
        with (
            patch.object(sys, "argv", args),
            patch.object(sys, "executable", local["runtime"]),
            patch.object(workloads, "installed_digest", return_value=rule["release"]),
            patch.object(sys, "stdout", io.StringIO()) as output,
        ):
            cli.main()
        task = json.loads(output.getvalue())["armed"]
        self.assertEqual(setup.private_json(path), local)
        self.assertEqual(setup.private_json(next_path), new)
        with patch.object(sys, "argv", ["approval", str(self.config)]):
            approval.main()
        self.bindings[lane] = binding
        approval.continue_ready(self.config)
        self.assertFalse(self.request(lane))
        fresh = local | dict(contract=str(next_path), contract_sha256=binding)
        setup.publish_file(path, routing.encode(fresh), 0o600)
        with database.transaction(self.journal) as db:
            db.execute("CREATE TABLE registrations(peer TEXT, lane TEXT, binding TEXT)")
            db.executemany(
                "INSERT INTO registrations VALUES(?,?,?)",
                [(self.peer, lane, self.contract_digest), ("a" * 64, lane, binding)],
            )
        approval.continue_ready(self.config)
        self.assertFalse(self.request(lane))
        with database.transaction(self.journal) as db:
            db.execute(
                "INSERT INTO registrations VALUES(?,?,?)", (self.peer, lane, binding)
            )
        approval.continue_ready(self.config)
        approval.continue_ready(self.config)
        offer = self.request(lane)
        self.assertEqual(routing.parse_offer(offer).task, task)
        self.assertEqual(self.request(lane), offer)
        with database.transaction(self.journal) as db:
            self.assertEqual(
                db.execute("SELECT task,claim_gen FROM routes").fetchall(), [(task, 1)]
            )

    def test_typed_successor_requires_one_consumed_parent(self) -> None:
        self.install_kind()
        lane = self.lanes[0]
        self.bindings[lane] = self.contract_digest
        source = self.root / "source"
        source.write_text("1" * 40)
        parent = kinds.submit(self.config, lane)
        raw = self.request(lane)
        with self.assertRaises(ValueError):
            kinds.submit(self.config, lane, after_task=parent)
        source.write_text("2" * 40)
        args = [
            "dispatch",
            "--config",
            str(self.config),
            "route",
            "--kind",
            lane,
            "--after-task",
            parent,
        ]
        with (
            patch.object(sys, "argv", args),
            patch.object(sys, "stdout", io.StringIO()) as stdout,
        ):
            cli.main()
            child = json.loads(stdout.getvalue())["armed"]
        with self.assertRaises(ValueError):
            kinds.submit(self.config, lane, after_task=parent)
        self.handler(
            routing.RESULT
            + routing.encode(
                dict(offer=json.loads(raw), passed=True, output=b"verified".hex())
            )
        )
        with database.transaction(self.journal) as db:
            (entry,) = notifications.all_items(db)
            note = notifications.attempt(db, entry)
        active = approval.approved(
            self.config, self.root / (note.event + ".json"), submit=False
        )
        approval.advance(self.config, active)
        approval.continue_ready(self.config)
        self.assertFalse(self.request(lane))
        with database.transaction(self.journal) as db:
            notifications.acknowledge(db, note)
        approval.continue_ready(self.config)
        approval.continue_ready(self.config)
        self.assertEqual(routing.parse_offer(self.request(lane)).task, child)
        with database.transaction(self.journal) as db:
            self.assertEqual(
                db.execute("SELECT successor FROM continuations").fetchall(), [(child,)]
            )

    def test_explicit_ready_item_is_swept_once_without_legacy_conversion(self) -> None:
        self.install_kind()
        lane = self.lanes[0]
        self.bindings[lane] = self.contract_digest
        source = self.root / "source"
        source.write_text("1" * 40)
        expired = kinds.submit(self.config, lane, ready_only=True)
        old_path = self.root / "approved" / (expired + ".json")
        setup.publish_file(
            old_path,
            routing.encode(setup.private_json(old_path) | {"admit_by": 1}),
            0o600,
        )
        source.write_text("2" * 40)
        task = kinds.submit(self.config, lane, ready_only=True)
        source.write_text("3" * 40)
        legacy = kinds.submit(self.config, lane, ready_only=True)
        legacy_path = self.root / "approved" / (legacy + ".json")
        legacy_policy = setup.private_json(legacy_path)
        del legacy_policy["ready_only"]
        setup.publish_file(legacy_path, routing.encode(legacy_policy), 0o600)
        with self.assertRaises(ValueError):
            kinds.submit(self.config, lane, after_task=task, ready_only=True)
        self.assertFalse(self.request(lane))
        approval.continue_ready(self.config)
        approval.continue_ready(self.config)
        self.assertEqual(routing.parse_offer(self.request(lane)).task, task)
        with database.transaction(self.journal) as db:
            self.assertEqual(
                db.execute(
                    "SELECT COUNT(*) FROM routes WHERE task=?", (task,)
                ).fetchone(),
                (1,),
            )
            self.assertIsNone(
                db.execute("SELECT 1 FROM routes WHERE task=?", (expired,)).fetchone()
            )
            self.assertIsNone(
                db.execute("SELECT 1 FROM routes WHERE task=?", (legacy,)).fetchone()
            )

    def test_cli_ready_only_excludes_successor_and_requires_kind(self) -> None:
        for arguments in (
            ["--task", "a" * 64, "--ready-only"],
            ["--kind", self.lanes[0], "--ready-only", "--after-task", "a" * 64],
        ):
            with (
                patch.object(
                    sys,
                    "argv",
                    ["dispatch", "--config", str(self.config), "route", *arguments],
                ),
                self.assertRaises(SystemExit),
            ):
                cli.main()

    def test_kind_across_source_changes_with_exact_capacity_and_command(self) -> None:
        kind = self.install_kind()
        lane = self.lanes[0]
        tasks: list[str] = []
        for char in ("1", "2"):
            (self.root / "source").write_text(char * 40)
            tasks.append(kinds.submit(self.config, lane))
        self.assertNotEqual(tasks[0], tasks[1])
        self.bindings[lane] = "9" * 64
        self.assertFalse(self.request(lane))
        self.bindings[lane] = self.contract_digest
        self.timeout += 1
        self.assertFalse(self.request(lane))
        self.timeout -= 1
        for char, task in zip(("1", "2"), tasks, strict=True):
            raw = self.request(lane)
            offer = routing.parse_offer(raw)
            self.assertEqual(task, offer.task)
            self.assertEqual(json.loads(offer.parameters)["source"], char * 40)
            with self.assertRaises(ValueError):
                approval.submit(self.config, task)
            self.handler(
                routing.RESULT
                + routing.encode(
                    dict(offer=json.loads(raw), passed=True, output=b"verified".hex())
                )
            )
        self.assertFalse(self.request(lane))
        self.assertNotIn("source", setup.private_json(kind))

    def test_kind_refuses_malformed_source_and_argv_override(self) -> None:
        kind = self.install_kind()
        (self.root / "source").write_text("not-an-id")
        with self.assertRaises(ValueError):
            kinds.submit(self.config, self.lanes[0])
        for name in ("../docs-v1", "docs-v1 --exec"):
            with self.assertRaises(ValueError):
                kinds.submit(self.config, name)
        (self.root / "source").write_text("1" * 40)
        probe = self.root / "probe.py"
        probe.chmod(0o720)
        with self.assertRaises(ValueError):
            kinds.submit(self.config, self.lanes[0])
        probe.chmod(0o700)
        config = setup.private_json(kind)
        for bad in (
            {"argv": ["/bin/sh"]},
            {"executable_sha256": "0" * 64},
            {"caps": {"cpu": 0}},
        ):
            setup.publish_file(kind, routing.encode(config | bad), 0o600)
            with self.assertRaises(ValueError):
                kinds.submit(self.config, self.lanes[0])
        self.assertFalse(self.request(self.lanes[0]))

    def test_opaque_schema_is_closed(self) -> None:
        values = dict(
            subject="9" * 64, request="00ff", cpu=1, memory=10, disk=10, timeout=30
        )
        raw = routing.encode(values)
        self.assertEqual(routing.parameters(raw), raw)
        edits: tuple[dict[str, object], ...] = (
            dict(argv=["/bin/sh"]),
            dict(env={"PATH": "/tmp"}),
            dict(subject="--help"),
            dict(request="ff " * 3),
            dict(request="A0"),
            dict(request="ff" * 15501),
            dict(request=""),
            dict(request="a"),
            dict(attachment="eA=="),
            dict(cpu=True),
            dict(source="a" * 40),
            dict(request={"shell": "echo"}),
        )
        for edit in edits:
            with self.assertRaises(ValueError):
                routing.parameters(routing.encode(values | edit))

    @unittest.skipUnless(sys.platform == "linux", "requires verified adoption")
    def test_opaque_two_local_adapters_blind_claim_and_continue(self) -> None:
        (self.root / "approved").chmod(0o700)
        directory = self.root / "kinds"
        directory.mkdir(mode=0o700)
        work = self.root / "scratch"
        work.mkdir(mode=0o700)
        exe = self.root / "adapter"
        exe.write_text(
            "#!/usr/bin/python3\nimport json,os,sys,pathlib\n"
            "op,mode=sys.argv[2:4]\n"
            "if mode in ('current','verify'):\n"
            " print(json.dumps(dict(subject=op*64,request='00ff01')))\n"
            "else:\n"
            " assert 'DISPATCH_TEST_SECRET' not in os.environ\n"
            " p=json.loads(pathlib.Path(os.environ['DISPATCH_PARAMETERS_FILE']).read_bytes())\n"
            " assert p['subject']==op*64 and p['request']=='00ff01'\n"
            " b=bytes.fromhex(p['request'])\n"
            " if mode=='run': print(sum(b) if op=='a' else len(b))\n"
            " else:\n"
            "  assert pathlib.Path(sys.argv[4]).read_text().strip()==('256' if op=='a' else '3')\n"
            "  print(op+'-validated')\n"
        )
        exe.chmod(0o700)
        targets: dict[str, object] = {}
        for lane, op in zip(self.lanes, ("a", "b"), strict=True):
            base = ["{runtime}", "{project}", "{operation}"]
            producer = dict(source_argv=base)
            executor = dict(
                argv=[*base, "run"], validator=[*base, "validate", "{output}"]
            )
            contract = dict(
                schema="dispatch-workload-v1",
                lane=lane,
                revision=1,
                capability="opaque-runner-v1",
                inputs=dict(operation=op),
                priority=0,
                exclusive=[],
                caps=dict(cpu=1, memory=1024, disk=4096, timeout=self.timeout),
                producer=workloads.capability_digest(producer, exe, self.root),
                executor=workloads.capability_digest(executor, exe, self.root),
            )
            path = self.root / (lane + ".json")
            setup.publish_file(path, routing.encode(contract), 0o600)
            self.bindings[lane] = workloads.fingerprint(contract)
            common = dict(
                project=str(self.root),
                runtime=str(exe),
                executable_sha256=routing.digest(exe.read_bytes()),
                contract=str(path),
                contract_sha256=self.bindings[lane],
                capability="opaque-runner-v1",
            )
            setup.publish_file(
                directory / path.name, routing.encode(common | producer), 0o600
            )
            targets[lane] = common | executor
        config = self.root / "worker.json"
        setup.publish_file(
            config,
            routing.encode(
                dict(
                    schema="dispatch-config-v1",
                    root=str(work),
                    budget=dict(max_jobs=1, cpu=1, memory=1024, disk=4096),
                    targets=targets,
                )
            ),
            0o600,
        )
        worker = monitored_worker(self, config)
        first = kinds.submit(self.config, self.lanes[0], ready_only=True)
        approval.continue_ready(self.config)
        second = kinds.submit(self.config, self.lanes[1], after_task=first)
        self.assertFalse(self.request(self.lanes[1]))
        for lane, task, op in zip(self.lanes, (first, second), ("a", "b"), strict=True):
            raw = self.request(lane)
            offer = routing.parse_offer(raw)
            self.assertEqual(offer.task, task)
            with self.assertRaises(ValueError):
                cli.enqueue_routed(
                    config,
                    lane,
                    offer.binding,
                    task,
                    routing.encode(json.loads(offer.parameters) | dict(cpu=2)),
                )
            cli.enqueue_routed(config, lane, offer.binding, task, offer.parameters)
            with patch.dict(os.environ, DISPATCH_TEST_SECRET="forbidden"):
                worker.run_once(expected_task=task)
            phase, payload = worker.result(task)
            self.assertEqual(
                (phase, payload), ("qualified", (op + "-validated\n").encode())
            )
            assert payload is not None
            packet = routing.RESULT + routing.encode(
                dict(offer=json.loads(raw), passed=True, output=payload.hex())
            )
            self.assertEqual(self.handler(packet), self.handler(packet))
            worker.acknowledge_delivery(task, phase, payload, routing.digest(packet))
            with database.transaction(self.journal) as db:
                entry = next(n for n in notifications.all_items(db) if n.task == task)
                note = notifications.attempt(db, entry)
            active = approval.approved(
                self.config, self.root / (note.event + ".json"), submit=False
            )
            approval.advance(self.config, active)
            with database.transaction(self.journal) as db:
                notifications.acknowledge(db, note)
            approval.continue_ready(self.config)
            approval.continue_ready(self.config)
            self.assertFalse(self.request(lane))

    def test_closed_parameter_schema_and_policy(self) -> None:
        with self.assertRaises(ValueError):
            self.request("not-registered-v1")
        first = self.submit(self.lanes[0])
        path = self.root / "approved" / (first.task + ".json")
        record = json.loads(path.read_bytes())
        record["parameters"]["argv"] = ["/bin/sh"]
        setup.publish_file(path, routing.encode(record), 0o600)
        with self.assertRaises(ValueError):
            approval.approved(self.config, path, submit=True)

    def test_reclaim_fences_old_result_and_preserves_fifo(self) -> None:
        lane = self.lanes[0]
        first = self.submit(lane)
        self.submit(lane)
        raw = self.request(lane)
        claim = routing.parse_offer(raw)
        with self.assertRaisesRegex(ValueError, "retirement not proven"):
            routing.reclaim(self.journal, claim, verify_retired=lambda _: False)
        self.assertEqual(self.request(lane), raw)
        routing.reclaim(self.journal, claim, verify_retired=lambda item: item == claim)
        second = routing.parse_offer(self.request(lane))
        self.assertEqual((second.task, second.claim_gen), (first.task, 2))
        self.claims[first.task] = raw
        with self.assertRaisesRegex(ValueError, "stale"):
            self.end(first, True, b"stale result")

    def test_two_claims_over_mutual_tls(self) -> None:
        import socket
        import ssl

        from test_roundtrip import identity

        from dispatch_core import transport

        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        sc, sp = identity(self.root, "server", server)
        cc, cp = identity(self.root, "client", client)
        server.verify_mode = ssl.CERT_REQUIRED
        server.load_verify_locations(cafile=cc)
        client.load_verify_locations(cafile=sc)
        client.minimum_version = ssl.TLSVersion.TLSv1_3
        spool = self.root / "outbox"
        spool.mkdir(mode=0o700)
        cfg = self.root / "sender.json"
        setup.publish_file(
            cfg,
            routing.encode(
                dict(
                    server_name="server",
                    local_pin=cp,
                    worker_config="worker",
                    spool=str(spool),
                )
            ),
            0o600,
        )
        first, second = map(self.submit, self.lanes)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            service = transport.Intake(
                server,
                listener,
                {cp: (routing.handler(self.journal, self.lanes, self.key, cp),)},
            )
            service.start()
            try:
                peer, port = listener.getsockname()
                with (
                    patch(
                        "dispatch_core.sender.connection",
                        return_value=(peer, port, client, sp, self.key),
                    ),
                    patch("dispatch_core.cli.target_binding", return_value="e" * 64),
                    patch(
                        "dispatch_core.cli.routed_caps",
                        return_value=(1, 1024, 4096, 30),
                    ),
                ):
                    names = tuple(self.lanes)
                    self.assertIsNone(
                        routing.discover(
                            cfg, names, free_slots=1, capacity=(1, 128, 4096)
                        )
                    )
                    left = routing.discover(
                        cfg, names, free_slots=2, capacity=(1, 1024, 4096)
                    )
                    right = routing.discover(
                        cfg, names[1:], free_slots=1, capacity=(1, 1024, 4096)
                    )
                    assert left and right
                    routing.heartbeat(cfg, left)
                    routing.heartbeat(cfg, right)
                    self.assertEqual((left.task, right.task), (first.task, second.task))
                    routing.finish(cfg, right, False, b"child exited with code 1")
                    routing.finish(cfg, left, True, b"dynamic verified output")
                    self.assertIsNone(
                        routing.discover(
                            cfg, names, free_slots=1, capacity=(1, 1024, 4096)
                        )
                    )
            finally:
                service.stop()
