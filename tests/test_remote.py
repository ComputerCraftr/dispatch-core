# SPDX-License-Identifier: BSD-3-Clause
"""Exercise real child, validation, remote intake, retry and owner ACK."""

import hashlib
import json
import shutil
import socket
import ssl
import subprocess
import sys
import time
import unittest
from pathlib import Path

import test_cli
from test_roundtrip import identity

from dispatch_core import cli, completion, database, notifications


class Remote(unittest.TestCase):
    def test_end_to_end_once(self) -> None:
        f = test_cli.CliTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        root = f.root
        dest = root / "owner"
        spool = root / "spool"
        dest.mkdir(mode=0o700)
        spool.mkdir(mode=0o700)
        journal = dest / "dispatch.sqlite"
        ticket = "a" * 64
        target = "approved"
        binding = cli.target_binding(f.config, target)
        digest = hashlib.sha256(b"validated\n").hexdigest()
        task = hashlib.sha256(
            completion.request(target, binding, ticket, digest)
        ).hexdigest()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            local, port = sock.getsockname()

        def config(name: str, data: dict[str, object]) -> str:
            path = root / (name + ".json")
            path.write_text(json.dumps(data))
            path.chmod(0o600)
            return str(path)

        server, sp = identity(root, "server", ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
        client, cp = identity(root, "client", ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
        for k in root.glob("*.key"):
            k.chmod(0o600)
        base = dict(
            schema="dispatch-intake-v1",
            local=local,
            peer=local,
            port=port,
            openssl=shutil.which("openssl"),
        )
        rule = dict(
            kind="pull",
            target=target,
            binding=binding,
            ticket=ticket,
            expected=digest,
            journal=str(journal),
        )
        sc = config(
            "server",
            dict(
                **base,
                local_pin=sp,
                peer_pin=cp,
                certificate=str(server),
                key=str(root / "server.key"),
                peer_certificate=str(client),
                rules=[rule],
            ),
        )
        cc = config(
            "client",
            dict(
                **base,
                local_pin=cp,
                peer_pin=sp,
                certificate=str(client),
                key=str(root / "client.key"),
                peer_certificate=str(server),
            ),
        )
        ack = root / "ack"
        wc = config(
            "owner",
            dict(
                schema="dispatch-wake-v1",
                root=str(dest),
                argv=[
                    str(Path(sys.executable).resolve()),
                    "-B",
                    "-c",
                    "import sys; data=sys.stdin.read(); open(sys.argv[1],'x').write(data); print(data,end='')",
                    str(ack),
                ],
                timeout=5,
                retry_seconds=1,
            ),
        )
        python = [sys.executable, "-B", "-m"]
        args = ["--ticket", ticket, "--target", target, "--expected", digest]
        subprocess.run(
            [
                *python,
                "dispatch_core.remote",
                "submit",
                "--journal",
                str(journal),
                "--binding",
                binding,
                *args,
            ],
            check=True,
            timeout=10,
            capture_output=True,
        )

        def state() -> str:
            with database.transaction(journal) as db:
                return str(
                    db.execute("SELECT phase FROM work WHERE id=?", (task,)).fetchone()[
                        0
                    ]
                )

        self.assertEqual(state(), "awaiting_remote")
        with subprocess.Popen(
            [*python, "dispatch_core.cli", "--config", sc, "receive"]
        ) as listener:
            try:
                for _ in range(150):
                    if listener.poll() is not None:
                        self.fail("receiver exited")
                    try:
                        with socket.create_connection((local, port), 0.2):
                            break
                    except ConnectionRefusedError:
                        time.sleep(0.02)
                else:
                    self.fail("listener timeout")
                pull = [
                    *python,
                    "dispatch_core.remote",
                    "pull",
                    "--worker",
                    str(f.config),
                    "--config",
                    cc,
                    "--spool",
                    str(spool),
                    "--name",
                    "server",
                    *args,
                ]
                for _ in range(2):
                    result = subprocess.run(
                        pull, timeout=15, stdout=subprocess.PIPE, check=True
                    )
                    self.assertEqual(json.loads(result.stdout)["task"], task)
                    self.assertEqual(state(), "qualified")
                with database.transaction(root / "dispatch.sqlite") as db:
                    self.assertEqual(
                        db.execute("SELECT epoch FROM worker_jobs").fetchall(), [(1,)]
                    )
                for expected in ("consumed", "idle"):
                    out = subprocess.check_output(
                        [*python, "dispatch_core.wake", "--config", wc], timeout=10
                    )
                    self.assertEqual(json.loads(out)["status"], expected)
                with database.transaction(journal) as db:
                    (item,) = notifications.all_items(db)
                    self.assertEqual(
                        (item.state, item.attempts, item.event),
                        ("consumed", 1, ack.read_text().strip()),
                    )
            finally:
                listener.terminate()
                listener.wait(timeout=5)
