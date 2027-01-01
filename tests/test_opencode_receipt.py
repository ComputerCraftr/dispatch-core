# SPDX-License-Identifier: BSD-3-Clause
import json
import unittest
from pathlib import Path
from typing import Any

from dispatch_core.opencode_receipt import FreshTurn


class FreshTests(unittest.TestCase):
    def setUp(self) -> None:
        self.turn = FreshTurn.new("a" * 64)

        self.base = "http://127.0.0.1:9090/v1"
        self.route: dict[str, Any] = dict(
            package="aisdk:@ai-sdk/openai-compatible",
            settings=dict(baseURL=self.base, timeout=90000),
            models={"small": {}, "large": {}},
        )
        self.info: dict[str, Any] = dict(
            model=dict(providerID="local", model="small"),
            providers={"local": self.route},
            permissions=[dict(action="*", resource="*", effect="deny")],
            policies=[
                dict(action="provider.use", resource="*", effect="deny"),
                dict(action="provider.use", resource="local", effect="allow"),
            ],
            update="disable",
            share="disabled",
            agents={k: dict(disabled=True) for k in ["title", "summary", "compaction"]},
        )

    def command(self, **options: object) -> list[str]:
        sources = [
            dict(type="document", path="/private/opencode.json", info=self.info),
            dict(type="directory", path="/private"),
        ]
        profile: dict[str, object] = dict(provider="local", base_url=self.base)
        profile.update(options)
        return self.turn.argv(
            Path("/bin/opencode"),
            profile=profile,
            sources=json.dumps(sources).encode(),
            inventory=b'{"data":[{"id":"small"},{"id":"large"},{"id":"unconfigured"}]}',
        )

    def test_default_and_explicit_local_model(self) -> None:
        self.assertNotIn("--model", self.command())
        for value in ("large", "local/large"):
            argv = self.command(model=value)
            self.assertEqual(argv[argv.index("--model") + 1], "local/large")
        self.info["model"]["model"] = "large"
        self.assertNotIn("--model", self.command())

    def test_reject_external_or_unverified_selection(self) -> None:
        for alias in [
            "other/large",
            "unknown",
            "unconfigured",
            "--auto",
            "",
            "local/../other",
        ]:
            with self.assertRaises(ValueError):
                self.command(model=alias)
        self.route["models"]["missing"] = {}
        with self.assertRaises(ValueError):
            self.command(model="missing")
        self.route["models"]["large"] = {
            "settings": {"baseURL": "https://external.invalid"}
        }
        with self.assertRaises(ValueError):
            self.command(model="large")
        self.info["model"]["providerID"] = "external"
        with self.assertRaises(ValueError):
            self.command()
        self.info["model"]["providerID"] = "local"
        for url in [
            "http://127.0.0.1:9090@external.invalid/v1",
            "http://localhost:9090/v1",
            "http://127.0.0.1:99999/v1",
            "https://external.invalid/v1",
        ]:
            self.route["settings"]["baseURL"] = url
            with self.assertRaises(ValueError):
                self.command(base_url=url)
        self.route["settings"]["baseURL"] = self.base
        self.info["policies"] = []
        with self.assertRaises(ValueError):
            self.command()

    def transcript(self, change: str = "") -> bytes:
        lines: list[bytes] = []
        fixture: list[tuple[str, dict[str, object]]] = [
            ("step_start", {}),
            ("text", dict(text="DISPATCH_ACCEPTED " + self.turn.event, time={})),
            ("step_finish", dict(reason="stop", cost=0, tokens={})),
        ]
        for i, (kind, extra) in enumerate(fixture):
            part: dict[str, object] = dict(
                id=f"prt_{i}",
                messageID="msg_1",
                sessionID=self.turn.session,
                type=kind.replace("_", "-"),
                **extra,
            )
            if change == "mixed" and i == 1:
                part["messageID"] = "msg_2"
            if change == "other" and i == 0:
                part["sessionID"] = "ses_wrong"
            if change == "tool" and i == 1:
                part["type"] = "tool"
            if change == "busy" and i == 2:
                part["reason"] = "length"
            if change == "duplicate":
                part["id"] = "prt_0"
            lines.append(
                json.dumps(
                    dict(timestamp=i, type=kind, sessionID=self.turn.session, part=part)
                ).encode()
                + b"\n"
            )
        return b"".join(lines)

    def test_fresh_only(self) -> None:
        argv = self.command()
        self.assertEqual(argv[argv.index("--session") + 1], self.turn.session)
        self.assertFalse({"--continue", "--auto", "--server"} & set(argv))
        self.assertEqual(
            self.turn.verify(0, self.transcript()), (self.turn.session, "msg_1")
        )
        with self.assertRaises(ValueError):
            FreshTurn.new(self.turn.event).verify(0, self.transcript())
        with self.assertRaises(ValueError):
            FreshTurn.new("latest")
        with self.assertRaises(ValueError):
            self.command(model="--auto")

    def test_refuse_incomplete_or_mismatched(self) -> None:
        data = self.transcript()
        for raw in [
            data[:-1],
            data + data,
            data.splitlines(keepends=True)[0],
            data.replace(b"a" * 64, b"b" * 64),
            data.replace(b'"timestamp":', b'"timestamp":0,"timestamp":'),
            *(
                self.transcript(case)
                for case in ("mixed", "other", "tool", "busy", "duplicate")
            ),
        ]:
            with self.assertRaises(ValueError):
                self.turn.verify(0, raw)
        with self.assertRaises(ValueError):
            self.turn.verify(124, data)
