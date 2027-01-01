# SPDX-License-Identifier: BSD-3-Clause
"""Match an owner-approved descriptor to a preconfigured authenticated pull rule."""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import logging
import os
import re
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

from . import database, notifications, routing, setup
from .fields import arguments, fields, pairs
from .trusted import checked_input_tool
from .trusted import require as require


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Approval:
    journal: Path
    project: Path
    source: str
    task: str
    ticket: str
    expected: str
    passed: bool = True

    @property
    def event(self) -> str:
        return sha(
            json.dumps(
                [self.task, self.ticket, self.expected], separators=(",", ":")
            ).encode()
        )

    def verify(self) -> notifications.Notification:
        with database.transaction(self.journal) as db:
            (item,) = (i for i in notifications.all_items(db) if i.event == self.event)
            require(
                (item.task, item.generation, item.evidence, item.state, item.attempts)
                == (self.task, self.ticket, self.expected, "attempted", 1)
            )
            notifications.current(db, item)
            row = db.execute(
                "SELECT payload FROM receipts WHERE task=? AND generation=? AND digest=? AND gate='result'",
                (self.task, self.ticket, self.expected),
            ).fetchone()
            require(row and row[0] and sha(row[0]) == self.expected)
            return item


def check_inputs(checks: object, home: Path) -> None:
    """Only local policy supplies argv. No substitutions from the transport."""
    from typing import cast

    if not isinstance(checks, list) or not 1 <= len(cast(list[object], checks)) <= 16:
        raise ValueError("missing source checks")
    for value in cast(list[object], checks):
        check = fields(value, {"argv", "executable_sha256", "stdout_sha256"})
        argv = list(arguments(check["argv"]))
        checked_input_tool(argv, check["executable_sha256"])
        require(sha(setup.run_tool(argv, home=home)) == check["stdout_sha256"])


def _lookup(journal: Path, event: str) -> tuple[str, str, bool, str]:
    with database.transaction(journal) as db:
        row = db.execute(
            """SELECT w.id,w.evidence,w.phase,r.policy FROM work w
          JOIN notifications n ON n.task=w.id AND n.generation=w.generation AND n.evidence=w.evidence
          JOIN routes r ON r.task=w.id AND r.ticket=w.generation WHERE n.event=? AND n.state='attempted'""",
            (event,),
        ).fetchone()
        if not row or row[2] not in ("qualified", "failed"):
            raise ValueError("unapproved notification")
        return str(row[0]), str(row[1]), row[2] == "qualified", str(row[3])


def _offer(policy: dict[str, object]) -> routing.Offer:
    params = routing.parameters(routing.encode(policy["parameters"]))
    task = str(policy["task"])
    return routing.Offer(
        str(policy["lane"]), str(policy["ticket"]), task, str(policy["binding"]), params
    )


def continuation(
    policy: dict[str, object], config: Path
) -> tuple[str, str, str] | None:
    task, ticket = policy.get("after_task"), policy.get("after_ticket")
    if "after_task" not in policy and "after_ticket" not in policy:
        return None
    require(isinstance(task, str) and re.fullmatch("[0-9a-f]{64}", task))
    require(isinstance(ticket, str) and re.fullmatch("[0-9a-f]{64}", ticket))
    require(policy.get("auto_submit") is False and task != policy.get("task"))
    parent = setup.private_json(config.parent / "approved" / (str(task) + ".json"))
    require(
        parent.get("schema") == "dispatch-approval-v1"
        and parent.get("approved") is True
    )
    require(parent.get("task") == task and parent.get("ticket") == ticket)
    return str(task), str(ticket), sha(routing.encode(parent))


def continue_ready(config: Path) -> None:
    """Queue explicitly staged ready items and consumed-parent successors."""
    cfg = setup.private_json(config)
    journal = Path(str(cfg["root"])) / "dispatch.sqlite"
    require(journal.resolve() == journal)
    with database.transaction(journal) as db:
        routing.ensure_schema(db)
    for path in sorted((config.parent / "approved").glob("*.json")):
        try:
            policy = setup.private_json(path)
            successor = "after_task" in policy or "after_ticket" in policy
            ready = (
                policy.get("ready_only") is True and policy.get("auto_submit") is True
            )
            if not successor and not ready:
                continue
            require(not (successor and ready))
            after = continuation(policy, config) if successor else None
            offer = _offer(policy)
            require(path == config.parent / "approved" / (offer.task + ".json"))
            with database.transaction(journal) as db:
                if after is not None and not routing.predecessor_ready(db, after):
                    continue
                row = db.execute(
                    "SELECT task,ticket,lane,offer,policy FROM routes WHERE task=?",
                    (offer.task,),
                ).fetchone()
                if row is not None:
                    require(
                        row
                        == (
                            offer.task,
                            offer.ticket,
                            offer.lane,
                            routing.encode_offer(offer),
                            sha(routing.encode(policy)),
                        )
                    )
                    if after is not None:
                        require(
                            db.execute(
                                "SELECT successor FROM continuations WHERE predecessor=? AND ticket=?",
                                after[:2],
                            ).fetchone()
                            == (offer.task,)
                        )
                    continue
                if "registered_peer" in policy and not routing.registered(
                    db, offer, policy["registered_peer"]
                ):
                    continue
            limit = policy["admit_by"]
            if type(limit) is not int or time.time() >= limit:
                continue
            approved(
                config, path, submit=True, expected_policy=sha(routing.encode(policy))
            )
        except (KeyError, OSError, TypeError, ValueError):
            logging.warning("invalid or unavailable staged approval: %s", path.name)


def approved(
    config: Path, path: Path, *, submit: bool, expected_policy: str | None = None
) -> Approval:
    cfg = setup.private_json(config)
    journal = Path(str(cfg["root"])) / "dispatch.sqlite"
    require(journal.resolve() == journal)
    original = path.stem
    receipt = None if submit else _lookup(journal, original)
    if receipt is not None:
        path = config.parent / "approved" / (receipt[0] + ".json")
    policy = setup.private_json(path)
    if expected_policy is not None:
        require(submit and sha(routing.encode(policy)) == expected_policy)
    require(policy["schema"] == "dispatch-approval-v1" and policy["approved"] is True)
    offer = _offer(policy)
    require(path == config.parent / "approved" / (offer.task + ".json"))
    project = Path(str(policy["project"]))
    require(project.resolve(strict=True) == project and project.is_dir())
    expected = ""
    if submit and "kind_sha256" in policy:
        require(expected_policy is not None)
        template = setup.private_json(config.parent / "kinds" / (offer.lane + ".json"))
        require(sha(routing.encode(template)) == policy["kind_sha256"])
    fingerprint = sha(routing.encode(policy))
    after = continuation(policy, config) if receipt is None else None
    if after is not None:
        with database.transaction(journal) as db:
            require(routing.predecessor_ready(db, after))
    check_inputs(policy["checks"], Path.home())
    if receipt is None:
        limit = policy["admit_by"]
        require(type(limit) is int and time.time() < limit)
        require(offer.lane in _allowed(config, journal))
        routing.queue(
            journal,
            offer,
            fingerprint,
            after=after,
            registered_peer=policy.get("registered_peer"),
        )
        outcome = True
    else:
        _, result, passed, commitment = receipt
        require(fingerprint == commitment)
        expected = result
        outcome = passed
    item = Approval(
        journal,
        project,
        routing.subject(json.loads(offer.parameters)),
        offer.task,
        offer.ticket,
        expected,
        outcome,
    )
    require(submit or original == item.event)
    return item


def _allowed(config: Path, journal: Path) -> tuple[str, ...]:
    from typing import cast

    rules = setup.private_json(config.parent / "receive.json")["rules"]
    if not isinstance(rules, list):
        raise ValueError("missing receiver rules")
    for value in cast(list[object], rules):
        if isinstance(value, dict):
            rule = cast(dict[str, object], value)
            if rule.get("kind") == "routes" and rule.get("journal") == str(journal):
                return routing.lanes(rule["lanes"])
    raise ValueError("missing route rule")


def _failure_record(
    db: sqlite3.Connection, item: notifications.Notification
) -> tuple[str, ...]:
    row = db.execute(
        "SELECT payload FROM receipts WHERE task=? AND generation=? AND digest=? AND gate='result'",
        (item.task, item.generation, item.evidence),
    ).fetchone()
    require(row and isinstance(row[0], bytes) and sha(row[0]) == item.evidence)
    terminal = fields(
        json.loads(row[0], object_pairs_hook=pairs), {"offer", "passed", "output"}
    )
    require(terminal["passed"] is False and isinstance(terminal["output"], str))
    task, ticket = routing.terminal_reference(terminal["offer"])
    require(task == item.task and ticket == item.generation)
    try:
        payload = bytes.fromhex(terminal["output"])
        failure = fields(
            json.loads(payload, object_pairs_hook=pairs),
            {"schema", "category", "output_base64"},
        )
        category = failure["category"]
        encoded = failure["output_base64"]
        require(
            failure["schema"] == "dispatch-failure-v1"
            and isinstance(category, str)
            and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", category) is not None
            and isinstance(encoded, str)
        )
        base64.b64decode(encoded, validate=True)
    except (ValueError, UnicodeError, binascii.Error) as error:
        raise ValueError("invalid failure receipt") from error
    return (
        item.event,
        item.task,
        item.generation,
        item.evidence,
        category,
        sha(payload),
    )


def _blockers(
    db: sqlite3.Connection, item: notifications.Notification
) -> list[tuple[str, ...]]:
    rows: list[tuple[str, ...]] = db.execute(
        """SELECT event,task,ticket,receipt,category,failure_sha256 FROM blockers
        WHERE event=? OR (task=? AND ticket=?)""",
        (item.event, item.task, item.generation),
    ).fetchall()
    return rows


def advanced(db: sqlite3.Connection, notice: notifications.Notification) -> bool:
    """Require a committed routed outcome in the acknowledgement transaction."""
    row: tuple[str, str | None, object] | None = db.execute(
        """SELECT w.phase, r.outcome, p.payload FROM work w
        JOIN routes r ON r.task=w.id AND r.ticket=w.generation
        JOIN receipts p ON p.task=w.id AND p.generation=w.generation
            AND p.digest=w.evidence AND p.gate='result'
        WHERE w.id=? AND w.generation=? AND w.evidence=?""",
        (notice.task, notice.generation, notice.evidence),
    ).fetchone()
    if row is None or row[0] != row[1] or row[0] not in ("qualified", "failed"):
        return False
    if not isinstance(row[2], bytes) or sha(row[2]) != notice.evidence:
        return False
    has_blockers = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='blockers'"
    ).fetchone()
    if not has_blockers:
        return row[0] == "qualified"
    records = _blockers(db, notice)
    if row[0] == "qualified":
        return not records
    return records == [_failure_record(db, notice)]


def _record_blocker(db: sqlite3.Connection, item: notifications.Notification) -> None:
    expected = _failure_record(db, item)
    db.execute("""CREATE TABLE IF NOT EXISTS blockers (
        event TEXT PRIMARY KEY, task TEXT NOT NULL, ticket TEXT NOT NULL,
        receipt TEXT NOT NULL, category TEXT NOT NULL, failure_sha256 TEXT NOT NULL,
        UNIQUE(task, ticket))""")
    row = _blockers(db, item)
    if not row:
        db.execute("INSERT INTO blockers VALUES (?,?,?,?,?,?)", expected)
    else:
        require(row == [expected])


def advance(config: Path, item: Approval) -> None:
    """Commit terminal status before returning the wake acknowledgement."""
    current = approved(
        config, config.parent / "approved" / (item.event + ".json"), submit=False
    )
    require(current == item)
    notified = current.verify()
    with database.transaction(item.journal) as db:
        require(notifications.current(db, notified) == notified)
        if not item.passed:
            _record_blocker(db, notified)
        result = "qualified" if item.passed else "failed"
        changed = db.execute(
            """UPDATE routes SET outcome=? WHERE task=? AND ticket=?
          AND (outcome IS NULL OR outcome=?)""",
            (result, item.task, item.ticket, result),
        )
        require(changed.rowcount == 1)


def submit(config: Path, task: str) -> str:
    require(re.fullmatch("[0-9a-f]{64}", task))
    return approved(
        config, config.parent / "approved" / (task + ".json"), submit=True
    ).task


def main() -> None:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("--task")
    args = parser.parse_args()
    config = Path(args.config)
    folder = config.parent / "approved"
    if args.task:
        print(submit(config, args.task))
        return
    failures: list[str] = []
    for path in sorted(folder.glob("*.json")):
        try:
            policy = setup.private_json(path)
            # A directory change can precede authenticated registration.
            # Only the wake sweep should attempt deferred admissions.
            if "registered_peer" in policy:
                continue
            if policy.get("auto_submit") is True and time.time() < int(
                str(policy["admit_by"])
            ):
                expected = (
                    sha(routing.encode(policy))
                    if policy.get("ready_only") is True
                    else None
                )
                print(
                    approved(config, path, submit=True, expected_policy=expected).task,
                    flush=True,
                )
        except (KeyError, OSError, ValueError, TypeError, RuntimeError):
            failures.append(path.name)
    if failures:
        raise ValueError(f"{len(failures)} invalid local approvals")


if __name__ == "__main__":
    main()
