"""Validate owner-controlled JSON before interpreting individual fields."""

from typing import Any, cast


def fields(value: object, keys: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("configuration object required")
    data = cast(dict[str, Any], value)
    if set(data) != keys:
        raise ValueError("unexpected configuration fields")
    return data


def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("duplicate configuration field")
    return result


def strings(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ValueError("string list required")
    checked: list[str] = []
    for item in cast(list[object], value):
        if not isinstance(item, str):
            raise ValueError("string required")
        checked.append(item)
    return tuple(checked)


def arguments(value: object) -> tuple[str, ...]:
    argv = strings(value)
    if (
        not argv
        or len(argv) > 128
        or any(not x or "\0" in x or len(x) > 8192 for x in argv)
        or not argv[0].startswith("/")
    ):
        raise ValueError("invalid argv")
    return argv
