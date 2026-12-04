"""Tests for the shared filename and atomic-write helpers."""

from __future__ import annotations

import json

import pytest

from modules.util import read_json, safe_slug, write_json_atomic, write_text_atomic


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("janedoe123", "janedoe123"),
        ("../../escaped", "escaped"),
        ("a/b", "a_b"),
        ("a<b>|c", "a_b_c"),
        ("  ..  ", "subject"),
        ("", "subject"),
        (None, "subject"),
        ("CON", "_CON"),
        ("x" * 200, "x" * 80),
    ],
)
def test_safe_slug_neutralises_untrusted_input(raw: str | None, expected: str) -> None:
    assert safe_slug(raw) == expected


def test_write_text_atomic_leaves_only_the_target(tmp_path) -> None:
    target = write_text_atomic(tmp_path / "nested" / "file.txt", "hello")

    assert target.read_text(encoding="utf-8") == "hello"
    assert [entry.name for entry in target.parent.iterdir()] == ["file.txt"]


def test_write_text_atomic_overwrites_without_partial_content(tmp_path) -> None:
    target = tmp_path / "file.txt"
    target.write_text("old content", encoding="utf-8")

    write_text_atomic(target, "new")

    assert target.read_text(encoding="utf-8") == "new"


def test_write_json_atomic_roundtrip(tmp_path) -> None:
    target = write_json_atomic(tmp_path / "data.json", {"b": 1, "a": [1, 2]})

    assert json.loads(target.read_text(encoding="utf-8")) == {"b": 1, "a": [1, 2]}
    assert not list(tmp_path.glob("*.tmp"))


def test_read_json_rejects_non_object(tmp_path) -> None:
    path = tmp_path / "list.json"
    path.write_text("[1, 2, 3]", encoding="utf-8")

    with pytest.raises(ValueError, match="did not contain a JSON object"):
        read_json(path)
