"""Guards for the metadata a release depends on."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def _pyproject() -> dict[str, Any]:
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def _setuptools_floor() -> tuple[int, ...]:
    for requirement in _pyproject()["build-system"]["requires"]:
        text = str(requirement)
        if text.startswith("setuptools>="):
            parts = text.removeprefix("setuptools>=").split(".")
            return tuple(int(part) for part in parts)
    raise AssertionError("no setuptools requirement is declared")


def test_license_is_declared_and_shipped() -> None:
    project = _pyproject()["project"]

    assert project["license"] == "MIT"
    assert project["license-files"] == ["LICENSE"]
    assert (ROOT / "LICENSE").is_file()


def test_build_requires_a_setuptools_that_supports_license_expressions() -> None:
    # PEP 639 fields are rejected by anything older, so the floor is load-bearing.
    assert _setuptools_floor()[:2] >= (77, 0)


def test_the_report_template_is_listed_as_a_package() -> None:
    packages = _pyproject()["tool"]["setuptools"]["packages"]

    assert "modules.templates" in packages
