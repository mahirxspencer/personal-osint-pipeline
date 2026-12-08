"""Shared test setup: project import path and a PDF-free environment."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


@pytest.fixture(autouse=True)
def _no_pdf(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> None:
    """Never shell out to wkhtmltopdf from tests, except live-PDF tests."""
    if request.node.get_closest_marker("live_pdf") is not None:
        return

    def unavailable(*args: object, **kwargs: object) -> None:
        raise OSError("wkhtmltopdf is not available in tests")

    monkeypatch.setattr("modules.report.pdfkit.from_file", unavailable)
