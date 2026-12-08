"""Real PDF rendering, skipped unless wkhtmltopdf is installed.

The normal suite never shells out to wkhtmltopdf; this module is the one
exception, so a CI job can prove the binary produces a non-empty file.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from modules.report import generate_report

TEMPLATES = Path(__file__).resolve().parents[1] / "modules" / "templates"

pytestmark = [
    pytest.mark.live_pdf,
    pytest.mark.skipif(
        shutil.which("wkhtmltopdf") is None, reason="wkhtmltopdf is not installed"
    ),
]


def test_wkhtmltopdf_writes_a_non_empty_pdf(tmp_path: Path) -> None:
    (tmp_path / "analysis_result.json").write_text(
        json.dumps(
            {
                "username": "janedoe",
                "email": "janedoe@example.com",
                "platforms_found": 1,
                "reused_across_platforms": False,
                "email_reputation": "low",
                "email_suspicious": False,
                "email_breached": "Not checked",
                "breach_count": 0,
                "risk_score": 0,
                "flag": "Low Risk",
                "assessment_complete": True,
                "sources": {"sherlock": {"status": "ok", "detail": ""}},
                "warnings": [],
                "platforms": [
                    {
                        "name": "GitHub",
                        "url": "https://github.com/janedoe",
                        "http_status": 200,
                    }
                ],
                "profile_urls": ["https://github.com/janedoe"],
                "notes": [],
            }
        ),
        encoding="utf-8",
    )

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    pdf = Path(result)
    assert pdf.suffix == ".pdf"
    assert pdf.stat().st_size > 0
