"""Report rendering: filenames, escaping and degraded states."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from modules.compare_runs import (
    DIFF_INT_FIELDS,
    DIFF_LIST_FIELDS,
    DIFF_SCORE_FIELDS,
    DIFF_TEXT_FIELDS,
)
from modules.report import GREY, _safe_url, generate_report

TEMPLATES = Path(__file__).resolve().parents[1] / "modules" / "templates"


def _seed(output_dir: Path, **overrides: object) -> None:
    data: dict[str, object] = {
        "username": "janedoe",
        "email": "janedoe@example.com",
        "platforms_found": 0,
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
        "platforms": [],
        "profile_urls": [],
        "notes": [],
    }
    data.update(overrides)
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "analysis_result.json").write_text(
        json.dumps(data), encoding="utf-8"
    )


def _seed_diff(
    output_dir: Path,
    generated_at: str | None,
    changed: list[dict[str, object]] | None = None,
    baseline_username: str | None = None,
    baseline_generated_at: str | None = None,
) -> None:
    payload: dict[str, object] = {
        "schema_version": 1,
        "baseline_username": baseline_username,
        "baseline_generated_at": baseline_generated_at,
        "baseline_risk_score": 1,
        "current_risk_score": 0,
        "score_delta": -1,
        "baseline_flag": "Moderate Risk",
        "current_flag": "Low Risk",
        "platforms_found_delta": -1,
        "added": [],
        "added_unconfirmed": [],
        "removed": [],
        "newly_blocked": [
            {
                "name": "HackerNews",
                "url": "https://news.ycombinator.com/user?id=u",
                "status": "unconfirmed",
                "previous_status": "verified",
                "http_status": 419,
            }
        ],
        "newly_verified": [],
        "changed": changed or [],
        "unchanged": 0,
    }
    if generated_at is not None:
        payload["generated_at"] = generated_at
    (output_dir / "run_diff.json").write_text(json.dumps(payload), encoding="utf-8")


def _history_entry(
    run_dir: Path, generated_at: str | None, score: int = 1, found: int = 3
) -> dict[str, object]:
    return {
        "generated_at": generated_at,
        "risk_score": score,
        "flag": "Moderate Risk",
        "username": "janedoe",
        "platforms_found": found,
        "platforms_unconfirmed": 0,
        "run_dir": str(run_dir),
    }


def _seed_history(output_dir: Path, payload: object) -> None:
    (output_dir / "history.json").write_text(json.dumps(payload), encoding="utf-8")


def test_history_section_shows_score_and_profile_movement(tmp_path: Path) -> None:
    _seed(tmp_path, generated_at="2026-12-12T10:00:00Z")
    first = _history_entry(
        tmp_path / "2026-12-05", "2026-12-05T10:00:00Z", score=1, found=3
    )
    latest = _history_entry(tmp_path, "2026-12-12T10:00:00Z", score=4, found=6)
    _seed_history(
        tmp_path,
        {
            "schema_version": 1,
            "count": 2,
            "first": first,
            "latest": latest,
            "score_delta": 3,
            "platforms_delta": 3,
            "series": [first, latest],
        },
    )

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    html = Path(result).read_text(encoding="utf-8")
    assert "Run History (2 runs)" in html
    assert "3 &rarr; 6" in html
    assert "(+3)" in html


def test_malformed_history_is_ignored(tmp_path: Path) -> None:
    _seed(tmp_path, generated_at="2026-12-12T10:00:00Z")
    _seed_history(tmp_path, {"count": "2", "series": []})

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    assert "Run History" not in Path(result).read_text(encoding="utf-8")


def test_history_without_the_movement_keys_is_ignored(tmp_path: Path) -> None:
    _seed(tmp_path, generated_at="2026-12-12T10:00:00Z")
    first = _history_entry(tmp_path / "2026-12-05", "2026-12-05T10:00:00Z", score=1)
    latest = _history_entry(tmp_path, "2026-12-12T10:00:00Z", score=4)
    _seed_history(
        tmp_path,
        {
            "schema_version": 1,
            "count": 2,
            "first": first,
            "latest": latest,
            "score_delta": 3,
            "series": [first, latest],
        },
    )

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    assert "Run History" not in Path(result).read_text(encoding="utf-8")


def test_history_left_by_an_earlier_run_is_ignored(tmp_path: Path) -> None:
    _seed(tmp_path, generated_at="2026-12-19T10:00:00Z")
    first = _history_entry(tmp_path / "2026-12-05", "2026-12-05T10:00:00Z", score=1)
    old = _history_entry(tmp_path, "2026-12-12T10:00:00Z", score=4)
    _seed_history(
        tmp_path,
        {
            "schema_version": 1,
            "count": 2,
            "first": first,
            "latest": old,
            "score_delta": 3,
            "platforms_delta": 0,
            "series": [first, old],
        },
    )

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    assert "Run History" not in Path(result).read_text(encoding="utf-8")


def test_report_filename_is_derived_from_a_safe_slug(tmp_path: Path) -> None:
    _seed(tmp_path, username="../../x<y>")

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    path = Path(result)
    assert path.parent == tmp_path
    assert path.name == "report_x_y.html"


def test_non_numeric_score_does_not_crash(tmp_path: Path) -> None:
    _seed(tmp_path, risk_score="High")

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    html = Path(result).read_text(encoding="utf-8")
    assert "n/a" in html
    assert GREY in html


def test_incomplete_assessment_is_labelled(tmp_path: Path) -> None:
    _seed(
        tmp_path,
        assessment_complete=False,
        risk_score=None,
        flag="Incomplete - not assessed",
        warnings=["Username discovery did not run."],
    )

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    html = Path(result).read_text(encoding="utf-8")
    assert "Incomplete - not assessed" in html
    assert "No score is reported" in html
    assert "Username discovery did not run." in html
    assert GREY in html


def test_html_is_escaped(tmp_path: Path) -> None:
    _seed(tmp_path, notes=["<img src=x onerror=alert(1)>"])

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    html = Path(result).read_text(encoding="utf-8")
    assert "&lt;img src=x" in html
    assert "<img src=x" not in html


def test_platform_table_renders_http_status(tmp_path: Path) -> None:
    _seed(
        tmp_path,
        platforms_found=1,
        platforms=[
            {
                "name": "GitHub",
                "url": "https://www.github.com/janedoe",
                "http_status": 200,
                "response_time_s": 0.4,
            }
        ],
        profile_urls=["https://www.github.com/janedoe"],
    )

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    html = Path(result).read_text(encoding="utf-8")
    assert "<td>GitHub</td>" in html
    assert ">200<" in html


def test_platform_table_shows_confidence(tmp_path: Path) -> None:
    _seed(
        tmp_path,
        platforms_found=1,
        platforms_unconfirmed=1,
        platforms=[
            {
                "name": "HackerNews",
                "url": "https://news.ycombinator.com/user?id=u",
                "http_status": 419,
                "confidence": "unconfirmed",
            }
        ],
    )

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    html = Path(result).read_text(encoding="utf-8")
    assert "<th>Status</th>" in html
    assert "<td>unconfirmed</td>" in html
    assert "1 claimed profile(s) are unconfirmed" in html


def test_baseline_comparison_is_rendered(tmp_path: Path) -> None:
    _seed(tmp_path, generated_at="2026-12-05T10:00:00Z")
    _seed_diff(tmp_path, "2026-12-05T10:00:00Z")

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    html = Path(result).read_text(encoding="utf-8")
    assert "Changes Since Baseline" in html
    assert "Blocked: HackerNews" in html
    assert "&lt;" not in html.split("Changes Since Baseline")[1]


def test_stale_baseline_comparison_is_not_rendered(tmp_path: Path, capsys) -> None:
    _seed(tmp_path, generated_at="2026-12-12T10:00:00Z")
    _seed_diff(tmp_path, "2026-12-05T10:00:00Z")

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    html = Path(result).read_text(encoding="utf-8")
    assert "Changes Since Baseline" not in html
    assert "does not describe this run" in capsys.readouterr().out


def test_unusable_comparison_is_dropped(tmp_path: Path, capsys) -> None:
    _seed(tmp_path, generated_at="2026-12-05T10:00:00Z")
    # A partial file once reached the template and raised UndefinedError.
    (tmp_path / "run_diff.json").write_text(
        json.dumps({"schema_version": 1, "generated_at": "2026-12-05T10:00:00Z"}),
        encoding="utf-8",
    )

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    assert "Changes Since Baseline" not in Path(result).read_text(encoding="utf-8")
    assert "not usable" in capsys.readouterr().out


def test_undated_comparison_is_rendered(tmp_path: Path) -> None:
    # Comparisons written before generated_at existed still belong to the
    # undated run beside them, so they are shown rather than dropped.
    _seed(tmp_path)
    _seed_diff(tmp_path, None)

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    assert "Changes Since Baseline" in Path(result).read_text(encoding="utf-8")


def test_default_template_ships_inside_the_package() -> None:
    from modules.report import DEFAULT_TEMPLATES_DIR

    assert (DEFAULT_TEMPLATES_DIR / "report_template.html").is_file()


def test_missing_analysis_returns_none(tmp_path: Path) -> None:
    assert generate_report(output_dir=tmp_path, templates_dir=TEMPLATES) is None


def test_generation_is_atomic(tmp_path: Path) -> None:
    _seed(tmp_path)

    generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert not list(tmp_path.glob("*.tmp"))
    assert not list(tmp_path.glob(".*.tmp"))


def test_non_http_profile_urls_are_not_rendered_as_links(tmp_path: Path) -> None:
    _seed(
        tmp_path,
        platforms_found=3,
        platforms=[
            {"name": "Evil", "url": "javascript:alert(1)", "http_status": 200},
            {"name": "Data", "url": "data:text/html,<script>alert(1)</script>"},
            {"name": "Smuggled", "url": "java\nscript:alert(1)"},
        ],
    )

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    html = Path(result).read_text(encoding="utf-8")
    assert 'href="javascript' not in html.lower()
    assert 'href="data' not in html.lower()
    assert 'href="java' not in html.lower()
    # The addresses are still shown so an analyst can see what was rejected.
    assert "javascript:alert(1)" in html


def test_http_status_change_is_listed_in_the_report(tmp_path: Path) -> None:
    _seed(tmp_path, generated_at="2026-12-05T10:00:00Z")
    _seed_diff(
        tmp_path,
        "2026-12-05T10:00:00Z",
        changed=[
            {
                "name": "Site",
                "url": "https://example.example/u",
                "status": "verified",
                "http_status": 204,
                "previous_http_status": 200,
            }
        ],
    )

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    html = Path(result).read_text(encoding="utf-8")
    assert "HTTP changed: Site" in html
    assert "200 &rarr; 204" in html


def test_profile_url_fallback_list_is_sanitised(tmp_path: Path) -> None:
    _seed(
        tmp_path,
        platforms=[],
        profile_urls=["javascript:alert(1)", "https://www.github.com/janedoe"],
    )

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    html = Path(result).read_text(encoding="utf-8")
    assert 'href="javascript:alert(1)"' not in html
    assert '<a href="https://www.github.com/janedoe"' in html


def test_the_template_reads_only_diff_fields_that_are_validated() -> None:
    template = (TEMPLATES / "report_template.html").read_text(encoding="utf-8")
    read = set(re.findall(r"run_diff\.([a-z_]+)", template))
    validated = (
        set(DIFF_SCORE_FIELDS)
        | set(DIFF_INT_FIELDS)
        | set(DIFF_LIST_FIELDS)
        | set(DIFF_TEXT_FIELDS)
    )

    assert read <= validated, read - validated


def test_baseline_identity_is_shown_in_the_comparison(tmp_path: Path) -> None:
    _seed(tmp_path, generated_at="2026-12-05T10:00:00Z")
    _seed_diff(
        tmp_path,
        "2026-12-05T10:00:00Z",
        baseline_username="janedoe",
        baseline_generated_at="2026-12-04T10:00:00Z",
    )

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    html = Path(result).read_text(encoding="utf-8")
    assert "Baseline: janedoe" in html
    assert "(2026-12-04T10:00:00Z)" in html


def test_comparison_without_the_unconfirmed_list_is_dropped(
    tmp_path: Path, capsys
) -> None:
    _seed(tmp_path, generated_at="2026-12-05T10:00:00Z")
    _seed_diff(tmp_path, "2026-12-05T10:00:00Z")
    diff = json.loads((tmp_path / "run_diff.json").read_text(encoding="utf-8"))
    diff.pop("added_unconfirmed")
    (tmp_path / "run_diff.json").write_text(json.dumps(diff), encoding="utf-8")

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    assert "Changes Since Baseline" not in Path(result).read_text(encoding="utf-8")
    assert "not usable" in capsys.readouterr().out


@pytest.mark.parametrize(
    "value",
    [
        None,
        42,
        "",
        "   ",
        "//example.com/u",
        "ftp://example.com/u",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "http://",
        "https:///",
        "http:///etc/passwd",
        "http://example.com:bad",
        "http://@evil.example",
        "http://user:pass@example.com",
        "https://evil.com\\.example.com",
        "java\nscript:alert(1)",
    ],
)
def test_safe_url_rejects_values_that_are_not_plain_links(value: object) -> None:
    assert _safe_url(value) == ""


def test_safe_url_keeps_http_and_https_links() -> None:
    assert _safe_url("https://example.com/u") == "https://example.com/u"
    assert _safe_url("https://example.com:8443/u") == "https://example.com:8443/u"
    assert _safe_url("  HTTP://EXAMPLE.COM/u  ") == "HTTP://EXAMPLE.COM/u"


def test_missing_template_is_reported(tmp_path: Path, capsys) -> None:
    _seed(tmp_path)
    templates = tmp_path / "templates"
    templates.mkdir()

    assert generate_report(output_dir=tmp_path, templates_dir=templates) is None

    assert "Report template not found" in capsys.readouterr().out


def test_pdf_is_reported_only_when_a_file_is_written(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    _seed(tmp_path)

    def render(html: str, pdf: str, **kwargs: object) -> None:
        Path(pdf).write_bytes(b"%PDF-1.4\n")

    monkeypatch.setattr("modules.report.pdfkit.from_file", render)

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    assert result.endswith(".pdf")
    assert Path(result).read_bytes().startswith(b"%PDF")
    assert "PDF report written" in capsys.readouterr().out


def test_pdf_that_is_not_written_falls_back_to_html(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    _seed(tmp_path)
    stale = tmp_path / "report_janedoe.pdf"
    stale.write_bytes(b"stale output")
    monkeypatch.setattr("modules.report.pdfkit.from_file", lambda *args, **kwargs: None)

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    assert result.endswith(".html")
    assert not stale.exists()
    out = capsys.readouterr().out
    assert "PDF generation failed (OSError): the renderer produced no PDF" in out
    assert "HTML report is still available" in out


def test_empty_pdf_is_removed_and_falls_back_to_html(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    _seed(tmp_path)

    def render(html: str, pdf: str, **kwargs: object) -> None:
        Path(pdf).write_bytes(b"")

    monkeypatch.setattr("modules.report.pdfkit.from_file", render)

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    assert result.endswith(".html")
    assert not (tmp_path / "report_janedoe.pdf").exists()
    assert "produced no PDF" in capsys.readouterr().out


def test_partial_pdf_is_removed_when_the_renderer_fails(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    _seed(tmp_path)

    def render(html: str, pdf: str, **kwargs: object) -> None:
        Path(pdf).write_bytes(b"%PDF-partial")
        raise OSError("renderer crashed")

    monkeypatch.setattr("modules.report.pdfkit.from_file", render)

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    assert result.endswith(".html")
    assert not (tmp_path / "report_janedoe.pdf").exists()
    assert "renderer crashed" in capsys.readouterr().out


def test_non_pdf_output_is_removed_and_reported(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    _seed(tmp_path)

    def render(html: str, pdf: str, **kwargs: object) -> None:
        Path(pdf).write_bytes(b"not a pdf")

    monkeypatch.setattr("modules.report.pdfkit.from_file", render)

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    assert result.endswith(".html")
    assert not (tmp_path / "report_janedoe.pdf").exists()
    assert "not a PDF" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("score", "flag", "color"),
    [
        (3, "High Risk", "red"),
        (1, "Moderate Risk", "orange"),
        (0, "Low Risk", "green"),
    ],
)
def test_risk_score_sets_the_headline_colour(
    tmp_path: Path, score: int, flag: str, color: str
) -> None:
    _seed(tmp_path, risk_score=score, flag=flag)

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    html = Path(result).read_text(encoding="utf-8")
    assert f'style="color: {color};"' in html


def test_dated_comparison_is_not_rendered_for_an_undated_run(
    tmp_path: Path, capsys
) -> None:
    _seed(tmp_path)
    _seed_diff(tmp_path, "2026-12-05T10:00:00Z")

    result = generate_report(output_dir=tmp_path, templates_dir=TEMPLATES)

    assert result is not None
    assert "Changes Since Baseline" not in Path(result).read_text(encoding="utf-8")
    assert "does not describe this run" in capsys.readouterr().out
