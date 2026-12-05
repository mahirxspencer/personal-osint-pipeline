"""HTML and optional PDF report generation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pdfkit
from jinja2 import Environment, FileSystemLoader, TemplateNotFound, select_autoescape

from modules.util import read_json, safe_slug, write_text_atomic

GREY = "#6b7280"
# The template ships inside the package so an installed console script finds it
# from any working directory.
DEFAULT_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


def _coerce_score(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _safe_url(value: Any) -> str:
    """Return the URL only if it is a plain http(s) link, otherwise "".

    Profile URLs come from third-party data, so anything carrying another
    scheme (javascript:, data:, vbscript:, file:) is refused instead of being
    written into an href. Whitespace and control characters are rejected too,
    since browsers strip them and ``java\nscript:`` would otherwise smuggle a
    scheme past the check.
    """
    if not isinstance(value, str):
        return ""
    candidate = value.strip()
    if not candidate:
        return ""
    if any(char.isspace() or ord(char) < 0x20 for char in candidate):
        return ""
    scheme, separator, rest = candidate.partition(":")
    if not separator or scheme.lower() not in {"http", "https"}:
        return ""
    if not rest.startswith("//") or not rest.strip("/"):
        return ""
    return candidate


def _usable_history(
    history: Any, output_path: Path, generated_at: Any
) -> dict[str, Any] | None:
    """Return a history payload only when it is well formed and describes this run.

    history.json is data on disk, so it can be hand-edited, left half-written by an
    interrupted run, or left behind by an earlier run in the same directory. The
    template trusts its shapes, so anything unexpected is dropped here instead.
    """
    if not isinstance(history, dict):
        return None
    if not isinstance(history.get("count"), int) or history["count"] < 1:
        return None
    series = history.get("series")
    if not isinstance(series, list):
        return None
    if not isinstance(history.get("first"), dict):
        return None
    if not isinstance(history.get("latest"), dict):
        return None

    current = output_path.resolve()
    for entry in series:
        if not isinstance(entry, dict):
            continue
        run_dir = entry.get("run_dir")
        if not isinstance(run_dir, str) or not run_dir:
            continue
        try:
            same_dir = Path(run_dir).resolve() == current
        except OSError:
            continue
        # The stamp ties the series to the analysis beside it: a leftover file from
        # an earlier run in this directory would carry a different one.
        if same_dir and entry.get("generated_at") == generated_at:
            return history
    return None


def generate_report(
    output_dir: str | Path = "output", templates_dir: str | Path | None = None
) -> str | None:
    print("[+] Generating report...")

    output_path = Path(output_dir)
    analysis_path = output_path / "analysis_result.json"
    try:
        data = read_json(analysis_path)
    except (OSError, ValueError) as exc:
        print(f"[!] Failed to load analysis data: {exc}")
        return None

    resolved_templates = (
        Path(templates_dir) if templates_dir is not None else DEFAULT_TEMPLATES_DIR
    )
    env = Environment(
        loader=FileSystemLoader(str(resolved_templates)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    env.filters["safe_url"] = _safe_url
    try:
        template = env.get_template("report_template.html")
    except TemplateNotFound:
        print(f"[!] Report template not found in {resolved_templates}")
        return None

    diff_path = output_path / "run_diff.json"
    if diff_path.exists():
        try:
            data["run_diff"] = read_json(diff_path)
        except (OSError, ValueError) as exc:
            print(f"[!] Ignoring unreadable run comparison: {exc}")

    history_path = output_path / "history.json"
    if history_path.exists():
        try:
            history = _usable_history(
                read_json(history_path), output_path, data.get("generated_at")
            )
            if history is not None:
                data["history"] = history
        except (OSError, ValueError) as exc:
            print(f"[!] Ignoring unreadable run history: {exc}")

    complete = data.get("assessment_complete", True) is not False
    score = _coerce_score(data.get("risk_score"))
    if not complete or score is None:
        risk_color = GREY
    elif score >= 3:
        risk_color = "red"
    elif score >= 1:
        risk_color = "orange"
    else:
        risk_color = "green"

    data["risk_color"] = risk_color
    data["risk_score"] = score
    data["assessment_complete"] = complete

    rendered = template.render(**data)
    output_path.mkdir(parents=True, exist_ok=True)
    html_path = output_path / f"report_{safe_slug(str(data.get('username') or ''))}.html"
    write_text_atomic(html_path, rendered)
    print(f"[+] HTML report written to: {html_path}")

    pdf_path = html_path.with_suffix(".pdf")
    try:
        pdfkit.from_file(str(html_path), str(pdf_path))
        print(f"[+] PDF report written to: {pdf_path}")
        return str(pdf_path)
    except Exception as exc:
        print(f"[!] PDF generation failed ({type(exc).__name__}): {exc}")
        print("[+] HTML report is still available.")
        return str(html_path)


if __name__ == "__main__":
    generate_report()
