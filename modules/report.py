"""HTML and optional PDF report generation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pdfkit
from jinja2 import Environment, FileSystemLoader, select_autoescape

from modules.util import read_json, safe_slug, write_text_atomic

GREY = "#6b7280"


def _coerce_score(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def generate_report(
    output_dir: str | Path = "output", templates_dir: str | Path = "templates"
) -> str | None:
    print("[+] Generating report...")

    output_path = Path(output_dir)
    analysis_path = output_path / "analysis_result.json"
    try:
        data = read_json(analysis_path)
    except (OSError, ValueError) as exc:
        print(f"[!] Failed to load analysis data: {exc}")
        return None

    env = Environment(
        loader=FileSystemLoader(str(templates_dir)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    template = env.get_template("report_template.html")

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
