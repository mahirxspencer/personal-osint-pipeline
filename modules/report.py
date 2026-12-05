"""HTML and optional PDF report generation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pdfkit
from jinja2 import Environment, FileSystemLoader, TemplateNotFound, select_autoescape

from modules.history import load_for_report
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


def _diff_for(output_path: Path, data: dict[str, Any]) -> dict[str, Any] | None:
    """Return the comparison beside this run only when it describes this run.

    ``run_diff.json`` stays in the output directory after a run that used
    ``--compare-baseline``, so a later run into the same directory would
    otherwise render an old comparison as if it were current. The comparison
    records the ``generated_at`` of the analysis it was made from, and both
    sides must carry the same non-empty stamp.
    """
    diff_path = output_path / "run_diff.json"
    if not diff_path.is_file():
        return None
    try:
        diff = read_json(diff_path)
    except (OSError, ValueError) as exc:
        print(f"[!] Ignoring unreadable run comparison: {exc}")
        return None
    stamp = data.get("generated_at")
    if not isinstance(stamp, str) or not stamp or diff.get("generated_at") != stamp:
        print("[!] Ignoring run comparison that does not describe this run.")
        return None
    return diff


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

    run_diff = _diff_for(output_path, data)
    if run_diff is not None:
        data["run_diff"] = run_diff

    history = load_for_report(output_path)
    if history is not None:
        data["history"] = history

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
        print(
            "[!] Install wkhtmltopdf to enable PDF output: "
            "https://wkhtmltopdf.org/downloads.html"
        )
        print("[+] HTML report is still available.")
        return str(html_path)


if __name__ == "__main__":
    generate_report()
