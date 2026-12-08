"""HTML and optional PDF report generation."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pdfkit
from jinja2 import Environment, FileSystemLoader, TemplateNotFound, select_autoescape

from modules.compare_runs import load_diff_for_report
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
    scheme past the check. The link must also name a host: ``http:///x`` is
    resolved by a browser against a different host than the one recorded, and
    embedded credentials are not part of a profile link.
    """
    if not isinstance(value, str):
        return ""
    candidate = value.strip()
    if not candidate:
        return ""
    if any(char.isspace() or ord(char) < 0x20 for char in candidate):
        return ""
    if "\\" in candidate:
        # Browsers normalize backslashes to slashes, so a host containing one
        # can resolve somewhere other than the string that was recorded.
        return ""
    try:
        parsed = urlsplit(candidate)
        # Reading the port rejects a non-numeric one instead of rendering it.
        _ = parsed.port
    except ValueError:
        return ""
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return ""
    if parsed.username is not None or parsed.password is not None:
        return ""
    return candidate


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

    run_diff = load_diff_for_report(output_path, data.get("generated_at"))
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
        # A renderer that writes nothing must not leave an older PDF behind to
        # be reported as this run's output.
        pdf_path.unlink(missing_ok=True)
        pdfkit.from_file(str(html_path), str(pdf_path))
        if not pdf_path.is_file() or pdf_path.stat().st_size == 0:
            raise OSError("the renderer produced no PDF")
        with pdf_path.open("rb") as rendered_pdf:
            if rendered_pdf.read(5) != b"%PDF-":
                raise OSError("the renderer produced a file that is not a PDF")
    except Exception as exc:
        # A partial file left by a failed renderer must not look like output.
        try:
            pdf_path.unlink(missing_ok=True)
        except OSError as cleanup_error:
            print(f"[!] Could not remove the incomplete PDF: {cleanup_error}")
        print(f"[!] PDF generation failed ({type(exc).__name__}): {exc}")
        print("[+] HTML report is still available.")
        return str(html_path)
    print(f"[+] PDF report written to: {pdf_path}")
    return str(pdf_path)


if __name__ == "__main__":
    generate_report()
