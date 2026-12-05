"""Record repeated scans of one subject so their scores can be read as a trend.

One run says how exposed someone is today; repeating it says whether that is
getting better or worse. This stage collects the analyses written under a
directory, orders them by the ``generated_at`` field the analysis records, and
writes ``history.json`` so the report can show the series.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from modules.util import read_json, write_json_atomic

SCHEMA_VERSION = 1
ANALYSIS_FILE = "analysis_result.json"
HISTORY_FILE = "history.json"


class HistoryError(RuntimeError):
    """Raised when the history directory or a run inside it cannot be used."""


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _score_text(value: Any) -> str:
    return "n/a" if value is None else str(value)


def _entry_from(analysis_path: Path, analysis: dict[str, Any]) -> dict[str, Any]:
    """Return one parsed analysis as a history entry."""
    generated_at = analysis.get("generated_at")
    score = analysis.get("risk_score")
    return {
        "generated_at": generated_at if isinstance(generated_at, str) else None,
        "risk_score": score if isinstance(score, int) else None,
        "flag": str(analysis.get("flag") or ""),
        "username": str(analysis.get("username") or ""),
        "platforms_found": _as_int(analysis.get("platforms_found")),
        "platforms_unconfirmed": _as_int(analysis.get("platforms_unconfirmed")),
        "run_dir": str(analysis_path.parent),
    }


def _entry(analysis_path: Path) -> dict[str, Any] | None:
    """Return one run as a history entry, or None when its file is unusable."""
    try:
        analysis = read_json(analysis_path)
    except (OSError, ValueError):
        return None
    return _entry_from(analysis_path, analysis)


def _sort_key(entry: dict[str, Any]) -> tuple[bool, str, str]:
    # A run written before generated_at existed cannot be dated. It predates
    # anything timestamped, so it sorts first, then the run directory breaks ties
    # between runs recorded within the same second.
    stamp = entry["generated_at"]
    dated = isinstance(stamp, str)
    return (dated, str(stamp) if dated else "", str(entry["run_dir"]))


def collect_runs(root: str | Path) -> list[dict[str, Any]]:
    """Return the readable analyses under ``root`` and its immediate children."""
    root_path = Path(root)
    if not root_path.is_dir():
        raise HistoryError(f"{root_path} is not a directory")
    try:
        children = sorted(child for child in root_path.iterdir() if child.is_dir())
    except OSError as exc:
        raise HistoryError(f"could not list {root_path}: {exc}") from exc

    entries: list[dict[str, Any]] = []
    for analysis_path in [root_path / ANALYSIS_FILE, *(c / ANALYSIS_FILE for c in children)]:
        if not analysis_path.is_file():
            continue
        entry = _entry(analysis_path)
        if entry is not None:
            entries.append(entry)
    return sorted(entries, key=_sort_key)


def summarise(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Describe a series: how many runs, the first and last, and the movement."""
    if not runs:
        return {
            "schema_version": SCHEMA_VERSION,
            "count": 0,
            "first": None,
            "latest": None,
            "score_delta": None,
            "platforms_delta": None,
            "series": [],
        }

    first, latest = runs[0], runs[-1]
    first_score, latest_score = first["risk_score"], latest["risk_score"]
    return {
        "schema_version": SCHEMA_VERSION,
        "count": len(runs),
        "first": first,
        "latest": latest,
        "score_delta": (
            latest_score - first_score
            if isinstance(first_score, int) and isinstance(latest_score, int)
            else None
        ),
        "platforms_delta": _as_int(latest["platforms_found"])
        - _as_int(first["platforms_found"]),
        "series": runs,
    }


def record_history(
    history_dir: str | Path, output_dir: str | Path = "output"
) -> dict[str, Any]:
    """Collect the runs under ``history_dir`` plus this one, and write history.json."""
    output_path = Path(output_dir)
    try:
        current = read_json(output_path / ANALYSIS_FILE)
    except (OSError, ValueError) as exc:
        raise HistoryError(f"could not read the current run: {exc}") from exc

    username = str(current.get("username") or "")
    runs = [run for run in collect_runs(history_dir) if run["username"] == username]

    current_dir = output_path.resolve()
    if not any(Path(run["run_dir"]).resolve() == current_dir for run in runs):
        entry = _entry_from(output_path / ANALYSIS_FILE, current)
        if entry is not None:
            runs.append(entry)
    runs.sort(key=_sort_key)

    history = summarise(runs)
    history_path = write_json_atomic(output_path / HISTORY_FILE, history)
    if history["count"] == 1:
        print("[+] History: first run recorded for this subject.")
    else:
        delta = history["score_delta"]
        delta_text = f" ({delta:+d})" if isinstance(delta, int) else ""
        print(
            f"[+] History: {history['count']} runs, risk score "
            f"{_score_text(history['first']['risk_score'])} -> "
            f"{_score_text(history['latest']['risk_score'])}{delta_text}"
        )
    print(f"[+] Saved to {history_path}")
    return history
