"""Record repeated scans of one subject so their scores can be read as a trend.

One run says how exposed someone is today; repeating it says whether that is
getting better or worse. This stage collects the analyses written under a
directory, orders them by the ``generated_at`` field the analysis records, and
writes ``history.json`` so the report can show the series.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from modules.util import read_json, subject_key, write_json_atomic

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


def _int_or_none(value: Any) -> bool:
    return value is None or isinstance(value, int)


def _text_or_none(value: Any) -> bool:
    return value is None or isinstance(value, str)


def _entry_is_usable(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    required = {
        "generated_at",
        "risk_score",
        "flag",
        "platforms_found",
        "platforms_unconfirmed",
        "run_dir",
    }
    if not required.issubset(entry):
        return False
    run_dir = entry["run_dir"]
    return (
        isinstance(run_dir, str)
        and bool(run_dir)
        and _text_or_none(entry["generated_at"])
        and _int_or_none(entry["risk_score"])
        and isinstance(entry["platforms_found"], int)
        and isinstance(entry["platforms_unconfirmed"], int)
        and isinstance(entry["flag"], str)
    )


def _same_dir(run_dir: Any, current: Path) -> bool:
    try:
        return Path(str(run_dir)).resolve() == current
    except OSError:
        return False


def _is_usable(history: Any, output_path: Path, generated_at: Any) -> bool:
    if not isinstance(history, dict):
        return False
    count = history.get("count")
    series = history.get("series")
    if not isinstance(count, int) or count < 1:
        return False
    if not isinstance(series, list) or not series or count != len(series):
        return False
    if not all(_entry_is_usable(entry) for entry in series):
        return False
    for key in ("score_delta", "platforms_delta"):
        if key not in history or not _int_or_none(history[key]):
            return False
    current = output_path.resolve()
    # The stamp ties the series to the analysis beside it: a leftover file from an
    # earlier run in this directory would carry a different one.
    return any(
        _same_dir(entry["run_dir"], current) and entry.get("generated_at") == generated_at
        for entry in series
    )


def load_for_report(output_dir: str | Path = "output") -> dict[str, Any] | None:
    """Return the history beside this run, or None when it cannot be trusted.

    history.json is data on disk, so it can be hand-edited, left half-written by an
    interrupted run, or left behind by an earlier run in the same directory. The
    template formats its values directly, so anything unexpected is dropped here
    instead of raising halfway through the report.
    """
    output_path = Path(output_dir)
    history_path = output_path / HISTORY_FILE
    if not history_path.is_file():
        return None
    try:
        history = read_json(history_path)
        current = read_json(output_path / ANALYSIS_FILE)
    except (OSError, ValueError) as exc:
        print(f"[!] Ignoring unreadable run history: {exc}")
        return None
    if not _is_usable(history, output_path, current.get("generated_at")):
        print("[!] Ignoring run history that does not match this run.")
        return None
    # Derive the ends from the series, so a hand-edited copy cannot disagree with it.
    history["first"] = history["series"][0]
    history["latest"] = history["series"][-1]
    return history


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
    key = subject_key(username)
    found = collect_runs(history_dir)
    runs = [run for run in found if subject_key(str(run["username"])) == key]
    if found and not runs:
        # The likely mistake is pointing at a parent folder that holds several
        # subjects: the series would stay a single run forever, so say so.
        print(
            f"[!] {len(found)} run(s) under {history_dir} belong to other subjects; "
            "point --history-dir at this subject's folder to build a series.",
            file=sys.stderr,
        )

    current_dir = output_path.resolve()
    if not any(Path(run["run_dir"]).resolve() == current_dir for run in runs):
        runs.append(_entry_from(output_path / ANALYSIS_FILE, current))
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
