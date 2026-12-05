"""Compare two analysis runs for the same subject.

Repeated scans are only useful if the second run can be read against the first,
so this stage diffs two ``analysis_result.json`` files and reports what changed:
profiles gained or lost, claims that stopped being confirmed, and any movement
in the risk score.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from modules.util import read_json, subject_key, write_json_atomic

SCHEMA_VERSION = 1
ANALYSIS_FILE = "analysis_result.json"
DIFF_FILE = "run_diff.json"
DEFAULT_STATUS = "verified"
# Everything the report template reads. A test keeps the template inside this
# contract, so a new field cannot be rendered without being validated first.
DIFF_SCORE_FIELDS = ("baseline_risk_score", "current_risk_score", "score_delta")
DIFF_INT_FIELDS = ("platforms_found_delta", "unchanged")
DIFF_LIST_FIELDS = (
    "added",
    "added_unconfirmed",
    "removed",
    "newly_blocked",
    "newly_verified",
    "changed",
)
# Optional: a diff written before this provenance existed has neither field.
DIFF_TEXT_FIELDS = ("baseline_username", "baseline_generated_at")


class BaselineError(RuntimeError):
    """Raised when the baseline run cannot be read or used for comparison."""


def _as_int(value: Any) -> int:
    return value if isinstance(value, int) else 0


def _index(analysis: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Index platforms by URL so two runs can be compared entry by entry."""
    indexed: dict[str, dict[str, Any]] = {}
    platforms = analysis.get("platforms")
    if not isinstance(platforms, list):
        return indexed
    for entry in platforms:
        if not isinstance(entry, dict):
            continue
        url = entry.get("url")
        if not isinstance(url, str) or not url.startswith(("http://", "https://")):
            continue
        indexed[url.strip().lower()] = {
            "name": str(entry.get("name") or ""),
            "url": url,
            # Baselines written before claim verification carry no confidence,
            # and they counted towards the score, so they read as verified.
            "status": str(entry.get("confidence") or DEFAULT_STATUS),
            "http_status": entry.get("http_status"),
        }
    return indexed


def _score(analysis: dict[str, Any]) -> int | None:
    value = analysis.get("risk_score")
    return value if isinstance(value, int) else None


def _username(analysis: dict[str, Any]) -> str | None:
    """Return the username an analysis was written for, or None when it has none."""
    value = str(analysis.get("username") or "").strip()
    return value or None


def _stamp(value: Any) -> datetime | None:
    """Parse a generated_at stamp, treating a naive value as UTC."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed


def _dated_after(baseline: dict[str, Any], current: dict[str, Any]) -> bool:
    """True when both runs are dated and the baseline is the later instant."""
    before = _stamp(baseline.get("generated_at"))
    after = _stamp(current.get("generated_at"))
    return before is not None and after is not None and before > after


def _compare(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    before = _index(baseline)
    after = _index(current)

    added: list[dict[str, Any]] = []
    added_unconfirmed: list[dict[str, Any]] = []
    for key in sorted(after):
        if key in before:
            continue
        if after[key]["status"] == DEFAULT_STATUS:
            added.append(after[key])
        else:
            added_unconfirmed.append(after[key])
    removed = [before[key] for key in sorted(before) if key not in after]
    newly_blocked: list[dict[str, Any]] = []
    newly_verified: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    unchanged = 0

    for key in sorted(after):
        if key not in before:
            continue
        old, new = before[key], after[key]
        if old["status"] != new["status"]:
            entry = {**new, "previous_status": old["status"]}
            if new["status"] == "unconfirmed":
                newly_blocked.append(entry)
            else:
                newly_verified.append(entry)
        elif old["http_status"] != new["http_status"]:
            changed.append({**new, "previous_http_status": old["http_status"]})
        else:
            unchanged += 1

    baseline_score = _score(baseline)
    current_score = _score(current)
    score_delta = (
        None
        if baseline_score is None or current_score is None
        else current_score - baseline_score
    )

    stamp = current.get("generated_at")
    baseline_stamp = baseline.get("generated_at")
    return {
        "schema_version": SCHEMA_VERSION,
        # Ties the comparison to the run it describes: a diff left behind by an
        # earlier run must not be rendered against a later one.
        "generated_at": stamp if isinstance(stamp, str) and stamp else None,
        # Which run this was compared with, so a saved file can be audited later.
        "baseline_username": _username(baseline),
        "baseline_generated_at": (
            baseline_stamp
            if isinstance(baseline_stamp, str) and baseline_stamp
            else None
        ),
        "baseline_risk_score": baseline_score,
        "current_risk_score": current_score,
        "score_delta": score_delta,
        "baseline_flag": baseline.get("flag"),
        "current_flag": current.get("flag"),
        "platforms_found_delta": _as_int(current.get("platforms_found"))
        - _as_int(baseline.get("platforms_found")),
        "added": added,
        "added_unconfirmed": added_unconfirmed,
        "removed": removed,
        "newly_blocked": newly_blocked,
        "newly_verified": newly_verified,
        "changed": changed,
        "unchanged": unchanged,
    }


def summarise(diff: dict[str, Any]) -> list[str]:
    """Return printable lines describing a comparison."""
    delta = diff.get("score_delta")
    if delta is None:
        lines = [
            "Risk score: not comparable, one of the runs was incomplete "
            f"({diff.get('baseline_flag')} -> {diff.get('current_flag')})"
        ]
    else:
        lines = [
            f"Risk score: {diff.get('baseline_risk_score')} -> "
            f"{diff.get('current_risk_score')} ({delta:+d})"
        ]

    found_delta = _as_int(diff.get("platforms_found_delta"))
    lines.append(
        f"Confirmed profiles: {found_delta:+d} "
        f"({_as_int(diff.get('unchanged'))} unchanged)"
    )

    sections = (
        ("New profiles", "added"),
        ("New but unconfirmed", "added_unconfirmed"),
        ("No longer found", "removed"),
        ("Newly blocked", "newly_blocked"),
        ("Re-verified", "newly_verified"),
        ("HTTP status changed", "changed"),
    )
    for label, key in sections:
        entries = diff.get(key) or []
        if not entries:
            continue
        lines.append(f"{label} ({len(entries)}):")
        lines.extend(f"  {entry['name']} {entry['url']}" for entry in entries)

    if not any(diff.get(key) for _, key in sections):
        lines.append("No profile changes since the baseline.")
    return lines


def _stamp_matches(diff_stamp: Any, run_stamp: Any) -> bool:
    """True when a saved comparison describes the run dated ``run_stamp``."""
    if isinstance(run_stamp, str) and run_stamp:
        return bool(diff_stamp == run_stamp)
    # Undated artifacts predate generated_at. Like undated history runs they are
    # kept rather than dropped, since they can only describe that undated run.
    return diff_stamp is None


def _is_usable(diff: Any) -> bool:
    """True when the template can format every value it reads from a diff."""
    if not isinstance(diff, dict):
        return False
    for key in DIFF_SCORE_FIELDS:
        if key not in diff or not (diff[key] is None or isinstance(diff[key], int)):
            return False
    for key in DIFF_INT_FIELDS:
        if not isinstance(diff.get(key), int):
            return False
    for key in DIFF_TEXT_FIELDS:
        value = diff.get(key)
        if value is not None and not isinstance(value, str):
            return False
    return all(isinstance(diff.get(key), list) for key in DIFF_LIST_FIELDS)


def load_diff_for_report(
    output_dir: str | Path, generated_at: Any
) -> dict[str, Any] | None:
    """Return the comparison beside this run, or None when it is not this run's.

    ``run_diff.json`` stays in the output directory, so a later run into the same
    directory would otherwise render an old comparison as if it were current.
    """
    diff_path = Path(output_dir) / DIFF_FILE
    if not diff_path.is_file():
        return None
    try:
        diff = read_json(diff_path)
    except (OSError, ValueError) as exc:
        print(f"[!] Ignoring unreadable run comparison: {exc}")
        return None
    if not _is_usable(diff):
        print("[!] Ignoring run comparison that is not usable.")
        return None
    if not _stamp_matches(diff.get("generated_at"), generated_at):
        print("[!] Ignoring run comparison that does not describe this run.")
        return None
    return diff


def _is_analysis(analysis: dict[str, Any]) -> bool:
    """True when the file carries the fields a comparison needs."""
    score = analysis.get("risk_score")
    return (
        isinstance(analysis.get("platforms"), list)
        and isinstance(analysis.get("flag"), str)
        and isinstance(analysis.get("platforms_found"), int)
        and (score is None or isinstance(score, int))
    )


def load_baseline(baseline_dir: str | Path, username: str) -> dict[str, Any]:
    """Read the baseline, refusing a file that is not this subject's analysis.

    run_pipeline calls this before the scan so a wrong --compare-baseline fails
    without writing anything, and compare_runs calls it to build the diff.
    """
    baseline_path = Path(baseline_dir) / ANALYSIS_FILE
    try:
        baseline = read_json(baseline_path)
    except (OSError, ValueError) as exc:
        raise BaselineError(f"could not read {baseline_path}: {exc}") from exc
    if not _is_analysis(baseline):
        # Any readable JSON object would otherwise produce a "no changes" diff
        # and a report claiming the two runs had been compared.
        raise BaselineError(f"{baseline_path} is not a comparable analysis result")
    saved = _username(baseline)
    current = str(username).strip()
    if saved and current and subject_key(saved) != subject_key(current):
        # A baseline for someone else would be reported as this subject's gains
        # and losses, which is worse than refusing the comparison.
        raise BaselineError(
            f"{baseline_path} is a run for username {saved!r}, not {current!r}"
        )
    return baseline


def compare_runs(
    baseline_dir: str | Path, output_dir: str | Path = "output"
) -> dict[str, Any]:
    """Compare this run against ``baseline_dir`` and write ``run_diff.json``."""
    baseline_path = Path(baseline_dir) / ANALYSIS_FILE
    current_path = Path(output_dir) / ANALYSIS_FILE
    print(f"[+] Comparing this run against baseline: {baseline_path}")

    current = read_json(current_path)
    baseline = load_baseline(baseline_dir, str(current.get("username") or ""))
    if _dated_after(baseline, current):
        # A forward comparison would report this run's gains and losses backwards,
        # and the report would label a later run as the baseline.
        raise BaselineError(
            f"{baseline_path} is dated after this run "
            f"({baseline['generated_at']} > {current['generated_at']})"
        )
    diff = _compare(baseline, current)
    write_json_atomic(Path(output_dir) / DIFF_FILE, diff)
    for line in summarise(diff):
        print(line if line.startswith("  ") else f"[+] {line}")
    return diff


if __name__ == "__main__":
    compare_runs("output")
