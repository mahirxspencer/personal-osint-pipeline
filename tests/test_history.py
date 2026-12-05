"""Multi-run history: collection, ordering and the trend summary."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from modules.history import (
    HistoryError,
    collect_runs,
    load_for_report,
    record_history,
    summarise,
)

STAMP = "2026-12-05T10:00:00Z"


def _write(
    run_dir: Path,
    *,
    username: str = "janedoe",
    generated_at: str | None = STAMP,
    score: int | None = 1,
    found: int = 3,
    unconfirmed: int = 0,
    flag: str = "Moderate Risk",
    raw: str | None = None,
) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    payload: dict[str, object] = {
        "schema_version": 1,
        "username": username,
        "risk_score": score,
        "flag": flag,
        "platforms_found": found,
        "platforms_unconfirmed": unconfirmed,
    }
    if generated_at is not None:
        payload["generated_at"] = generated_at
    text = raw if raw is not None else json.dumps(payload)
    (run_dir / "analysis_result.json").write_text(text, encoding="utf-8")


def test_collect_runs_orders_by_generated_at(tmp_path: Path) -> None:
    _write(tmp_path / "later", generated_at="2026-12-20T09:00:00Z")
    _write(tmp_path / "earlier", generated_at="2026-12-05T10:00:00Z")
    _write(tmp_path / "middle", generated_at="2026-12-12T08:30:00Z")

    runs = collect_runs(tmp_path)

    assert [run["run_dir"] for run in runs] == [
        str(tmp_path / "earlier"),
        str(tmp_path / "middle"),
        str(tmp_path / "later"),
    ]


def test_run_without_a_timestamp_sorts_first(tmp_path: Path) -> None:
    _write(tmp_path / "dated", generated_at="2026-12-05T10:00:00Z")
    _write(tmp_path / "legacy", generated_at=None)

    runs = collect_runs(tmp_path)

    assert runs[0]["generated_at"] is None
    assert runs[1]["generated_at"] == "2026-12-05T10:00:00Z"


def test_unreadable_run_is_skipped(tmp_path: Path) -> None:
    _write(tmp_path / "broken", raw="{not json")
    _write(tmp_path / "good")

    runs = collect_runs(tmp_path)

    assert len(runs) == 1
    assert runs[0]["run_dir"].endswith("good")


def test_summarise_reports_the_movement(tmp_path: Path) -> None:
    _write(tmp_path / "a", generated_at="2026-12-05T10:00:00Z", score=1, found=3)
    _write(tmp_path / "b", generated_at="2026-12-12T10:00:00Z", score=4, found=6)

    summary = summarise(collect_runs(tmp_path))

    assert summary["count"] == 2
    assert summary["score_delta"] == 3
    assert summary["platforms_delta"] == 3
    assert summary["first"]["risk_score"] == 1
    assert summary["latest"]["risk_score"] == 4


def test_incomplete_run_leaves_the_delta_unknown(tmp_path: Path) -> None:
    _write(
        tmp_path / "a",
        generated_at="2026-12-05T10:00:00Z",
        score=None,
        flag="Incomplete - not assessed",
    )
    _write(tmp_path / "b", generated_at="2026-12-12T10:00:00Z", score=2)

    summary = summarise(collect_runs(tmp_path))

    assert summary["score_delta"] is None


def test_record_history_writes_the_file_and_includes_this_run(tmp_path: Path) -> None:
    root = tmp_path / "reports"
    current = tmp_path / "elsewhere"
    _write(root / "2026-12-05", generated_at="2026-12-05T10:00:00Z", score=1)
    _write(current, generated_at="2026-12-12T10:00:00Z", score=3)

    history = record_history(root, current)

    assert history["count"] == 2
    assert history["score_delta"] == 2
    written = json.loads((current / "history.json").read_text(encoding="utf-8"))
    assert written["count"] == 2
    assert written["series"][-1]["generated_at"] == "2026-12-12T10:00:00Z"


def test_record_history_does_not_duplicate_a_run_under_the_root(tmp_path: Path) -> None:
    root = tmp_path / "reports"
    current = root / "2026-12-05"
    _write(current, generated_at="2026-12-05T10:00:00Z")

    history = record_history(root, current)

    assert history["count"] == 1


def test_other_subjects_are_left_out_of_the_series(tmp_path: Path) -> None:
    root = tmp_path / "reports"
    current = tmp_path / "mine"
    _write(root / "other", username="someoneelse", generated_at="2026-12-05T10:00:00Z")
    _write(current, generated_at="2026-12-12T10:00:00Z")

    history = record_history(root, current)

    assert history["count"] == 1


def test_series_matches_the_subject_case_insensitively(tmp_path: Path) -> None:
    root = tmp_path / "reports"
    current = tmp_path / "mine"
    _write(root / "2026-12-05", username="JaneDoe", generated_at="2026-12-05T10:00:00Z")
    _write(current, username="janedoe", generated_at="2026-12-12T10:00:00Z")

    history = record_history(root, current)

    assert history["count"] == 2


def test_load_for_report_returns_the_series_for_this_run(tmp_path: Path) -> None:
    _write(tmp_path / "2026-12-05", generated_at="2026-12-05T10:00:00Z", score=1)
    _write(tmp_path, generated_at="2026-12-12T10:00:00Z", score=4)
    record_history(tmp_path, tmp_path)

    loaded = load_for_report(tmp_path)

    assert loaded is not None
    assert loaded["count"] == 2
    assert loaded["first"]["risk_score"] == 1
    assert loaded["latest"]["risk_score"] == 4


def test_load_for_report_derives_the_ends_from_the_series(tmp_path: Path) -> None:
    _write(tmp_path, generated_at="2026-12-12T10:00:00Z", score=4)
    entry = {
        "generated_at": "2026-12-12T10:00:00Z",
        "risk_score": 4,
        "flag": "High Risk",
        "platforms_found": 6,
        "platforms_unconfirmed": 0,
        "run_dir": str(tmp_path),
    }
    (tmp_path / "history.json").write_text(
        json.dumps(
            {
                "count": 1,
                "first": {"risk_score": 99},
                "latest": {"risk_score": 99},
                "score_delta": 0,
                "platforms_delta": 0,
                "series": [entry],
            }
        ),
        encoding="utf-8",
    )

    loaded = load_for_report(tmp_path)

    assert loaded is not None
    assert loaded["first"] == entry
    assert loaded["latest"] == entry


def test_load_for_report_rejects_a_series_it_cannot_format(tmp_path: Path) -> None:
    _write(tmp_path, generated_at="2026-12-12T10:00:00Z", score=4)
    entry = {
        "generated_at": "2026-12-12T10:00:00Z",
        "risk_score": 4,
        "flag": "High Risk",
        "platforms_found": 6,
        "platforms_unconfirmed": 0,
        "run_dir": str(tmp_path),
    }

    for payload in (
        {"count": 1, "score_delta": 0, "series": [entry]},
        {"count": 1, "score_delta": 0, "platforms_delta": 0, "series": [{**entry, "flag": None}]},
        {"count": 1, "score_delta": "0", "platforms_delta": 0, "series": [entry]},
        {"count": 1, "score_delta": 0, "platforms_delta": 0, "series": []},
        {"count": 5, "score_delta": 0, "platforms_delta": 0, "series": [entry]},
    ):
        (tmp_path / "history.json").write_text(json.dumps(payload), encoding="utf-8")
        assert load_for_report(tmp_path) is None, payload


def test_load_for_report_returns_none_without_a_history_file(tmp_path: Path) -> None:
    _write(tmp_path)

    assert load_for_report(tmp_path) is None


def test_foreign_runs_under_the_root_are_named(tmp_path: Path, capsys) -> None:
    root = tmp_path / "reports"
    current = tmp_path / "mine"
    _write(root / "other", username="someoneelse", generated_at="2026-12-05T10:00:00Z")
    _write(current, generated_at="2026-12-12T10:00:00Z")

    history = record_history(root, current)

    assert history["count"] == 1
    assert "other subjects" in capsys.readouterr().err


def test_missing_history_directory_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(HistoryError):
        collect_runs(tmp_path / "absent")


def test_history_dir_that_is_a_file_is_an_error(tmp_path: Path) -> None:
    marker = tmp_path / "file"
    marker.write_text("x", encoding="utf-8")

    with pytest.raises(HistoryError):
        collect_runs(marker)


def test_current_run_must_be_readable(tmp_path: Path) -> None:
    root = tmp_path / "reports"
    root.mkdir()

    with pytest.raises(HistoryError):
        record_history(root, tmp_path / "no-run")
