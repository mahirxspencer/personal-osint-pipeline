"""Run-to-run comparison between two analysis artifacts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from modules.compare_runs import BaselineError, compare_runs, summarise


def _platform(
    name: str, url: str, http_status: int | None = 200, confidence: str | None = None
) -> dict[str, Any]:
    entry: dict[str, Any] = {"name": name, "url": url, "http_status": http_status}
    if confidence is not None:
        entry["confidence"] = confidence
    return entry


def _seed(
    directory: Path,
    platforms: list[dict[str, Any]],
    *,
    score: int | None = 1,
    flag: str = "Moderate Risk",
    found: int | None = None,
    generated_at: str | None = None,
    username: str = "janedoe",
) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    data = {
        "schema_version": 1,
        "username": username,
        "risk_score": score,
        "flag": flag,
        "platforms_found": len(platforms) if found is None else found,
        "platforms": platforms,
    }
    if generated_at is not None:
        data["generated_at"] = generated_at
    (directory / "analysis_result.json").write_text(json.dumps(data), encoding="utf-8")


def test_new_and_removed_profiles_are_reported(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline"
    current = tmp_path / "current"
    _seed(baseline, [_platform("GitHub", "https://github.com/u")])
    _seed(current, [_platform("Reddit", "https://reddit.com/u")])

    diff = compare_runs(baseline, current)

    assert [item["name"] for item in diff["added"]] == ["Reddit"]
    assert [item["name"] for item in diff["removed"]] == ["GitHub"]
    assert diff["unchanged"] == 0
    assert diff["platforms_found_delta"] == 0
    saved = json.loads((current / "run_diff.json").read_text(encoding="utf-8"))
    assert saved["schema_version"] == 1
    assert not list(current.glob("*.tmp"))


def test_diff_records_the_run_it_describes(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline"
    current = tmp_path / "current"
    _seed(baseline, [], generated_at="2026-12-04T10:00:00Z")
    _seed(current, [], generated_at="2026-12-05T10:00:00Z")

    diff = compare_runs(baseline, current)

    assert diff["generated_at"] == "2026-12-05T10:00:00Z"
    assert diff["baseline_generated_at"] == "2026-12-04T10:00:00Z"
    assert diff["baseline_username"] == "janedoe"


def test_baseline_dated_after_this_run_is_refused(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline"
    current = tmp_path / "current"
    _seed(baseline, [], generated_at="2026-12-12T10:00:00Z")
    _seed(current, [], generated_at="2026-12-05T10:00:00Z")

    with pytest.raises(BaselineError, match="is dated after this run"):
        compare_runs(baseline, current)

    assert not (current / "run_diff.json").exists()


def test_baseline_with_the_same_timestamp_is_compared(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline"
    current = tmp_path / "current"
    _seed(baseline, [], generated_at="2026-12-05T10:00:00Z")
    _seed(current, [], generated_at="2026-12-05T10:00:00Z")

    diff = compare_runs(baseline, current)

    assert diff["score_delta"] == 0


def test_offset_baseline_that_is_earlier_in_utc_is_compared(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline"
    current = tmp_path / "current"
    # 10:00+05:00 is 05:00Z, earlier than the current run's 09:00Z.
    _seed(baseline, [], generated_at="2026-12-05T10:00:00+05:00")
    _seed(current, [], generated_at="2026-12-05T09:00:00Z")

    diff = compare_runs(baseline, current)

    assert diff["score_delta"] == 0


def test_fractional_second_baseline_is_checked_by_instant(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline"
    current = tmp_path / "current"
    _seed(baseline, [], generated_at="2026-12-05T10:00:00.500Z")
    _seed(current, [], generated_at="2026-12-05T10:00:00Z")

    with pytest.raises(BaselineError, match="is dated after this run"):
        compare_runs(baseline, current)


def test_unparsable_baseline_stamp_is_treated_as_undated(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline"
    current = tmp_path / "current"
    _seed(baseline, [], generated_at="not-a-date")
    _seed(current, [], generated_at="2026-12-05T10:00:00Z")

    diff = compare_runs(baseline, current)

    assert diff["baseline_generated_at"] == "not-a-date"


def test_newly_blocked_claim_is_not_reported_as_removal(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline"
    current = tmp_path / "current"
    url = "https://news.ycombinator.com/user?id=u"
    _seed(baseline, [_platform("HackerNews", url, 200, "verified")], score=1)
    _seed(current, [_platform("HackerNews", url, 419, "unconfirmed")], score=0, found=0)

    diff = compare_runs(baseline, current)

    assert diff["added"] == []
    assert diff["removed"] == []
    assert [item["name"] for item in diff["newly_blocked"]] == ["HackerNews"]
    assert diff["newly_blocked"][0]["previous_status"] == "verified"
    assert diff["score_delta"] == -1
    assert diff["platforms_found_delta"] == -1


def test_new_unconfirmed_claim_is_not_listed_as_a_new_profile(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline"
    current = tmp_path / "current"
    _seed(baseline, [])
    _seed(
        current,
        [_platform("HackerNews", "https://news.ycombinator.com/user?id=u", 419, "unconfirmed")],
        found=0,
    )

    diff = compare_runs(baseline, current)

    assert diff["added"] == []
    assert [item["name"] for item in diff["added_unconfirmed"]] == ["HackerNews"]
    assert any("New but unconfirmed" in line for line in summarise(diff))


def test_baseline_without_confidence_counts_as_verified(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline"
    current = tmp_path / "current"
    url = "https://cf.example/u/janedoe"
    _seed(baseline, [_platform("CloudflareSite", url, 200)])
    _seed(current, [_platform("CloudflareSite", url, 403, "unconfirmed")])

    diff = compare_runs(baseline, current)

    assert [item["name"] for item in diff["newly_blocked"]] == ["CloudflareSite"]
    assert diff["newly_blocked"][0]["previous_status"] == "verified"


def test_http_status_change_is_reported(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline"
    current = tmp_path / "current"
    url = "https://example.example/u"
    _seed(baseline, [_platform("Site", url, 200, "verified")])
    _seed(current, [_platform("Site", url, 204, "verified")])

    diff = compare_runs(baseline, current)

    assert [item["name"] for item in diff["changed"]] == ["Site"]
    assert diff["changed"][0]["previous_http_status"] == 200
    assert diff["unchanged"] == 0


def test_incomplete_run_makes_the_score_incomparable(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline"
    current = tmp_path / "current"
    _seed(baseline, [_platform("GitHub", "https://github.com/u")], score=1)
    _seed(
        current,
        [],
        score=None,
        flag="Incomplete - not assessed",
    )

    diff = compare_runs(baseline, current)

    assert diff["score_delta"] is None
    assert any("not comparable" in line for line in summarise(diff))


def test_identical_runs_report_no_changes(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline"
    current = tmp_path / "current"
    platforms = [_platform("GitHub", "https://github.com/u", 200, "verified")]
    _seed(baseline, platforms)
    _seed(current, platforms)

    diff = compare_runs(baseline, current)

    assert diff["unchanged"] == 1
    assert diff["score_delta"] == 0
    assert "No profile changes since the baseline." in summarise(diff)


def test_missing_baseline_raises_a_named_error(tmp_path: Path) -> None:
    _seed(tmp_path / "current", [_platform("GitHub", "https://github.com/u")])

    with pytest.raises(BaselineError, match="could not read"):
        compare_runs(tmp_path / "absent", tmp_path / "current")


def test_baseline_for_another_subject_is_refused(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline"
    current = tmp_path / "current"
    _seed(
        baseline,
        [_platform("GitHub", "https://github.com/johndoe")],
        username="johndoe",
    )
    _seed(current, [_platform("GitHub", "https://github.com/janedoe")])

    with pytest.raises(BaselineError, match="is a run for username"):
        compare_runs(baseline, current)

    assert not (current / "run_diff.json").exists()


def test_baseline_that_is_not_an_analysis_is_refused(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline"
    current = tmp_path / "current"
    baseline.mkdir()
    (baseline / "analysis_result.json").write_text(
        json.dumps({"schema_version": 1}), encoding="utf-8"
    )
    _seed(current, [_platform("GitHub", "https://github.com/u")])

    with pytest.raises(BaselineError, match="not a comparable analysis result"):
        compare_runs(baseline, current)

    assert not (current / "run_diff.json").exists()


def test_baseline_in_another_case_is_the_same_subject(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline"
    current = tmp_path / "current"
    _seed(
        baseline,
        [_platform("GitHub", "https://github.com/janedoe")],
        username="JaneDoe",
    )
    _seed(current, [_platform("GitHub", "https://github.com/janedoe")])

    diff = compare_runs(baseline, current)

    assert diff["unchanged"] == 1


def test_baseline_without_a_username_is_still_comparable(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline"
    current = tmp_path / "current"
    _seed(baseline, [_platform("GitHub", "https://github.com/u")])
    saved = json.loads((baseline / "analysis_result.json").read_text(encoding="utf-8"))
    saved.pop("username")
    (baseline / "analysis_result.json").write_text(json.dumps(saved), encoding="utf-8")
    _seed(current, [_platform("GitHub", "https://github.com/u")])

    diff = compare_runs(baseline, current)

    assert diff["unchanged"] == 1
    assert diff["baseline_username"] is None


def test_malformed_platform_entries_are_skipped(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline"
    current = tmp_path / "current"
    _seed(
        baseline,
        [
            {"name": "NoUrl"},
            {"name": "Script", "url": "javascript:alert(1)"},
            _platform("GitHub", "https://github.com/u"),
        ],
    )
    _seed(current, [_platform("GitHub", "https://github.com/u")])

    diff = compare_runs(baseline, current)

    assert diff["unchanged"] == 1
    assert diff["added"] == []
    assert diff["removed"] == []


@pytest.mark.parametrize(
    "overrides",
    [
        {"platforms": "https://github.com/u"},
        {"flag": 3},
        {"platforms_found": "one"},
        {"risk_score": "high"},
    ],
)
def test_baseline_with_wrongly_typed_fields_is_refused(
    tmp_path: Path, overrides: dict[str, Any]
) -> None:
    baseline = tmp_path / "baseline"
    current = tmp_path / "current"
    _seed(baseline, [])
    data = json.loads((baseline / "analysis_result.json").read_text(encoding="utf-8"))
    data.update(overrides)
    (baseline / "analysis_result.json").write_text(json.dumps(data), encoding="utf-8")
    _seed(current, [])

    with pytest.raises(BaselineError, match="not a comparable analysis result"):
        compare_runs(baseline, current)

    assert not (current / "run_diff.json").exists()
