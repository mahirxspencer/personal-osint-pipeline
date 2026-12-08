"""Risk scoring, input validation and degraded-source behaviour."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

import modules.analyze_risk as risk
from modules.analyze_risk import INCOMPLETE_FLAG, analyze
from modules.util import safe_slug


def _seed(
    output_dir: Path,
    *,
    username: str = "u",
    profiles: object = None,
    suspicious: bool = False,
    email_ok: bool = True,
    sherlock_ok: bool = True,
    platforms: list[dict[str, object]] | None = None,
    enriched_generated_at: str | None = None,
) -> None:
    email_analysis: dict[str, object] = {
        "source": "emailrep",
        "ok": email_ok,
        "suspicious": suspicious,
        "reputation": "high" if email_ok else "unavailable",
    }
    if not email_ok:
        email_analysis["error"] = "HTTP 429"
    enumeration = {
        "input": {"username": username, "email": "e@x.com"},
        "email_analysis": email_analysis,
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "enumeration_result.json").write_text(
        json.dumps(enumeration), encoding="utf-8"
    )

    enriched: dict[str, object] = {
        "source": "sherlock",
        "ok": sherlock_ok,
        "username": username,
        "profiles": [] if profiles is None else profiles,
        "platforms": platforms or [],
    }
    if not sherlock_ok:
        enriched["error"] = "Sherlock is not installed or is not on PATH."
    if enriched_generated_at is not None:
        enriched["generated_at"] = enriched_generated_at
    (output_dir / f"enriched_{safe_slug(username)}.json").write_text(
        json.dumps(enriched), encoding="utf-8"
    )


@pytest.mark.parametrize(
    ("count", "suspicious", "expected_score", "expected_flag"),
    [
        (0, False, 0, "Low Risk"),
        (4, False, 0, "Low Risk"),
        (5, False, 1, "Moderate Risk"),
        (0, True, 1, "Moderate Risk"),
        (5, True, 2, "Moderate Risk"),
    ],
)
def test_scoring_boundaries(
    tmp_path: Path,
    count: int,
    suspicious: bool,
    expected_score: int,
    expected_flag: str,
) -> None:
    _seed(
        tmp_path,
        profiles=[f"https://p{i}.example/u" for i in range(count)],
        suspicious=suspicious,
    )

    result = analyze(output_dir=tmp_path)

    assert result is not None
    assert result["risk_score"] == expected_score
    assert result["flag"] == expected_flag
    assert result["assessment_complete"] is True


def test_failed_breach_check_warns_that_the_score_understates(
    tmp_path: Path, monkeypatch
) -> None:
    failure = {
        "checked": False,
        "found": False,
        "breach_count": 0,
        "error": "Missing RAPIDAPI_KEY",
    }
    monkeypatch.setattr(risk, "check_breachdirectory", lambda email: failure)
    _seed(tmp_path)

    result = analyze(output_dir=tmp_path, use_breach_api=True)

    assert result is not None
    assert result["sources"]["breachdirectory"]["status"] == "error"
    assert any("Breach exposure could not be checked" in w for w in result["warnings"])


def test_analysis_records_a_utc_generation_timestamp(tmp_path: Path) -> None:
    _seed(tmp_path)

    result = analyze(output_dir=tmp_path)

    assert result is not None
    generated_at = result["generated_at"]
    assert isinstance(generated_at, str)
    assert generated_at.endswith("Z")
    stamped = datetime.fromisoformat(generated_at.replace("Z", "+00:00"))
    assert stamped.tzinfo == UTC
    assert abs(datetime.now(UTC) - stamped) < timedelta(minutes=5)


def test_breach_findings_add_two_points(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(
        risk,
        "check_breachdirectory",
        lambda email: {"checked": True, "found": True, "breach_count": 3},
    )
    _seed(tmp_path, profiles=[f"https://p{i}.example/u" for i in range(5)], suspicious=True)

    result = analyze(output_dir=tmp_path, use_breach_api=True)

    assert result is not None
    assert result["risk_score"] == 4
    assert result["flag"] == "High Risk"
    assert result["breach_count"] == 3
    assert result["sources"]["breachdirectory"]["status"] == "ok"


def test_breach_error_is_recorded(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(
        risk,
        "check_breachdirectory",
        lambda email: {"checked": True, "found": False, "error": "HTTP 403"},
    )
    _seed(tmp_path)

    result = analyze(output_dir=tmp_path, use_breach_api=True)

    assert result is not None
    assert result["sources"]["breachdirectory"]["status"] == "error"
    assert result["email_breached"] == "Check failed: HTTP 403"


def test_sherlock_failure_marks_assessment_incomplete(tmp_path: Path) -> None:
    _seed(tmp_path, sherlock_ok=False)

    result = analyze(output_dir=tmp_path)

    assert result is not None
    assert result["assessment_complete"] is False
    assert result["risk_score"] is None
    assert result["flag"] == INCOMPLETE_FLAG
    assert result["sources"]["sherlock"]["status"] == "unavailable"
    assert any("did not run" in warning for warning in result["warnings"])


def test_emailrep_failure_warns_but_keeps_score(tmp_path: Path) -> None:
    _seed(tmp_path, profiles=["https://github.com/u"], email_ok=False)

    result = analyze(output_dir=tmp_path)

    assert result is not None
    assert result["assessment_complete"] is True
    assert result["risk_score"] == 0
    assert result["sources"]["emailrep"]["status"] == "unavailable"
    assert any("Email reputation" in warning for warning in result["warnings"])


def test_non_list_profiles_are_ignored(tmp_path: Path) -> None:
    _seed(tmp_path, profiles="https://single.example")

    result = analyze(output_dir=tmp_path)

    assert result is not None
    assert result["platforms_found"] == 0
    assert any("not a list" in warning for warning in result["warnings"])


def test_non_http_profiles_are_dropped(tmp_path: Path) -> None:
    _seed(tmp_path, profiles=["javascript:alert(1)", "https://ok.example/u"])

    result = analyze(output_dir=tmp_path)

    assert result is not None
    assert result["profile_urls"] == ["https://ok.example/u"]


def test_blocked_fixture_only_classifies_the_success_row_as_verified() -> None:
    from modules.enrich_social import _parse_sherlock_csv

    fixtures = Path(__file__).resolve().parent / "fixtures" / "sherlock"
    platforms = _parse_sherlock_csv(fixtures / "blocked_responses.csv")

    statuses = {platform["name"]: risk._confidence(platform) for platform in platforms}
    assert statuses["GitHub"] == "verified"
    assert statuses["HackerNews"] == "unconfirmed"
    assert statuses["CloudflareSite"] == "unconfirmed"
    assert statuses["RateLimited"] == "unconfirmed"


def test_blocked_claim_is_unconfirmed_and_not_counted(tmp_path: Path) -> None:
    url = "https://news.ycombinator.com/user?id=u"
    _seed(
        tmp_path,
        profiles=[url],
        platforms=[
            {"name": "HackerNews", "url": url, "http_status": 419, "response_time_s": 0.2}
        ],
    )

    result = analyze(output_dir=tmp_path)

    assert result is not None
    assert result["platforms_found"] == 0
    assert result["platforms_unconfirmed"] == 1
    assert result["platforms"][0]["confidence"] == "unconfirmed"
    assert any("could not be confirmed" in warning for warning in result["warnings"])


def test_unconfirmed_profiles_do_not_reach_the_reuse_threshold(tmp_path: Path) -> None:
    confirmed = [
        {"name": f"P{i}", "url": f"https://p{i}.example/u", "http_status": 200}
        for i in range(4)
    ]
    blocked = [
        {"name": f"B{i}", "url": f"https://b{i}.example/u", "http_status": 429}
        for i in range(3)
    ]
    _seed(
        tmp_path,
        profiles=[platform["url"] for platform in confirmed + blocked],
        platforms=confirmed + blocked,
    )

    result = analyze(output_dir=tmp_path)

    assert result is not None
    assert result["platforms_found"] == 4
    assert result["platforms_unconfirmed"] == 3
    assert result["reused_across_platforms"] is False
    assert result["risk_score"] == 0


def test_confirmed_profiles_still_score(tmp_path: Path) -> None:
    confirmed = [
        {"name": f"P{i}", "url": f"https://p{i}.example/u", "http_status": 200}
        for i in range(5)
    ]
    blocked = [{"name": "B", "url": "https://b.example/u", "http_status": 403}]
    _seed(
        tmp_path,
        profiles=[platform["url"] for platform in confirmed + blocked],
        platforms=confirmed + blocked,
    )

    result = analyze(output_dir=tmp_path)

    assert result is not None
    assert result["platforms_found"] == 5
    assert result["reused_across_platforms"] is True
    assert result["risk_score"] == 1


def test_missing_inputs_return_none(tmp_path: Path) -> None:
    assert analyze(output_dir=tmp_path) is None


def test_corrupt_enumeration_returns_none(tmp_path: Path) -> None:
    (tmp_path / "enumeration_result.json").write_text("{not json", encoding="utf-8")

    assert analyze(output_dir=tmp_path) is None


def test_missing_enriched_returns_none(tmp_path: Path) -> None:
    _seed(tmp_path)
    (tmp_path / "enriched_u.json").unlink()

    assert analyze(output_dir=tmp_path) is None


def test_analysis_artifact_is_atomic_and_versioned(tmp_path: Path) -> None:
    _seed(tmp_path)

    analyze(output_dir=tmp_path)

    saved = json.loads((tmp_path / "analysis_result.json").read_text(encoding="utf-8"))
    assert saved["schema_version"] == 1
    assert not list(tmp_path.glob("*.tmp"))
    assert not list(tmp_path.glob(".*.tmp"))


def _write_verification(output_dir: Path, payload: object) -> None:
    (output_dir / "verified_u.json").write_text(json.dumps(payload), encoding="utf-8")


def test_unreadable_verification_is_ignored(tmp_path: Path) -> None:
    _seed(
        tmp_path,
        platforms=[{"name": "GitHub", "url": "https://github.com/u", "http_status": 200}],
        enriched_generated_at="2026-12-05T10:00:00Z",
    )
    (tmp_path / "verified_u.json").write_text("{not json", encoding="utf-8")

    result = analyze(output_dir=tmp_path)

    assert result is not None
    assert result["sources"]["verification"]["status"] == "skipped"
    assert any("could not be read" in warning for warning in result["warnings"])
    assert result["platforms"][0]["confidence"] == "verified"


def test_verification_from_another_scan_is_ignored(tmp_path: Path) -> None:
    _seed(
        tmp_path,
        platforms=[{"name": "GitHub", "url": "https://github.com/u", "http_status": 200}],
        enriched_generated_at="2026-12-12T10:00:00Z",
    )
    _write_verification(
        tmp_path,
        {
            "source": "verify",
            "ok": True,
            "username": "u",
            "enriched_generated_at": "2026-12-05T10:00:00Z",
            "verification": {"confirmed": 0, "unconfirmed": 1, "results": {}},
            "profiles": [],
            "platforms": [],
        },
    )

    result = analyze(output_dir=tmp_path)

    assert result is not None
    assert any("does not describe this scan" in warning for warning in result["warnings"])
    assert result["sources"]["verification"]["status"] == "skipped"


def test_non_list_platforms_are_ignored(tmp_path: Path) -> None:
    _seed(tmp_path, profiles=["https://ok.example/u"])
    enriched_path = tmp_path / "enriched_u.json"
    enriched = json.loads(enriched_path.read_text(encoding="utf-8"))
    enriched["platforms"] = "not-a-list"
    enriched_path.write_text(json.dumps(enriched), encoding="utf-8")

    result = analyze(output_dir=tmp_path)

    assert result is not None
    assert result["platforms"] == []
    assert result["platforms_found"] == 1
    assert any("per-platform detail was ignored" in warning for warning in result["warnings"])
