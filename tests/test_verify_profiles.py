"""Live-page verification: confirmations, soft 404s and blocked responses."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import modules.verify_profiles as verify
from modules.analyze_risk import analyze
from modules.util import safe_slug
from modules.verify_profiles import verify_profiles


class _Response:
    def __init__(self, status_code: int, body: bytes = b"") -> None:
        self.status_code = status_code
        self.content = body


def _seed_enriched(
    output_dir: Path,
    platforms: list[dict[str, Any]],
    generated_at: str | None = "2026-12-05T10:00:00Z",
) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {
        "source": "sherlock",
        "ok": True,
        "username": "janedoe",
        "profiles": [str(entry["url"]) for entry in platforms],
        "platforms": platforms,
    }
    if generated_at is not None:
        payload["generated_at"] = generated_at
    (output_dir / "enriched_janedoe.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )


def _seed_enumeration(output_dir: Path) -> None:
    (output_dir / "enumeration_result.json").write_text(
        json.dumps(
            {
                "input": {"username": "janedoe", "email": "e@x.com"},
                "email_analysis": {
                    "source": "emailrep",
                    "ok": True,
                    "suspicious": False,
                    "reputation": "none",
                },
            }
        ),
        encoding="utf-8",
    )


def _patch(monkeypatch, mapping: dict[str, Any]) -> None:
    def get(url: str, **kwargs: object) -> _Response:
        outcome = mapping[url]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(verify.requests, "get", get)


def _platform(name: str, url: str, status: int = 200) -> dict[str, Any]:
    return {"name": name, "url": url, "http_status": status, "response_time_s": 0.1}


def test_username_in_page_confirms_the_claim(tmp_path: Path, monkeypatch) -> None:
    _seed_enriched(tmp_path, [_platform("GitHub", "https://github.com/janedoe")])
    _patch(
        monkeypatch,
        {"https://github.com/janedoe": _Response(200, b"<h1>janedoe</h1>")},
    )

    result = verify_profiles("janedoe", output_dir=tmp_path)

    assert result["ok"] is True
    assert result["verification"]["confirmed"] == 1
    assert result["platforms"][0]["confidence"] == "verified"
    assert result["platforms"][0]["verification"]["result"] == verify.CONFIRMED
    saved = json.loads((tmp_path / "verified_janedoe.json").read_text(encoding="utf-8"))
    assert saved["verification"]["confirmed"] == 1


def test_200_without_the_username_is_a_soft_404(tmp_path: Path, monkeypatch) -> None:
    _seed_enriched(tmp_path, [_platform("Forum", "https://forum.example/janedoe")])
    _patch(
        monkeypatch,
        {"https://forum.example/janedoe": _Response(200, b"<h1>Welcome, guest</h1>")},
    )

    result = verify_profiles("janedoe", output_dir=tmp_path)

    entry = result["platforms"][0]
    assert entry["confidence"] == "unconfirmed"
    assert entry["verification"]["result"] == verify.USERNAME_ABSENT
    assert entry["verification"]["detail"] == "HTTP 200, username not in page"


def test_blocked_response_is_reported_and_not_counted(tmp_path: Path, monkeypatch) -> None:
    _seed_enriched(
        tmp_path, [_platform("HackerNews", "https://news.ycombinator.com/user?id=u")]
    )
    _patch(
        monkeypatch,
        {"https://news.ycombinator.com/user?id=u": _Response(419, b"blocked")},
    )

    result = verify_profiles("janedoe", output_dir=tmp_path)

    entry = result["platforms"][0]
    assert entry["confidence"] == "unconfirmed"
    assert entry["verification"]["result"] == verify.BLOCKED
    assert result["verification"]["confirmed"] == 0


def test_404_is_reported_as_not_found_not_blocked(tmp_path: Path, monkeypatch) -> None:
    _seed_enriched(tmp_path, [_platform("Houzz", "https://houzz.example/janedoe")])
    _patch(
        monkeypatch,
        {"https://houzz.example/janedoe": _Response(404, b"gone")},
    )

    result = verify_profiles("janedoe", output_dir=tmp_path)

    entry = result["platforms"][0]
    assert entry["verification"]["result"] == verify.NOT_FOUND
    assert entry["verification"]["detail"] == "not found at HTTP 404"
    assert entry["confidence"] == "unconfirmed"
    assert result["verification"]["results"] == {verify.NOT_FOUND: 1}


def test_request_failure_is_unconfirmed_not_fatal(tmp_path: Path, monkeypatch) -> None:
    _seed_enriched(tmp_path, [_platform("Site", "https://down.example/janedoe")])
    _patch(
        monkeypatch,
        {"https://down.example/janedoe": verify.requests.ConnectionError("boom")},
    )

    result = verify_profiles("janedoe", output_dir=tmp_path)

    assert result["ok"] is True
    entry = result["platforms"][0]
    assert entry["verification"]["result"] == verify.UNREACHABLE
    assert entry["confidence"] == "unconfirmed"


def test_missing_enrichment_does_not_write_a_verification_file(
    tmp_path: Path,
) -> None:
    result = verify_profiles("janedoe", output_dir=tmp_path)

    assert result["ok"] is False
    assert not (tmp_path / "verified_janedoe.json").exists()


def test_analysis_prefers_verified_results_over_enrichment(
    tmp_path: Path, monkeypatch
) -> None:
    _seed_enriched(
        tmp_path,
        [
            _platform("GitHub", "https://github.com/janedoe"),
            _platform("Forum", "https://forum.example/janedoe"),
        ],
    )
    _patch(
        monkeypatch,
        {
            "https://github.com/janedoe": _Response(200, b"janedoe"),
            "https://forum.example/janedoe": _Response(200, b"guest"),
        },
    )
    verify_profiles("janedoe", output_dir=tmp_path)

    _seed_enumeration(tmp_path)

    result = analyze(output_dir=tmp_path)

    assert result is not None
    assert result["platforms_found"] == 1
    assert result["platforms_unconfirmed"] == 1
    assert result["sources"]["verification"]["status"] == "ok"
    assert "1 confirmed" in result["sources"]["verification"]["detail"]


def test_enrichment_newer_than_verification_wins(
    tmp_path: Path, monkeypatch
) -> None:
    _seed_enriched(tmp_path, [_platform("GitHub", "https://github.com/janedoe")])
    _patch(monkeypatch, {"https://github.com/janedoe": _Response(200, b"janedoe")})
    verify_profiles("janedoe", output_dir=tmp_path)
    # The next run did not pass --verify and found a second profile.
    _seed_enriched(
        tmp_path,
        [
            _platform("GitHub", "https://github.com/janedoe"),
            _platform("Forum", "https://forum.example/janedoe"),
        ],
        generated_at="2026-12-12T10:00:00Z",
    )
    _seed_enumeration(tmp_path)

    result = analyze(output_dir=tmp_path)

    assert result is not None
    assert result["platforms_found"] == 2
    assert result["sources"]["verification"]["status"] == "skipped"


def test_failed_scan_does_not_borrow_last_runs_verification(
    tmp_path: Path, monkeypatch
) -> None:
    _seed_enriched(tmp_path, [_platform("GitHub", "https://github.com/janedoe")])
    _patch(monkeypatch, {"https://github.com/janedoe": _Response(200, b"janedoe")})
    verify_profiles("janedoe", output_dir=tmp_path)
    (tmp_path / "enriched_janedoe.json").write_text(
        json.dumps(
            {
                "source": "sherlock",
                "ok": False,
                "username": "janedoe",
                "profiles": [],
                "platforms": [],
                "error": "Sherlock is not installed or is not on PATH.",
                "generated_at": "2026-12-12T10:00:00Z",
            }
        ),
        encoding="utf-8",
    )
    _seed_enumeration(tmp_path)

    result = analyze(output_dir=tmp_path)

    assert result is not None
    assert result["assessment_complete"] is False
    assert result["risk_score"] is None
    assert result["sources"]["sherlock"]["status"] == "unavailable"


def test_verification_cannot_rescue_a_failed_scan(tmp_path: Path) -> None:
    stamp = "2026-12-12T10:00:00Z"
    (tmp_path / "enriched_janedoe.json").write_text(
        json.dumps(
            {
                "source": "sherlock",
                "ok": False,
                "username": "janedoe",
                "profiles": [],
                "platforms": [],
                "error": "Sherlock is not installed or is not on PATH.",
                "generated_at": stamp,
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "verified_janedoe.json").write_text(
        json.dumps(
            {
                "source": "verify",
                "ok": True,
                "username": "janedoe",
                "enriched_generated_at": stamp,
                "verification": {"confirmed": 1, "unconfirmed": 0, "results": {}},
                "profiles": ["https://github.com/janedoe"],
                "platforms": [_platform("GitHub", "https://github.com/janedoe")],
            }
        ),
        encoding="utf-8",
    )
    _seed_enumeration(tmp_path)

    result = analyze(output_dir=tmp_path)

    assert result is not None
    assert result["assessment_complete"] is False
    assert result["risk_score"] is None


def test_verification_without_its_result_block_is_ignored(
    tmp_path: Path,
) -> None:
    _seed_enriched(tmp_path, [_platform("GitHub", "https://github.com/janedoe")])
    (tmp_path / "verified_janedoe.json").write_text(
        json.dumps(
            {
                "source": "verify",
                "ok": True,
                "username": "janedoe",
                "enriched_generated_at": "2026-12-05T10:00:00Z",
            }
        ),
        encoding="utf-8",
    )
    _seed_enumeration(tmp_path)

    result = analyze(output_dir=tmp_path)

    assert result is not None
    assert result["sources"]["verification"]["status"] == "skipped"
    assert any("missing its result" in warning for warning in result["warnings"])


def test_undated_enrichment_cannot_claim_a_verification(
    tmp_path: Path, monkeypatch
) -> None:
    _seed_enriched(
        tmp_path,
        [_platform("GitHub", "https://github.com/janedoe")],
        generated_at=None,
    )
    _patch(monkeypatch, {"https://github.com/janedoe": _Response(200, b"janedoe")})
    verify_profiles("janedoe", output_dir=tmp_path)
    _seed_enumeration(tmp_path)

    result = analyze(output_dir=tmp_path)

    assert result is not None
    assert result["sources"]["verification"]["status"] == "skipped"


def test_analysis_falls_back_to_enrichment_without_verification(tmp_path: Path) -> None:
    _seed_enriched(tmp_path, [_platform("GitHub", "https://github.com/janedoe")])
    _seed_enumeration(tmp_path)

    result = analyze(output_dir=tmp_path)

    assert result is not None
    assert result["sources"]["verification"]["status"] == "skipped"
    assert (tmp_path / f"enriched_{safe_slug('janedoe')}.json").exists()


def test_no_claimed_profiles_records_an_empty_verification(tmp_path: Path) -> None:
    _seed_enriched(tmp_path, [])

    result = verify_profiles("janedoe", output_dir=tmp_path)

    assert result["ok"] is True
    assert result["verification"] == {"confirmed": 0, "unconfirmed": 0, "results": {}}
    saved = json.loads((tmp_path / "verified_janedoe.json").read_text(encoding="utf-8"))
    assert saved["verification"]["confirmed"] == 0


def test_failed_scan_is_not_verified(tmp_path: Path) -> None:
    (tmp_path / "enriched_janedoe.json").write_text(
        json.dumps(
            {
                "source": "sherlock",
                "ok": False,
                "username": "janedoe",
                "error": "Sherlock is not installed or is not on PATH.",
            }
        ),
        encoding="utf-8",
    )

    result = verify_profiles("janedoe", output_dir=tmp_path)

    assert result["ok"] is False
    assert "Sherlock" in result["error"]
    assert not (tmp_path / "verified_janedoe.json").exists()
