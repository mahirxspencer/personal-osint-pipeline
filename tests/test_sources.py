"""Offline tests for the external data sources, driven by requests-mock."""

from __future__ import annotations

import requests

from modules.check_breaches import check_breachdirectory
from modules.enumerate_identity import check_emailrep

EMAILREP_URL = "https://emailrep.io/probe@example.com"
BREACH_URL = "https://breachdirectory.p.rapidapi.com/"


def test_emailrep_sends_key_and_user_agent(requests_mock) -> None:
    requests_mock.get(EMAILREP_URL, json={"reputation": "none", "suspicious": False})

    result = check_emailrep("probe@example.com", "probe-key")

    assert result["ok"] is True
    assert result["reputation"] == "none"
    assert result["source"] == "emailrep"
    assert requests_mock.last_request.headers["Key"] == "probe-key"
    assert requests_mock.last_request.headers["User-Agent"].startswith(
        "personal-osint-pipeline"
    )


def test_emailrep_escapes_characters_that_would_change_the_url(requests_mock) -> None:
    requests_mock.get(
        "https://emailrep.io/probe%3Ftag@example.com",
        json={"reputation": "none", "suspicious": False},
    )

    result = check_emailrep("probe?tag@example.com", "probe-key")

    assert result["ok"] is True


def test_emailrep_429_is_reported_as_unavailable(requests_mock, monkeypatch) -> None:
    monkeypatch.delenv("EMAILREP_API_KEY", raising=False)
    requests_mock.get(EMAILREP_URL, status_code=429, json={"status": "fail"})

    result = check_emailrep("probe@example.com")

    assert result["ok"] is False
    assert result["reputation"] == "unavailable"
    assert result["suspicious"] is None
    assert "429" in result["error"]


def test_emailrep_401_points_at_the_api_key(requests_mock) -> None:
    requests_mock.get(EMAILREP_URL, status_code=401, json={"status": "fail"})

    result = check_emailrep("probe@example.com")

    assert result["ok"] is False
    assert "EMAILREP_API_KEY" in result["error"]


def test_emailrep_timeout_is_handled(requests_mock) -> None:
    requests_mock.get(EMAILREP_URL, exc=requests.Timeout("timed out"))

    result = check_emailrep("probe@example.com")

    assert result["ok"] is False
    assert "error" in result


def test_emailrep_invalid_json_is_handled(requests_mock) -> None:
    requests_mock.get(EMAILREP_URL, text="not json", status_code=200)

    result = check_emailrep("probe@example.com")

    assert result["ok"] is False
    assert "Invalid JSON" in result["error"]


def test_breach_missing_key(monkeypatch) -> None:
    monkeypatch.delenv("RAPIDAPI_KEY", raising=False)

    assert check_breachdirectory("a@b.com") == {
        "checked": False,
        "found": False,
        "error": "Missing RAPIDAPI_KEY",
    }


def test_breach_dict_payload(requests_mock) -> None:
    requests_mock.get(
        BREACH_URL, json={"found": True, "result": [{"a": 1}, {"b": 2}]}
    )

    result = check_breachdirectory("a@b.com", "key")

    assert result["found"] is True
    assert result["breach_count"] == 2


def test_breach_list_payload(requests_mock) -> None:
    requests_mock.get(BREACH_URL, json=[{"a": 1}])

    result = check_breachdirectory("a@b.com", "key")

    assert result["found"] is True
    assert result["breach_count"] == 1


def test_breach_200_with_success_false_is_a_failed_check(requests_mock) -> None:
    requests_mock.get(BREACH_URL, json={"success": False, "message": "Invalid API key"})

    result = check_breachdirectory("a@b.com", "key")

    assert result["checked"] is True
    assert result["found"] is False
    assert result["error"] == "Invalid API key"


def test_breach_403_is_reported(requests_mock) -> None:
    requests_mock.get(BREACH_URL, status_code=403, json={"message": "nope"})

    result = check_breachdirectory("a@b.com", "key")

    assert result["checked"] is True
    assert result["found"] is False
    assert result["error"] == "HTTP 403"


def test_breach_timeout_is_handled(requests_mock) -> None:
    requests_mock.get(BREACH_URL, exc=requests.Timeout("timed out"))

    result = check_breachdirectory("a@b.com", "key")

    assert result["checked"] is True
    assert result["found"] is False
    assert "error" in result
