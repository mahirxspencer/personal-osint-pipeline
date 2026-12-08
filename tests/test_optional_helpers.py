"""Standalone helper modules: Veriphone and Hunter, offline."""

from __future__ import annotations

import types
from typing import Any

import modules.email_finder as finder
import modules.socialscan_lookup as socialscan
import modules.veriphone as veriphone

HUNTER_URL = "https://api.hunter.io/v2/email-finder"


class _Response:
    def __init__(self, status_code: int, payload: dict[str, Any]) -> None:
        self.status_code = status_code
        self._payload = payload

    def json(self) -> dict[str, Any]:
        return self._payload


def _stub(module: Any, response: Any) -> Any:
    """Replace the module's own requests binding, not the shared one."""
    return types.SimpleNamespace(
        get=lambda *args, **kwargs: response,
        RequestException=module.requests.RequestException,
    )


def test_phone_lookup_without_a_key_does_not_call_the_api(monkeypatch) -> None:
    monkeypatch.delenv("VERIPHONE_API_KEY", raising=False)

    def explode(*args: object, **kwargs: object) -> None:
        raise AssertionError("no request should be made without a key")

    monkeypatch.setattr(veriphone.requests, "get", explode)

    assert veriphone.lookup_phone("+15551234567") == {"error": "Missing VERIPHONE_API_KEY"}


def test_phone_lookup_returns_the_provider_payload(monkeypatch) -> None:
    payload = {"status": "success", "phone_valid": True, "carrier": "Verizon"}
    monkeypatch.setattr(
        veriphone, "requests", _stub(veriphone, _Response(200, payload))
    )

    assert veriphone.lookup_phone("+15551234567", api_key="k") == payload


def test_phone_lookup_reports_http_errors(monkeypatch) -> None:
    monkeypatch.setattr(veriphone, "requests", _stub(veriphone, _Response(403, {})))

    assert veriphone.lookup_phone("+15551234567", api_key="k") == {"error": "HTTP 403"}


def test_email_finder_requires_a_domain_or_company(monkeypatch) -> None:
    monkeypatch.delenv("HUNTER_API_KEY", raising=False)

    assert finder.find_email_with_hunter("Jane", "Doe", api_key="k") == {
        "error": "Missing domain/company"
    }


def test_email_finder_without_a_key_returns_an_error(monkeypatch) -> None:
    monkeypatch.delenv("HUNTER_API_KEY", raising=False)

    assert finder.find_email_with_hunter("Jane", "Doe", domain="example.com") == {
        "error": "Missing HUNTER_API_KEY"
    }


def test_phone_lookup_does_not_report_an_invalid_number_as_valid(
    monkeypatch, capsys
) -> None:
    # Veriphone answers "success" for an invalid number too; phone_valid is the
    # verdict.
    payload = {"status": "success", "phone_valid": False, "reason": "invalid_length"}
    monkeypatch.setattr(veriphone, "requests", _stub(veriphone, _Response(200, payload)))

    assert veriphone.lookup_phone("+1555", api_key="k") == payload
    out = capsys.readouterr().out
    assert "Invalid phone number (invalid_length)" in out
    assert "Valid phone number" not in out


def test_email_finder_returns_the_provider_payload(requests_mock, monkeypatch) -> None:
    monkeypatch.setenv("HUNTER_API_KEY", "hunter-key")
    requests_mock.get(HUNTER_URL, json={"data": {"email": "jane@example.com"}})

    result = finder.find_email_with_hunter("Jane", "Doe", company="Example")

    assert result == {"data": {"email": "jane@example.com"}}
    query = requests_mock.last_request.qs
    assert query["api_key"] == ["hunter-key"]
    assert query["company"] == ["example"]
    assert "domain" not in query


def test_email_finder_reports_http_errors(requests_mock) -> None:
    requests_mock.get(HUNTER_URL, status_code=403, json={})

    assert finder.find_email_with_hunter(
        "Jane", "Doe", domain="example.com", api_key="k"
    ) == {"error": "Hunter error 403"}


def test_email_finder_reports_transport_errors(requests_mock) -> None:
    requests_mock.get(HUNTER_URL, exc=finder.requests.ConnectionError("hunter is down"))

    result = finder.find_email_with_hunter(
        "Jane", "Doe", domain="example.com", api_key="k"
    )

    assert "hunter is down" in result["error"]


def _socialscan_result(*, success: bool, available: bool) -> types.SimpleNamespace:
    return types.SimpleNamespace(
        success=success,
        available=available,
        valid=True,
        query="janedoe",
        platform=types.SimpleNamespace(name="GitHub"),
    )


def test_socialscan_without_the_extra_says_how_to_install(monkeypatch, capsys) -> None:
    monkeypatch.setattr(socialscan, "Platforms", None)
    monkeypatch.setattr(socialscan, "sync_execute_queries", None)

    assert socialscan.socialscan_lookup("janedoe") == []
    assert "socialscan is not installed" in capsys.readouterr().out


def test_socialscan_reports_only_found_accounts(monkeypatch) -> None:
    seen: list[list[str]] = []

    def execute(
        queries: list[str], platforms: list[object]
    ) -> list[types.SimpleNamespace]:
        seen.append(queries)
        return [
            _socialscan_result(success=True, available=False),
            _socialscan_result(success=True, available=True),
            _socialscan_result(success=False, available=False),
        ]

    monkeypatch.setattr(socialscan, "Platforms", [object(), object()])
    monkeypatch.setattr(socialscan, "sync_execute_queries", execute)

    assert socialscan.socialscan_lookup("janedoe") == [
        {
            "platform": "GitHub",
            "input": "janedoe",
            "valid": True,
            "available": False,
            "detected": True,
        }
    ]
    assert seen == [["janedoe"]]
