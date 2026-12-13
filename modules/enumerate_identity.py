"""Identity enumeration helpers."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, cast
from urllib.parse import quote

import requests

from modules.util import write_json_atomic

EMAILREP_URL = "https://emailrep.io/{email}"
USER_AGENT = "personal-osint-pipeline/1.0"

# Upstream disables unauthenticated use, so the reason matters more than the code.
_EMAILREP_REASONS = {
    401: "EmailRep requires a valid EMAILREP_API_KEY",
    403: "EmailRep denied the request; check EMAILREP_API_KEY",
    429: "EmailRep rate limit hit (429); unauthenticated access is disabled upstream",
}


def _unavailable(email: str, reason: str) -> dict[str, Any]:
    return {
        "source": "emailrep",
        "ok": False,
        "email": email,
        "reputation": "unavailable",
        "suspicious": None,
        "references": 0,
        "error": reason,
    }


def check_emailrep(email: str, api_key: str | None = None) -> dict[str, Any]:
    print(f"[+] Checking EmailRep for: {email}")
    resolved_key = api_key or os.getenv("EMAILREP_API_KEY")
    headers = {"User-Agent": USER_AGENT}
    if resolved_key:
        headers["Key"] = resolved_key

    try:
        # A valid address can contain ? or #, which would otherwise become the
        # query or fragment and check a different URL.
        response = requests.get(
            EMAILREP_URL.format(email=quote(email, safe="@+")),
            headers=headers,
            timeout=15,
        )
    except requests.RequestException as exc:
        print(f"[!] EmailRep exception: {exc}")
        return _unavailable(email, str(exc))

    if response.status_code == 200:
        try:
            payload = cast(dict[str, Any], response.json())
        except ValueError as exc:
            print(f"[!] EmailRep returned invalid JSON: {exc}")
            return _unavailable(email, f"Invalid JSON from EmailRep: {exc}")
        if not isinstance(payload, dict):
            return _unavailable(email, "Unexpected EmailRep payload shape")
        result: dict[str, Any] = {
            **payload,
            "source": "emailrep",
            "ok": True,
            "email": payload.get("email", email),
        }
        return result

    reason = _EMAILREP_REASONS.get(
        response.status_code, f"EmailRep request failed: HTTP {response.status_code}"
    )
    print(f"[!] {reason}")
    return _unavailable(email, reason)


def enumerate_identity(
    name: str, username: str, email: str, output_dir: str | Path = "output"
) -> dict[str, Any]:
    print(f"\n[+] Starting identity enumeration for: {name}, {username}, {email}")

    result: dict[str, Any] = {
        "input": {"name": name, "username": username, "email": email},
        "email_analysis": {},
        "usernames": [],
    }

    if email:
        result["email_analysis"] = check_emailrep(email)

    if username:
        result["usernames"].append(username)

    output_path = Path(output_dir)
    file_path = write_json_atomic(
        output_path / "enumeration_result.json", result
    )

    print(f"[+] Enumeration complete. Results saved to {file_path}")
    return result
