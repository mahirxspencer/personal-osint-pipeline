"""Re-fetch claimed profiles to check the page really belongs to the subject.

Sherlock only proves that its own check passed, which still accepts soft 404s and
pages that render the profile with JavaScript. This stage fetches each claimed URL
once more and requires two things before a claim counts: a 2xx response and the
username appearing in the returned document. A page that answers 200 without ever
mentioning the subject is recorded as ``username_absent`` rather than silently
trusted.
"""

from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from urllib.parse import quote

import requests

from modules.util import read_json, safe_slug, write_json_atomic

MAX_BODY_BYTES = 512 * 1024
USER_AGENT = "personal-osint-pipeline/1.0 (authorized exposure assessment)"

CONFIRMED = "confirmed"
BLOCKED = "blocked"
NOT_FOUND = "not_found"
USERNAME_ABSENT = "username_absent"
UNREACHABLE = "unreachable"

VERIFIED = "verified"
UNCONFIRMED = "unconfirmed"


def _detail(result: str, status: int | None) -> str:
    if result == CONFIRMED:
        return f"HTTP {status}, username in page"
    if result == BLOCKED:
        return f"blocked at HTTP {status}"
    if result == NOT_FOUND:
        return f"not found at HTTP {status}"
    if result == USERNAME_ABSENT:
        return f"HTTP {status}, username not in page"
    return "request failed"


def _mentions_username(content: bytes, username: str) -> bool:
    """Return True when the page text contains the username."""
    needle = username.strip().lstrip("@").lower()
    if not needle:
        return False
    text = content[:MAX_BODY_BYTES].decode("utf-8", errors="ignore").lower()
    return needle in text or quote(needle) in text


def verify_one(platform: dict[str, Any], username: str, timeout: int) -> dict[str, Any]:
    """Fetch one claimed profile and record what the page actually showed."""
    entry = dict(platform)
    url = str(platform.get("url") or "")
    try:
        response = requests.get(
            url,
            timeout=timeout,
            headers={"User-Agent": USER_AGENT},
            allow_redirects=True,
        )
    except requests.RequestException:
        entry["verification"] = {
            "result": UNREACHABLE,
            "detail": _detail(UNREACHABLE, None),
        }
        entry["confidence"] = UNCONFIRMED
        return entry

    status = int(response.status_code)
    # A 404 or 410 disproves the claim rather than blocking it, so it must not be
    # reported as a block; the live run showed a 404 arriving as "blocked".
    if status in {404, 410}:
        result = NOT_FOUND
    elif not 200 <= status < 300:
        result = BLOCKED
    elif _mentions_username(response.content, username):
        result = CONFIRMED
    else:
        result = USERNAME_ABSENT

    entry["verification"] = {
        "result": result,
        "http_status": status,
        "detail": _detail(result, status),
    }
    entry["confidence"] = VERIFIED if result == CONFIRMED else UNCONFIRMED
    return entry


def _failure(username: str, message: str) -> dict[str, Any]:
    """Build a non-fatal failure: analysis falls back to the enrichment result."""
    print(f"[!] Verification did not run: {message}")
    return {
        "source": "verify",
        "ok": False,
        "username": username,
        "error": message,
        "profiles": [],
        "platforms": [],
    }


def verify_profiles(
    username: str,
    output_dir: str | Path = "output",
    timeout: int = 5,
    workers: int = 6,
) -> dict[str, Any]:
    """Verify every claimed profile and persist ``verified_<slug>.json``."""
    print(f"[+] Verifying claimed profiles for username: {username}")

    output_path = Path(output_dir)
    slug = safe_slug(username)
    enriched_path = output_path / f"enriched_{slug}.json"
    verified_path = output_path / f"verified_{slug}.json"

    try:
        enriched = read_json(enriched_path)
    except (OSError, ValueError) as exc:
        return _failure(username, f"could not read {enriched_path}: {exc}")

    if enriched.get("ok") is False:
        return _failure(
            username, str(enriched.get("error") or "social enrichment did not run")
        )

    # Copied so a verification can only ever describe the scan it checked.
    enriched_stamp = enriched.get("generated_at")
    if not isinstance(enriched_stamp, str):
        enriched_stamp = None

    raw = enriched.get("platforms")
    platforms = (
        [entry for entry in raw if isinstance(entry, dict)]
        if isinstance(raw, list)
        else []
    )
    if not platforms:
        result: dict[str, Any] = {
            "source": "verify",
            "ok": True,
            "username": username,
            "enriched_generated_at": enriched_stamp,
            "verification": {"confirmed": 0, "unconfirmed": 0, "results": {}},
            "profiles": [],
            "platforms": [],
        }
        write_json_atomic(verified_path, result)
        print("[+] No claimed profiles to verify.")
        return result

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        checked = list(pool.map(lambda item: verify_one(item, username, timeout), platforms))

    confirmed = sum(1 for entry in checked if entry.get("confidence") == VERIFIED)
    details = Counter(str(entry["verification"]["result"]) for entry in checked)

    result = {
        "source": "verify",
        "ok": True,
        "username": username,
        "enriched_generated_at": enriched_stamp,
        "verification": {
            "confirmed": confirmed,
            "unconfirmed": len(checked) - confirmed,
            "results": dict(details),
        },
        "profiles": [str(entry.get("url") or "") for entry in checked],
        "platforms": checked,
    }
    write_json_atomic(verified_path, result)

    print(f"[+] Confirmed {confirmed} of {len(checked)} claimed profile(s).")
    for label in (BLOCKED, NOT_FOUND, USERNAME_ABSENT, UNREACHABLE):
        count = details.get(label, 0)
        if count:
            print(f"[+]   {label}: {count}")
    if details.get(USERNAME_ABSENT):
        print(
            "[!] Pages that did not mention the username are reported as unconfirmed; "
            "JavaScript-rendered profiles can land here, so review them by hand."
        )
    return result


if __name__ == "__main__":
    verify_profiles("janedoe")
