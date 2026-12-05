"""Risk analysis for authorized personal exposure review."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from modules.check_breaches import check_breachdirectory
from modules.util import read_json, safe_slug, write_json_atomic

SCHEMA_VERSION = 1
REUSE_THRESHOLD = 5
HIGH_RISK_SCORE = 3
INCOMPLETE_FLAG = "Incomplete - not assessed"


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _profile_urls(enriched: dict[str, Any], warnings: list[str]) -> list[str]:
    raw = enriched.get("profiles")
    if raw is None:
        return []
    if not isinstance(raw, list):
        warnings.append(
            "The enriched profile list was not a list; profile findings were ignored."
        )
        return []
    urls = [
        url
        for url in raw
        if isinstance(url, str) and url.startswith(("http://", "https://"))
    ]
    if len(urls) != len(raw):
        warnings.append(
            "Some discovered profile entries were not http(s) URLs and were ignored."
        )
    return urls


def _platform_entries(
    enriched: dict[str, Any], warnings: list[str]
) -> list[dict[str, Any]]:
    raw = enriched.get("platforms")
    if raw is None:
        return []
    if not isinstance(raw, list):
        warnings.append(
            "The enriched platform list was not a list; per-platform detail was ignored."
        )
        return []
    return [entry for entry in raw if isinstance(entry, dict)]


def _confidence(platform: dict[str, Any]) -> str:
    """Classify a claimed profile by what the server actually returned.

    Sherlock reports ``exists=Claimed`` whenever its own check passes, but bot
    protection and rate limiting answer with a 4xx status while serving no
    profile page; the audit recorded a HackerNews hit with status 419. Only a
    2xx response counts as a confirmed profile.
    """
    recorded = platform.get("confidence")
    if recorded in {"verified", "unconfirmed"}:
        return str(recorded)
    status = platform.get("http_status")
    if isinstance(status, int) and 200 <= status < 300:
        return "verified"
    return "unconfirmed"


def _count_profiles(
    platforms: list[dict[str, Any]], profiles: list[str], warnings: list[str]
) -> tuple[int, int]:
    """Return (verified, unconfirmed) profile counts."""
    if not platforms:
        return len(profiles), 0
    verified = sum(1 for platform in platforms if platform.get("confidence") == "verified")
    unconfirmed = len(platforms) - verified
    if unconfirmed:
        warnings.append(
            f"{unconfirmed} claimed profile(s) could not be confirmed: the site "
            "answered with a blocked or error status, so no profile page was seen. "
            "They are listed as leads but excluded from the reuse count."
        )
    return verified, unconfirmed


def _source_status(entry: dict[str, Any]) -> dict[str, str]:
    if entry.get("ok") is False:
        detail = str(entry.get("error") or "no detail")
        return {"status": "unavailable", "detail": detail}
    return {"status": "ok", "detail": ""}


def _with_verification(
    output_path: Path,
    slug: str,
    enriched: dict[str, Any],
    warnings: list[str],
) -> tuple[dict[str, Any], bool]:
    """Return the social result to analyse, using this run's verification only.

    A verified file carries the ``generated_at`` of the enrichment it checked.
    Because ``--verify`` is opt-in and only the enrichment is rewritten by a run
    without it, the verified file left in the directory can describe an earlier
    scan: trusting it would report a verification that did not happen, hide the
    profiles this scan found, and turn a failed scan into someone else's success.
    """
    if enriched.get("ok") is False:
        # A failed scan has nothing to verify, and its result must stay incomplete.
        return enriched, False
    verified_path = output_path / f"verified_{slug}.json"
    if not verified_path.is_file():
        return enriched, False
    stamp = enriched.get("generated_at")
    if not isinstance(stamp, str) or not stamp:
        # An undated enrichment cannot prove any verification belongs to it.
        return enriched, False
    try:
        verified = read_json(verified_path)
    except (OSError, ValueError) as exc:
        warnings.append(
            f"A verification file in this directory could not be read ({exc}); "
            "claims keep their Sherlock status."
        )
        return enriched, False
    if not isinstance(verified.get("verification"), dict):
        warnings.append(
            "A verification file in this directory is missing its result and was "
            "ignored, so claims show their Sherlock status instead."
        )
        return enriched, False
    if verified.get("enriched_generated_at") != stamp:
        warnings.append(
            "A verification in this directory does not describe this scan and was "
            "ignored, so claims show their Sherlock status instead."
        )
        return enriched, False
    return verified, True


def analyze(
    output_dir: str | Path = "output",
    use_breach_api: bool = False,
    verification_error: str | None = None,
) -> dict[str, Any] | None:
    print("[+] Analyzing identity exposure...")

    output_path = Path(output_dir)
    try:
        identity = read_json(output_path / "enumeration_result.json")
    except (OSError, ValueError) as exc:
        print(f"[!] Failed to load enumeration data: {exc}")
        return None

    subject_input = identity.get("input") or {}
    username = str(subject_input.get("username") or "")
    email = str(subject_input.get("email") or "")

    slug = safe_slug(username)
    try:
        enriched = read_json(output_path / f"enriched_{slug}.json")
    except (OSError, ValueError) as exc:
        print(f"[!] Failed to load enriched social data: {exc}")
        return None

    warnings: list[str] = []
    enriched, used_verification = _with_verification(
        output_path, slug, enriched, warnings
    )
    sources: dict[str, dict[str, str]] = {}

    email_entry = identity.get("email_analysis") or {}
    if not isinstance(email_entry, dict):
        email_entry = {}
    sources["emailrep"] = _source_status(email_entry)
    sources["sherlock"] = _source_status(enriched)
    verification = enriched.get("verification")
    if used_verification and isinstance(verification, dict):
        sources["verification"] = {
            "status": "ok",
            "detail": (
                f"{_as_int(verification.get('confirmed'))} confirmed, "
                f"{_as_int(verification.get('unconfirmed'))} unconfirmed"
            ),
        }
    elif verification_error:
        sources["verification"] = {"status": "error", "detail": verification_error}
        warnings.append(
            "Profile verification was requested but did not run, so claimed "
            "profiles stay unverified."
        )
    else:
        sources["verification"] = {
            "status": "skipped",
            "detail": "--verify not set",
        }
    sherlock_ok = enriched.get("ok") is not False

    profiles = _profile_urls(enriched, warnings)
    platforms = _platform_entries(enriched, warnings)
    for platform in platforms:
        platform["confidence"] = _confidence(platform)
    platform_count, unconfirmed_count = _count_profiles(platforms, profiles, warnings)
    reused = platform_count >= REUSE_THRESHOLD

    breach_found = False
    breach_count = 0
    email_breached: str | bool = "Not checked"

    if use_breach_api:
        breach_result = check_breachdirectory(email)
        breach_found = bool(breach_result.get("found"))
        breach_count = _as_int(breach_result.get("breach_count"))
        email_breached = breach_found
        if breach_result.get("error"):
            email_breached = f"Check failed: {breach_result['error']}"
            warnings.append(
                "Breach exposure could not be checked, so the score may understate "
                "exposure."
            )
            sources["breachdirectory"] = {
                "status": "error",
                "detail": str(breach_result["error"]),
            }
        else:
            sources["breachdirectory"] = {"status": "ok", "detail": ""}
    else:
        print("[!] Skipping BreachDirectory API check")
        sources["breachdirectory"] = {
            "status": "skipped",
            "detail": "--use-breach-api not set",
        }

    if email_entry.get("ok") is False:
        warnings.append(
            "Email reputation could not be checked, so the score may understate exposure."
        )
    if not sherlock_ok:
        warnings.append(
            "Username discovery did not run, so this assessment is incomplete and "
            "must not be read as a clean result."
        )

    score = 0
    score += 1 if reused else 0
    score += 1 if bool(email_entry.get("suspicious")) else 0
    score += 2 if breach_found else 0

    assessment_complete = sherlock_ok
    if assessment_complete:
        risk_score: int | None = score
        flag = (
            "High Risk"
            if score >= HIGH_RISK_SCORE
            else "Moderate Risk"
            if score >= 1
            else "Low Risk"
        )
    else:
        risk_score = None
        flag = INCOMPLETE_FLAG

    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "username": username,
        "email": email,
        "platforms_found": platform_count,
        "platforms_unconfirmed": unconfirmed_count,
        "reused_across_platforms": reused,
        "email_reputation": email_entry.get("reputation", "unknown"),
        "email_suspicious": bool(email_entry.get("suspicious")),
        "email_breached": email_breached,
        "breach_count": breach_count,
        "risk_score": risk_score,
        "flag": flag,
        "assessment_complete": assessment_complete,
        "sources": sources,
        "warnings": warnings,
        "platforms": platforms,
        "profile_urls": profiles,
        "notes": [
            "Breach details are summarized only; leaked passwords are intentionally "
            "not stored or displayed.",
            "Treat profile matches as leads, not proof of account ownership.",
        ],
    }

    analysis_path = write_json_atomic(output_path / "analysis_result.json", result)

    if unconfirmed_count:
        print(f"[!] {unconfirmed_count} claimed profile(s) could not be confirmed.")
    print(f"[+] Risk analysis complete. Score: {risk_score} -> {flag}")
    print(f"[+] Saved to {analysis_path}")
    return result


if __name__ == "__main__":
    analyze()
