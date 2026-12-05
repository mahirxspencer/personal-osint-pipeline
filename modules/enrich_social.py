"""Social profile enrichment using Sherlock when available.

Requires Sherlock >= 0.16 so results can be read from its CSV output instead of
scraping human-oriented stdout.
"""

from __future__ import annotations

import csv
import shutil
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from modules.util import safe_slug, write_json_atomic

SHERLOCK_MIN_VERSION = "0.16"
_CLAIMED_VALUES = {"claimed", "true", "yes", "taken"}


def _stamp() -> str:
    """Return the moment this scan was recorded, in the pipeline's format."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _to_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _to_float(value: Any) -> float | None:
    try:
        return round(float(value), 3)
    except (TypeError, ValueError):
        return None


def _parse_sherlock_csv(csv_path: Path) -> list[dict[str, Any]]:
    """Return claimed platforms from a Sherlock CSV, de-duplicated and sorted."""
    platforms: list[dict[str, Any]] = []
    seen: set[str] = set()
    # utf-8-sig so a byte-order mark from a Windows editor cannot corrupt the
    # first header name.
    with csv_path.open("r", encoding="utf-8-sig", errors="ignore", newline="") as handle:
        for row in csv.DictReader(handle):
            url = (row.get("url_user") or "").strip()
            if not url.startswith(("http://", "https://")) or url in seen:
                continue
            exists = (row.get("exists") or "").strip().lower()
            if exists and exists not in _CLAIMED_VALUES:
                continue
            seen.add(url)
            platforms.append(
                {
                    "name": (row.get("name") or "").strip(),
                    "url": url,
                    "http_status": _to_int(row.get("http_status")),
                    "response_time_s": _to_float(row.get("response_time_s")),
                }
            )
    platforms.sort(key=lambda item: (str(item["name"]).lower(), str(item["url"])))
    return platforms


def _find_csv(folder: Path, username: str) -> Path | None:
    candidates = sorted(folder.glob("*.csv"), key=lambda p: p.stat().st_mtime)
    if not candidates:
        return None
    for candidate in candidates:
        if candidate.stem == username:
            return candidate
    return candidates[-1]


def _failure(username: str, message: str, **extra: Any) -> dict[str, Any]:
    """Build a structured failure result for the caller to persist."""
    result: dict[str, Any] = {
        "source": "sherlock",
        "ok": False,
        "username": username,
        "generated_at": _stamp(),
        "profiles": [],
        "platforms": [],
        "error": message,
        **extra,
    }
    return result


def enrich_social(
    username: str,
    output_dir: str | Path = "output",
    timeout: int = 5,
    process_timeout: int | None = None,
) -> dict[str, Any]:
    print(f"[+] Enriching social profile for username: {username}")

    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    slug = safe_slug(username)
    raw_log = output_path / f"sherlock_{slug}.txt"
    parsed_path = output_path / f"enriched_{slug}.json"

    if not shutil.which("sherlock"):
        result = _failure(
            username, "Sherlock is not installed or is not on PATH."
        )
        write_json_atomic(parsed_path, result)
        print("[!] Sherlock not found. Install it or use the Docker image.")
        return result

    cap = process_timeout if process_timeout is not None else max(120, timeout * 60)
    command = [
        "sherlock",
        username,
        "--print-found",
        "--timeout",
        str(timeout),
        "--no-color",
        "--no-txt",
        "--csv",
    ]
    workdir = Path(tempfile.mkdtemp(prefix=f"sherlock_{slug}_", dir=str(output_path)))
    csv_path: Path | None = None
    return_code: int | None = None
    stderr_tail = ""

    try:
        command.extend(["--folderoutput", str(workdir)])
        with raw_log.open("w", encoding="utf-8") as stdout_file:
            completed = subprocess.run(
                command,
                stdout=stdout_file,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
                timeout=cap,
            )
        return_code = completed.returncode
        stderr_tail = (completed.stderr or "")[-500:].strip()
        csv_path = _find_csv(workdir, username)
        platforms = _parse_sherlock_csv(csv_path) if csv_path is not None else []
    except subprocess.TimeoutExpired:
        result = _failure(
            username, f"Sherlock timed out after {cap}s and was terminated."
        )
        write_json_atomic(parsed_path, result)
        print(f"[!] {result['error']}")
        return result
    except OSError as exc:
        result = _failure(username, str(exc))
        write_json_atomic(parsed_path, result)
        print(f"[!] Error running Sherlock: {exc}")
        return result
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    if csv_path is None:
        detail = f" (exit {return_code})" if return_code is not None else ""
        if stderr_tail:
            detail = f"{detail}: {stderr_tail}"
        result = _failure(
            username,
            "Sherlock produced no CSV output"
            f"{detail}. Sherlock >= {SHERLOCK_MIN_VERSION} is required.",
            sherlock_return_code=return_code,
        )
        write_json_atomic(parsed_path, result)
        print(f"[!] {result['error']}")
        return result

    result = {
        "source": "sherlock",
        "ok": True,
        "username": username,
        # Verification copies this stamp, so a later run can tell whether a
        # verification on disk describes the scan it is about to analyse.
        "generated_at": _stamp(),
        "profiles": [platform["url"] for platform in platforms],
        "platforms": platforms,
        "sherlock_return_code": return_code,
        "raw_output_log": raw_log.name,
    }
    if return_code not in (0, 1):
        result["warning"] = (
            "Sherlock exited with a non-standard status. Review the raw output log."
        )

    write_json_atomic(parsed_path, result)
    print(f"[+] Parsed {len(platforms)} profile(s). Results saved to {parsed_path}")
    return result
