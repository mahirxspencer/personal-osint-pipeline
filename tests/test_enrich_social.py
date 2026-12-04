"""Tests for Sherlock enrichment: CSV ingestion, failures and cleanup."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import modules.enrich_social as enrich
from modules.enrich_social import _parse_sherlock_csv, enrich_social

HEADER = "username,name,url_main,url_user,exists,http_status,response_time_s\n"


def _write_csv(path: Path, rows: list[str]) -> None:
    path.write_text(HEADER + "\n".join(rows) + "\n", encoding="utf-8")


def _fake_run(returncode: int = 0, rows: str = ""):
    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        folder = Path(command[command.index("--folderoutput") + 1])
        (folder / "janedoe.csv").write_text(HEADER + rows, encoding="utf-8")
        return subprocess.CompletedProcess(command, returncode, "", "")

    return run


def test_parse_csv_keeps_only_claimed_rows(tmp_path) -> None:
    csv_path = tmp_path / "janedoe.csv"
    _write_csv(
        csv_path,
        [
            "janedoe,GitHub,https://www.github.com/,https://www.github.com/janedoe,Claimed,200,0.37735",
            "janedoe,Imgur,https://imgur.com/,https://imgur.com/user/janedoe,Available,404,0.11",
            "janedoe,Reddit,https://www.reddit.com/,https://www.reddit.com/user/janedoe,,200,0.07",
            "janedoe,Duplicate,https://www.github.com/,https://www.github.com/janedoe,Claimed,200,0.2",
            "janedoe,Broken,https://broken.example/,not-a-url,Claimed,200,0.1",
        ],
    )

    platforms = _parse_sherlock_csv(csv_path)

    assert [platform["name"] for platform in platforms] == ["GitHub", "Reddit"]
    assert platforms[0]["http_status"] == 200
    assert platforms[0]["response_time_s"] == 0.377


def test_parse_csv_tolerates_bad_numbers(tmp_path) -> None:
    csv_path = tmp_path / "janedoe.csv"
    _write_csv(
        csv_path,
        ["janedoe,Site,https://site.example/,https://site.example/janedoe,Claimed,n/a,n/a"],
    )

    platforms = _parse_sherlock_csv(csv_path)

    assert platforms[0]["http_status"] is None
    assert platforms[0]["response_time_s"] is None


def test_missing_sherlock_writes_structured_failure(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(enrich.shutil, "which", lambda _: None)

    result = enrich_social("janedoe", output_dir=tmp_path)

    assert result["ok"] is False
    assert "not installed" in result["error"]
    saved = json.loads((tmp_path / "enriched_janedoe.json").read_text(encoding="utf-8"))
    assert saved["ok"] is False
    assert saved["profiles"] == []


def test_success_reads_csv_and_cleans_workdir(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(enrich.shutil, "which", lambda _: "/usr/bin/sherlock")
    captured: list[list[str]] = []

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        captured.append(list(command))
        return _fake_run(
            rows="janedoe,GitHub,https://www.github.com/,https://www.github.com/janedoe,Claimed,200,0.4\n"
        )(command, **kwargs)

    monkeypatch.setattr(enrich.subprocess, "run", run)

    result = enrich_social("janedoe", output_dir=tmp_path)

    assert result["ok"] is True
    assert result["profiles"] == ["https://www.github.com/janedoe"]
    assert result["platforms"][0]["name"] == "GitHub"
    assert result["sherlock_return_code"] == 0
    command = captured[0]
    assert "--csv" in command
    assert "--folderoutput" in command
    assert [entry for entry in tmp_path.iterdir() if entry.is_dir()] == []


def test_non_standard_return_code_adds_warning(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(enrich.shutil, "which", lambda _: "sherlock")
    monkeypatch.setattr(enrich.subprocess, "run", _fake_run(returncode=2))

    result = enrich_social("janedoe", output_dir=tmp_path)

    assert result["ok"] is True
    assert "warning" in result
    assert result["sherlock_return_code"] == 2


def test_timeout_is_reported_and_cleaned_up(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(enrich.shutil, "which", lambda _: "sherlock")

    def boom(*args: object, **kwargs: object) -> None:
        raise subprocess.TimeoutExpired(cmd="sherlock", timeout=5)

    monkeypatch.setattr(enrich.subprocess, "run", boom)

    result = enrich_social("janedoe", output_dir=tmp_path, process_timeout=5)

    assert result["ok"] is False
    assert "timed out" in result["error"]
    assert [entry for entry in tmp_path.iterdir() if entry.is_dir()] == []


def test_os_error_is_reported(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(enrich.shutil, "which", lambda _: "sherlock")

    def boom(*args: object, **kwargs: object) -> None:
        raise OSError("cannot spawn")

    monkeypatch.setattr(enrich.subprocess, "run", boom)

    result = enrich_social("janedoe", output_dir=tmp_path)

    assert result["ok"] is False
    assert "cannot spawn" in result["error"]


def test_missing_csv_mentions_required_version(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(enrich.shutil, "which", lambda _: "sherlock")

    def no_csv(
        command: list[str], **kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(enrich.subprocess, "run", no_csv)

    result = enrich_social("janedoe", output_dir=tmp_path)

    assert result["ok"] is False
    assert "0.16" in result["error"]


def test_username_cannot_escape_output_directory(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(enrich.shutil, "which", lambda _: None)

    result = enrich_social("../../escaped", output_dir=tmp_path / "output")

    assert result["ok"] is False
    assert (tmp_path / "output" / "enriched_escaped.json").exists()
    assert not (tmp_path / "escaped.json").exists()
