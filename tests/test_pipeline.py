"""Offline end-to-end pipeline tests and CLI exit-code contract."""

from __future__ import annotations

import json
import subprocess
import sys
import types
from pathlib import Path

import pytest

import modules.enrich_social as enrich
import run_pipeline as cli
from modules.compare_runs import BaselineError

ROOT = Path(__file__).resolve().parents[1]
HEADER = "username,name,url_main,url_user,exists,http_status,response_time_s\n"


class _FakeResponse:
    status_code = 200

    def json(self) -> dict[str, object]:
        return {"email": "janedoe@example.com", "reputation": "none", "suspicious": False}


def _patch_emailrep(monkeypatch) -> None:
    monkeypatch.setattr(
        "modules.enumerate_identity.requests.get", lambda *args, **kwargs: _FakeResponse()
    )


def _patch_sherlock(monkeypatch) -> None:
    monkeypatch.setattr(enrich.shutil, "which", lambda _: "/usr/bin/sherlock")

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        folder = Path(command[command.index("--folderoutput") + 1])
        (folder / "janedoe.csv").write_text(
            HEADER
            + "janedoe,GitHub,https://www.github.com/,https://www.github.com/janedoe,Claimed,200,0.4\n",
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(enrich.subprocess, "run", run)


def _raise_no_space(*args: object, **kwargs: object) -> None:
    raise OSError("no space left on device")


@pytest.fixture
def run_offline(monkeypatch):
    """Run the pipeline with its network and Sherlock stages stubbed."""
    _patch_emailrep(monkeypatch)
    _patch_sherlock(monkeypatch)

    def run(**overrides: object) -> int:
        arguments: dict[str, object] = {
            "name": "Jane Doe",
            "username": "janedoe",
            "email": "janedoe@example.com",
        }
        arguments.update(overrides)
        return cli.run_pipeline(**arguments)

    return run


def test_pipeline_runs_end_to_end_offline(tmp_path: Path, monkeypatch, capsys) -> None:
    _patch_emailrep(monkeypatch)
    _patch_sherlock(monkeypatch)

    exit_code = cli.run_pipeline(
        name="Jane Doe",
        username="janedoe",
        email="janedoe@example.com",
        output_dir=str(tmp_path),
    )

    assert exit_code == cli.EXIT_OK
    for artifact in (
        "enumeration_result.json",
        "enriched_janedoe.json",
        "analysis_result.json",
        "report_janedoe.html",
    ):
        assert (tmp_path / artifact).exists(), artifact

    analysis = json.loads((tmp_path / "analysis_result.json").read_text(encoding="utf-8"))
    assert analysis["assessment_complete"] is True
    assert analysis["platforms_found"] == 1
    assert analysis["sources"]["sherlock"]["status"] == "ok"
    assert "generated_at" in analysis
    assert not list(tmp_path.glob("*.tmp"))
    capsys.readouterr()


def test_run_pipeline_accepts_a_path_object(tmp_path: Path, monkeypatch, capsys) -> None:
    _patch_emailrep(monkeypatch)
    _patch_sherlock(monkeypatch)

    exit_code = cli.run_pipeline(
        name="Jane Doe",
        username="janedoe",
        email="janedoe@example.com",
        output_dir=tmp_path,
    )

    assert exit_code == cli.EXIT_OK
    assert (tmp_path / "analysis_result.json").exists()
    capsys.readouterr()


def test_pipeline_fails_when_analysis_cannot_run(tmp_path: Path, monkeypatch, capsys) -> None:
    _patch_emailrep(monkeypatch)
    monkeypatch.setattr(cli, "enrich_social", lambda **kwargs: {"ok": False})

    exit_code = cli.run_pipeline(
        name="Jane Doe",
        username="janedoe",
        email="janedoe@example.com",
        output_dir=str(tmp_path),
    )

    assert exit_code == cli.EXIT_FAILED
    assert "Risk analysis failed" in capsys.readouterr().err


def test_missing_sherlock_is_reported_as_incomplete(tmp_path: Path, monkeypatch, capsys) -> None:
    _patch_emailrep(monkeypatch)
    monkeypatch.setattr(enrich.shutil, "which", lambda _: None)

    exit_code = cli.run_pipeline(
        name="Jane Doe",
        username="janedoe",
        email="janedoe@example.com",
        output_dir=str(tmp_path),
    )

    assert exit_code == cli.EXIT_OK
    analysis = json.loads((tmp_path / "analysis_result.json").read_text(encoding="utf-8"))
    assert analysis["assessment_complete"] is False
    assert analysis["risk_score"] is None
    capsys.readouterr()


def test_baseline_comparison_writes_diff_and_report_section(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    _patch_emailrep(monkeypatch)
    _patch_sherlock(monkeypatch)
    baseline = tmp_path / "baseline"
    current = tmp_path / "current"

    assert (
        cli.run_pipeline(
            name="Jane Doe",
            username="janedoe",
            email="janedoe@example.com",
            output_dir=str(baseline),
        )
        == cli.EXIT_OK
    )
    assert (
        cli.run_pipeline(
            name="Jane Doe",
            username="janedoe",
            email="janedoe@example.com",
            output_dir=str(current),
            baseline_dir=str(baseline),
        )
        == cli.EXIT_OK
    )

    diff = json.loads((current / "run_diff.json").read_text(encoding="utf-8"))
    assert diff["unchanged"] == 1
    assert diff["score_delta"] == 0
    html = (current / "report_janedoe.html").read_text(encoding="utf-8")
    assert "Changes Since Baseline" in html
    capsys.readouterr()


def test_verify_flag_records_confirmation_in_the_analysis(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    _patch_emailrep(monkeypatch)
    _patch_sherlock(monkeypatch)

    class _Page:
        status_code = 200
        content = b"<h1>janedoe</h1>"

    # Replace the module's own requests binding: patching requests.get would
    # also replace the EmailRep stub, since both modules share the global module.
    import modules.verify_profiles as verify_module

    stub = types.SimpleNamespace(
        get=lambda *args, **kwargs: _Page(),
        RequestException=verify_module.requests.RequestException,
        ConnectionError=verify_module.requests.ConnectionError,
    )
    monkeypatch.setattr(verify_module, "requests", stub)

    exit_code = cli.run_pipeline(
        name="Jane Doe",
        username="janedoe",
        email="janedoe@example.com",
        output_dir=str(tmp_path),
        verify=True,
    )

    assert exit_code == cli.EXIT_OK
    assert (tmp_path / "verified_janedoe.json").exists()
    analysis = json.loads((tmp_path / "analysis_result.json").read_text(encoding="utf-8"))
    assert analysis["platforms_found"] == 1
    assert analysis["sources"]["verification"]["status"] == "ok"
    capsys.readouterr()


def test_baseline_that_is_the_output_directory_is_rejected(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    # Stubbed only so a regression fails offline and fast instead of running a
    # real Sherlock scan before it notices the guard is gone.
    _patch_emailrep(monkeypatch)
    _patch_sherlock(monkeypatch)
    monkeypatch.chdir(tmp_path)

    exit_code = cli.run_pipeline(
        name="Jane Doe",
        username="janedoe",
        email="janedoe@example.com",
        output_dir="run",
        baseline_dir=str(tmp_path / "run"),
    )

    assert exit_code == cli.EXIT_USAGE
    assert "--compare-baseline" in capsys.readouterr().err
    # Rejected before anything is created: no directory, no analysis, no diff.
    assert not (tmp_path / "run").exists()


def test_output_path_that_is_a_file_is_reported_before_the_baseline(
    tmp_path: Path, capsys
) -> None:
    marker = tmp_path / "not-a-directory"
    marker.write_text("x", encoding="utf-8")

    exit_code = cli.run_pipeline(
        name="Jane Doe",
        username="janedoe",
        email="janedoe@example.com",
        output_dir=str(marker),
        baseline_dir=str(marker),
    )

    err = capsys.readouterr().err
    assert exit_code == cli.EXIT_FAILED
    assert "not a directory" in err
    assert "--compare-baseline" not in err


def test_history_dir_equal_to_the_output_directory_is_rejected(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    _patch_emailrep(monkeypatch)
    _patch_sherlock(monkeypatch)
    monkeypatch.chdir(tmp_path)

    exit_code = cli.run_pipeline(
        name="Jane Doe",
        username="janedoe",
        email="janedoe@example.com",
        output_dir="run",
        history_dir=str(tmp_path / "run"),
    )

    assert exit_code == cli.EXIT_USAGE
    assert "--history-dir" in capsys.readouterr().err
    assert not (tmp_path / "run").exists()


def test_cli_forwards_the_history_flag(tmp_path: Path, monkeypatch, capsys) -> None:
    _patch_emailrep(monkeypatch)
    _patch_sherlock(monkeypatch)
    root = tmp_path / "reports"
    run_dir = root / "2026-12-05"

    exit_code = cli.main(
        [
            "--name",
            "Jane Doe",
            "--username",
            "janedoe",
            "--email",
            "janedoe@example.com",
            "--output-dir",
            str(run_dir),
            "--history-dir",
            str(root),
        ]
    )

    assert exit_code == cli.EXIT_OK
    assert (run_dir / "history.json").exists()
    capsys.readouterr()


def test_history_dir_records_runs_and_shows_the_trend(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    _patch_emailrep(monkeypatch)
    _patch_sherlock(monkeypatch)
    root = tmp_path / "reports"
    first = root / "2026-12-05"
    second = root / "2026-12-12"

    for run_dir in (first, second):
        assert (
            cli.run_pipeline(
                name="Jane Doe",
                username="janedoe",
                email="janedoe@example.com",
                output_dir=str(run_dir),
                history_dir=str(root),
            )
            == cli.EXIT_OK
        )

    history = json.loads((second / "history.json").read_text(encoding="utf-8"))
    assert history["count"] == 2
    assert history["score_delta"] == 0
    html = (second / "report_janedoe.html").read_text(encoding="utf-8")
    assert "Run History (2 runs)" in html
    capsys.readouterr()


def test_history_dir_that_is_a_file_fails_the_run(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    _patch_emailrep(monkeypatch)
    _patch_sherlock(monkeypatch)
    marker = tmp_path / "not-a-directory"
    marker.write_text("x", encoding="utf-8")

    exit_code = cli.run_pipeline(
        name="Jane Doe",
        username="janedoe",
        email="janedoe@example.com",
        output_dir=str(tmp_path / "run"),
        history_dir=str(marker),
    )

    assert exit_code == cli.EXIT_FAILED
    assert "History recording failed" in capsys.readouterr().err


def test_failed_verification_is_reported_as_an_error(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    _patch_emailrep(monkeypatch)
    _patch_sherlock(monkeypatch)
    monkeypatch.setattr(
        cli,
        "verify_profiles",
        lambda **kwargs: {"ok": False, "error": "enriched data missing"},
    )

    exit_code = cli.run_pipeline(
        name="Jane Doe",
        username="janedoe",
        email="janedoe@example.com",
        output_dir=str(tmp_path),
        verify=True,
    )

    assert exit_code == cli.EXIT_OK
    analysis = json.loads((tmp_path / "analysis_result.json").read_text(encoding="utf-8"))
    verification = analysis["sources"]["verification"]
    assert verification["status"] == "error"
    assert verification["detail"] == "enriched data missing"
    assert any("did not run" in warning for warning in analysis["warnings"])
    capsys.readouterr()


def test_unreadable_baseline_fails_the_run(tmp_path: Path, monkeypatch, capsys) -> None:
    _patch_emailrep(monkeypatch)
    _patch_sherlock(monkeypatch)

    exit_code = cli.run_pipeline(
        name="Jane Doe",
        username="janedoe",
        email="janedoe@example.com",
        output_dir=str(tmp_path),
        baseline_dir=str(tmp_path / "absent"),
    )

    assert exit_code == cli.EXIT_FAILED
    assert "Baseline comparison failed" in capsys.readouterr().err


def test_baseline_for_another_subject_is_refused_before_any_write(
    tmp_path: Path, run_offline, capsys
) -> None:
    baseline = tmp_path / "baseline"
    current = tmp_path / "current"
    baseline.mkdir()
    (baseline / "analysis_result.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "username": "johndoe",
                "risk_score": 0,
                "flag": "Low Risk",
                "platforms_found": 0,
                "platforms": [],
            }
        ),
        encoding="utf-8",
    )

    exit_code = run_offline(output_dir=str(current), baseline_dir=str(baseline))

    assert exit_code == cli.EXIT_FAILED
    assert "is a run for username" in capsys.readouterr().err
    assert not current.exists()


def test_baseline_that_is_not_an_analysis_is_refused_before_any_write(
    tmp_path: Path, run_offline, capsys
) -> None:
    baseline = tmp_path / "baseline"
    current = tmp_path / "current"
    baseline.mkdir()
    (baseline / "analysis_result.json").write_text(
        json.dumps({"schema_version": 1}), encoding="utf-8"
    )

    exit_code = run_offline(output_dir=str(current), baseline_dir=str(baseline))

    assert exit_code == cli.EXIT_FAILED
    assert "not a comparable analysis result" in capsys.readouterr().err
    assert not current.exists()


def test_baseline_failure_during_the_comparison_fails_the_run(
    tmp_path: Path, run_offline, monkeypatch, capsys
) -> None:
    baseline = tmp_path / "baseline"
    current = tmp_path / "current"
    baseline.mkdir()
    (baseline / "analysis_result.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "username": "janedoe",
                "risk_score": 0,
                "flag": "Low Risk",
                "platforms_found": 0,
                "platforms": [],
            }
        ),
        encoding="utf-8",
    )

    def fail_comparison(*args: object, **kwargs: object) -> None:
        raise BaselineError("the baseline changed during the scan")

    monkeypatch.setattr(cli, "compare_runs", fail_comparison)

    exit_code = run_offline(output_dir=str(current), baseline_dir=str(baseline))

    assert exit_code == cli.EXIT_FAILED
    err = capsys.readouterr().err
    assert "Baseline comparison failed: the baseline changed during the scan" in err
    assert (current / "analysis_result.json").exists()
    assert not (current / "run_diff.json").exists()


def test_empty_directory_flags_are_rejected(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.chdir(tmp_path)
    for flag in ("--compare-baseline", "--history-dir", "--output-dir"):
        exit_code = cli.main(
            [
                "--name",
                "Jane Doe",
                "--username",
                "janedoe",
                "--email",
                "janedoe@example.com",
                flag,
                "",
            ]
        )

        assert exit_code == cli.EXIT_USAGE
        assert flag in capsys.readouterr().err


def test_empty_output_dir_is_rejected_before_any_write(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    # run_pipeline is the function the console script delegates to, so the guard
    # has to hold there and not only in argument parsing.
    monkeypatch.chdir(tmp_path)

    exit_code = cli.run_pipeline(
        name="Jane Doe", username="janedoe", email="janedoe@example.com", output_dir=""
    )

    assert exit_code == cli.EXIT_USAGE
    assert "--output-dir" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


def test_run_pipeline_rejects_an_invalid_subject_before_any_write(
    tmp_path: Path, capsys
) -> None:
    # Direct callers get the same contract as the console script: no artifacts
    # for a subject that failed validation.
    exit_code = cli.run_pipeline(
        name="Jane Doe",
        username="bad name",
        email="janedoe@example.com",
        output_dir=str(tmp_path / "run"),
    )

    assert exit_code == cli.EXIT_USAGE
    assert "--username" in capsys.readouterr().err
    assert not (tmp_path / "run").exists()


def test_run_pipeline_rejects_an_empty_directory_argument(
    tmp_path: Path, capsys
) -> None:
    # The console script checks these flags; a direct call must do the same
    # rather than silently skipping the stage.
    for flag, argument in (
        ("--compare-baseline", {"baseline_dir": ""}),
        ("--history-dir", {"history_dir": ""}),
    ):
        exit_code = cli.run_pipeline(
            name="Jane Doe",
            username="janedoe",
            email="janedoe@example.com",
            output_dir=str(tmp_path / "run"),
            **argument,
        )

        assert exit_code == cli.EXIT_USAGE
        assert flag in capsys.readouterr().err
        assert not (tmp_path / "run").exists()


def test_a_failed_analysis_write_is_reported_not_raised(
    tmp_path: Path, run_offline, monkeypatch, capsys
) -> None:
    import modules.analyze_risk as analyze_module

    monkeypatch.setattr(analyze_module, "write_json_atomic", _raise_no_space)

    exit_code = run_offline(output_dir=str(tmp_path))

    assert exit_code == cli.EXIT_FAILED
    err = capsys.readouterr().err
    assert "Risk analysis failed" in err
    assert "no space left on device" in err


def test_a_failed_report_write_is_reported_not_raised(
    tmp_path: Path, run_offline, monkeypatch, capsys
) -> None:
    import modules.report as report_module

    monkeypatch.setattr(report_module, "write_text_atomic", _raise_no_space)

    exit_code = run_offline(output_dir=str(tmp_path))

    assert exit_code == cli.EXIT_FAILED
    err = capsys.readouterr().err
    assert "Report generation failed" in err
    assert "no space left on device" in err


def test_verification_that_cannot_be_saved_keeps_the_run_going(
    tmp_path: Path, run_offline, monkeypatch, capsys
) -> None:
    monkeypatch.setattr(cli, "verify_profiles", _raise_no_space)

    exit_code = run_offline(output_dir=str(tmp_path), verify=True)

    assert exit_code == cli.EXIT_OK
    analysis = json.loads((tmp_path / "analysis_result.json").read_text(encoding="utf-8"))
    verification = analysis["sources"]["verification"]
    assert verification["status"] == "error"
    assert "could not save the verification" in verification["detail"]
    assert any("did not run" in warning for warning in analysis["warnings"])
    assert "Verification could not be saved" in capsys.readouterr().err


def test_main_loads_dotenv_before_anything_else(monkeypatch, capsys) -> None:
    called: list[bool] = []
    monkeypatch.setattr(cli, "load_dotenv", lambda: called.append(True))

    exit_code = cli.main(["--name", "N", "--username", "u", "--email", "not-an-email"])

    assert exit_code == cli.EXIT_USAGE
    assert called == [True]
    capsys.readouterr()


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(ROOT / "run_pipeline.py"), *args],
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_cli_rejects_invalid_username(tmp_path: Path) -> None:
    proc = _run_cli(
        "--name", "N", "--username", "bad name", "--email", "e@example.com",
        "--output-dir", str(tmp_path),
    )

    assert proc.returncode == 2
    assert "--username" in proc.stderr


def test_cli_rejects_invalid_email(tmp_path: Path) -> None:
    proc = _run_cli(
        "--name", "N", "--username", "janedoe", "--email", "nope",
        "--output-dir", str(tmp_path),
    )

    assert proc.returncode == 2
    assert "--email" in proc.stderr


def test_cli_reports_unusable_output_directory(tmp_path: Path) -> None:
    marker = tmp_path / "not-a-directory"
    marker.write_text("x", encoding="utf-8")

    proc = _run_cli(
        "--name", "N", "--username", "janedoe", "--email", "e@example.com",
        "--output-dir", str(marker),
    )

    assert proc.returncode == 1
    assert "Cannot use output directory" in proc.stderr


def test_empty_name_is_rejected_before_any_write(tmp_path: Path, capsys) -> None:
    exit_code = cli.run_pipeline(
        name="   ",
        username="janedoe",
        email="janedoe@example.com",
        output_dir=str(tmp_path / "run"),
    )

    assert exit_code == cli.EXIT_USAGE
    assert "--name must not be empty" in capsys.readouterr().err
    assert not (tmp_path / "run").exists()


def test_name_that_is_too_long_is_rejected(tmp_path: Path, capsys) -> None:
    exit_code = cli.run_pipeline(
        name="N" * 201,
        username="janedoe",
        email="janedoe@example.com",
        output_dir=str(tmp_path / "run"),
    )

    assert exit_code == cli.EXIT_USAGE
    assert "200 characters or fewer" in capsys.readouterr().err
    assert not (tmp_path / "run").exists()


def test_output_directory_that_cannot_be_created_is_reported(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    def deny_mkdir(*args: object, **kwargs: object) -> None:
        raise PermissionError("denied")

    monkeypatch.setattr(Path, "mkdir", deny_mkdir)

    exit_code = cli.run_pipeline(
        name="Jane Doe",
        username="janedoe",
        email="janedoe@example.com",
        output_dir=str(tmp_path / "run"),
    )

    assert exit_code == cli.EXIT_FAILED
    assert "Cannot use output directory" in capsys.readouterr().err


def test_enumeration_failure_stops_the_run(
    tmp_path: Path, run_offline, monkeypatch, capsys
) -> None:
    def fail(**kwargs: object) -> None:
        raise OSError("permission denied")

    monkeypatch.setattr(cli, "enumerate_identity", fail)

    exit_code = run_offline(output_dir=str(tmp_path))

    assert exit_code == cli.EXIT_FAILED
    assert "Identity enumeration failed: permission denied" in capsys.readouterr().err
    assert not (tmp_path / "analysis_result.json").exists()


def test_enrichment_failure_stops_the_run(
    tmp_path: Path, run_offline, monkeypatch, capsys
) -> None:
    def fail(**kwargs: object) -> None:
        raise OSError("sherlock crashed")

    monkeypatch.setattr(cli, "enrich_social", fail)

    exit_code = run_offline(output_dir=str(tmp_path))

    assert exit_code == cli.EXIT_FAILED
    assert "Social enrichment failed: sherlock crashed" in capsys.readouterr().err


def test_report_that_could_not_be_generated_fails_the_run(
    tmp_path: Path, run_offline, monkeypatch, capsys
) -> None:
    monkeypatch.setattr(cli, "generate_report", lambda **kwargs: None)

    exit_code = run_offline(output_dir=str(tmp_path))

    assert exit_code == cli.EXIT_FAILED
    assert "Report generation failed" in capsys.readouterr().err
    assert (tmp_path / "analysis_result.json").exists()
