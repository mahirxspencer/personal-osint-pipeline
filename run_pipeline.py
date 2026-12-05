"""CLI entry point for the Personal OSINT Pipeline.

Use only for authorized security assessments, education, and personal exposure reviews.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

from dotenv import load_dotenv

from modules.analyze_risk import analyze
from modules.compare_runs import BaselineError, compare_runs, load_baseline
from modules.enrich_social import enrich_social
from modules.enumerate_identity import enumerate_identity
from modules.history import HistoryError, record_history
from modules.report import generate_report
from modules.verify_profiles import verify_profiles

USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+@-]{0,63}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2


def validate_inputs(name: str, username: str, email: str) -> list[str]:
    """Return human-readable problems with the requested subject."""
    errors: list[str] = []
    if not name.strip():
        errors.append("--name must not be empty")
    elif len(name) > 200:
        errors.append("--name must be 200 characters or fewer")
    if not USERNAME_RE.match(username):
        errors.append(
            "--username may only contain letters, digits and . _ + @ - (1-64 characters)"
        )
    if not EMAIL_RE.match(email):
        errors.append("--email does not look like an email address")
    return errors


def _same_directory(first: Path, second: Path) -> bool:
    """True when both paths name the same filesystem object, existing or not."""
    try:
        return os.path.samefile(first, second)
    except OSError:
        return first.resolve() == second.resolve()


def run_pipeline(
    name: str,
    username: str,
    email: str,
    output_dir: str | Path = "output",
    use_breach_api: bool = False,
    baseline_dir: str | None = None,
    history_dir: str | None = None,
    verify: bool = False,
) -> int:
    """Run all four stages and return a process exit code."""
    problems = validate_inputs(name, username, email)
    if problems:
        # Checked before anything is written, so a direct call has the same
        # contract as the console script.
        for problem in problems:
            print(f"[!] {problem}", file=sys.stderr)
        return EXIT_USAGE

    output_path = Path(output_dir)
    if not str(output_dir).strip():
        # Path("") is ".", so an empty value would write the whole run into the
        # current directory.
        print("[!] --output-dir needs a directory path", file=sys.stderr)
        return EXIT_USAGE

    if output_path.exists() and not output_path.is_dir():
        # Named here rather than by the mkdir below, so a path that is a file is
        # blamed on --output-dir and not on --compare-baseline.
        print(
            f"[!] Cannot use output directory {output_path}: not a directory",
            file=sys.stderr,
        )
        return EXIT_FAILED

    if baseline_dir and _same_directory(Path(baseline_dir), output_path):
        print(
            "[!] --compare-baseline must point at an earlier run, not at "
            "--output-dir: the analysis is written before the comparison, so "
            "the run would be compared with itself.",
            file=sys.stderr,
        )
        return EXIT_USAGE

    if history_dir and _same_directory(Path(history_dir), output_path):
        print(
            "[!] --history-dir must point at the folder that holds the runs, not "
            "at --output-dir: it would only ever see this run.",
            file=sys.stderr,
        )
        return EXIT_USAGE

    if baseline_dir:
        try:
            # Read before the scan so a wrong baseline costs no Sherlock run and
            # leaves the output directory untouched.
            load_baseline(baseline_dir, username)
        except BaselineError as exc:
            print(f"[!] Baseline comparison failed: {exc}", file=sys.stderr)
            return EXIT_FAILED

    try:
        output_path.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print(f"[!] Cannot use output directory {output_path}: {exc}", file=sys.stderr)
        return EXIT_FAILED

    print("\n[1/4] Enumerating identity")
    try:
        enumerate_identity(
            name=name, username=username, email=email, output_dir=output_path
        )
    except OSError as exc:
        print(f"[!] Identity enumeration failed: {exc}", file=sys.stderr)
        return EXIT_FAILED

    print("\n[2/4] Enriching social profiles")
    try:
        enrich_social(username=username, output_dir=output_path)
    except OSError as exc:
        print(f"[!] Social enrichment failed: {exc}", file=sys.stderr)
        return EXIT_FAILED

    verification_error: str | None = None
    if verify:
        print("\n[+] Verifying claimed profiles")
        try:
            verification = verify_profiles(username=username, output_dir=output_path)
        except OSError as exc:
            # Verification is optional: a directory that cannot hold the result
            # should still leave a report that says claims were not re-checked.
            verification_error = f"could not save the verification: {exc}"
            print(f"[!] Verification could not be saved: {exc}", file=sys.stderr)
        else:
            if not verification.get("ok"):
                verification_error = str(
                    verification.get("error") or "verification did not run"
                )
        if verification_error:
            print(
                "[!] Continuing without verification; claims keep their "
                "Sherlock status.",
                file=sys.stderr,
            )

    print("\n[3/4] Analyzing risk")
    try:
        analysis = analyze(
            output_dir=output_path,
            use_breach_api=use_breach_api,
            verification_error=verification_error,
        )
    except OSError as exc:
        print(f"[!] Risk analysis failed: {exc}", file=sys.stderr)
        return EXIT_FAILED
    if analysis is None:
        print(
            "[!] Risk analysis failed; no report was generated.",
            file=sys.stderr,
        )
        return EXIT_FAILED

    if baseline_dir:
        print("\n[+] Comparing with baseline run")
        try:
            compare_runs(baseline_dir, output_path)
        except (BaselineError, OSError, ValueError) as exc:
            print(f"[!] Baseline comparison failed: {exc}", file=sys.stderr)
            return EXIT_FAILED

    if history_dir:
        print("\n[+] Recording run history")
        try:
            record_history(history_dir, output_path)
        except (HistoryError, OSError, ValueError) as exc:
            print(f"[!] History recording failed: {exc}", file=sys.stderr)
            return EXIT_FAILED

    print("\n[4/4] Generating report")
    try:
        report = generate_report(output_dir=output_path)
    except OSError as exc:
        print(f"[!] Report generation failed: {exc}", file=sys.stderr)
        return EXIT_FAILED
    if report is None:
        print("[!] Report generation failed.", file=sys.stderr)
        return EXIT_FAILED
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    load_dotenv()

    parser = argparse.ArgumentParser(description="Run the Personal OSINT Pipeline")
    parser.add_argument(
        "--name", required=True, help="Full name of the authorized subject"
    )
    parser.add_argument("--username", required=True, help="Username to scan")
    parser.add_argument("--email", required=True, help="Email address to check")
    parser.add_argument(
        "--output-dir",
        default="output",
        help="Directory for generated JSON/HTML/PDF files",
    )
    parser.add_argument(
        "--use-breach-api",
        action="store_true",
        help="Enable optional BreachDirectory check. Requires RAPIDAPI_KEY in the environment.",
    )

    parser.add_argument(
        "--compare-baseline",
        metavar="DIR",
        default=None,
        help=(
            "Compare this run with an earlier output directory. Writes "
            "run_diff.json and adds a comparison section to the report."
        ),
    )

    parser.add_argument(
        "--verify",
        action="store_true",
        help=(
            "Re-fetch each claimed profile and require the username in the page "
            "before it counts towards the score."
        ),
    )

    parser.add_argument(
        "--history-dir",
        metavar="DIR",
        default=None,
        help=(
            "Record every run of this subject found under DIR (the directory "
            "itself and its immediate subdirectories) in history.json and show "
            "the series in the report."
        ),
    )

    args = parser.parse_args(argv)
    for flag, value in (
        ("--compare-baseline", args.compare_baseline),
        ("--history-dir", args.history_dir),
    ):
        if value is not None and not value.strip():
            print(f"[!] {flag} needs a directory path", file=sys.stderr)
            return EXIT_USAGE

    return run_pipeline(
        name=args.name,
        username=args.username,
        email=args.email,
        output_dir=args.output_dir,
        use_breach_api=args.use_breach_api,
        baseline_dir=args.compare_baseline,
        verify=args.verify,
        history_dir=args.history_dir,
    )


if __name__ == "__main__":
    sys.exit(main())
