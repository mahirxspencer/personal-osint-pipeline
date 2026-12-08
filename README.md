# Personal OSINT Automation Pipeline

A modular Python OSINT pipeline for **authorized** personal exposure reviews, security education, and research. It combines email reputation checks, public username discovery, simple exposure scoring, and HTML/PDF report generation.

## Ethical and legal usage

Use this only when you have authorization, such as reviewing your own public footprint or helping someone who gave permission.

Do not use this for stalking, harassment, doxxing, unauthorized surveillance, or collecting private data. Follow the laws, terms of service, and rate limits for every service you use.

## Features

- Email reputation check through EmailRep
- Username discovery through Sherlock
- Optional breach summary check through BreachDirectory/RapidAPI
- Standalone Hunter.io and Veriphone helper modules, plus an optional SocialScan extra
- Risk scoring based on username reuse, suspicious email reputation, and breach summary
- HTML report generation with optional PDF export
- Docker support

## Project structure

```text
personal-osint-pipeline/
├── modules/
│   ├── analyze_risk.py
│   ├── check_breaches.py
│   ├── email_finder.py
│   ├── enrich_social.py
│   ├── enumerate_identity.py
│   ├── veriphone.py
│   ├── report.py
│   ├── socialscan_lookup.py
│   ├── util.py
│   ├── compare_runs.py
│   ├── history.py
│   ├── verify_profiles.py
│   └── templates/report_template.html
├── pyproject.toml
├── requirements-dev.txt
├── run_pipeline.py
├── requirements.txt
├── Dockerfile
├── .env.example
└── .gitignore
```

## Setup

```bash
python -m venv .venv
source .venv/bin/activate  # macOS/Linux
# .venv\Scripts\activate   # Windows PowerShell
pip install -r requirements.txt
```

Sherlock must also be installed and available on your PATH for username discovery.
Version 0.16 or newer is required, because results are read from Sherlock's CSV output:

```bash
pipx install "sherlock-project>=0.16"
```

## Environment variables

Copy `.env.example` to `.env` and fill in only the keys you need. Never commit real keys.

```bash
EMAILREP_API_KEY=your_emailrep_key_here      # required for email reputation
RAPIDAPI_KEY=your_rapidapi_key_here          # only with --use-breach-api
VERIPHONE_API_KEY=your_veriphone_key_here    # standalone phone helper
HUNTER_API_KEY=your_hunter_key_here          # optional email finder module
```

The Veriphone, Hunter and SocialScan helpers are standalone: `run_pipeline.py`
never calls them, so they are not affected by a missing key. SocialScan also needs
its optional extra, `pip install "personal-osint-pipeline[socialscan]"`.

`.env` is loaded automatically when the CLI starts. When a key is missing the
run still completes, but the report marks that source as unavailable and says
the score may understate exposure.

### Install as a command

```bash
pipx install .     # or: python -m pip install .
osint-pipeline --name "Jane Doe" --username janedoe123 --email janedoe@example.com
```

The report template ships inside the package, so the installed command works from
any directory.

## Run the pipeline

```bash
python run_pipeline.py --name "Jane Doe" --username janedoe123 --email janedoe@example.com
```

Optional breach summary check:

```bash
python run_pipeline.py --name "Jane Doe" --username janedoe123 --email janedoe@example.com --use-breach-api
```

Custom output directory:

```bash
python run_pipeline.py --name "Jane Doe" --username janedoe123 --email janedoe@example.com --output-dir reports/janedoe
```

Compare this run with an earlier run of the same subject:

```bash
python run_pipeline.py --name "Jane Doe" --username janedoe123 --email janedoe@example.com --compare-baseline reports/janedoe
```

The comparison writes `run_diff.json` and adds a "Changes Since Baseline" section
to the report: profiles gained or lost, claims that stopped being confirmed, HTTP
status changes, and the movement in the risk score. The saved file records the
baseline's username and timestamp when the baseline has them, and the report
shows them, so a comparison can be audited later.
A baseline that cannot be read, is not a comparable analysis result, or was
written for a different username, is refused before the scan starts with exit
code `1`, so another subject's profiles are never reported as this run's gains
and losses. A baseline dated after this run is refused once the run has a
timestamp, rather than reporting a backwards change. Pointing
`--compare-baseline` at the same directory as `--output-dir` is rejected with
exit code `2`, because the analysis is written before the comparison and the
run would otherwise be compared with itself.
A comparison is shown only for the run that wrote it: re-running into the same
directory without `--compare-baseline` leaves the old `run_diff.json` in place
and out of the report, rather than presenting it as new.

Re-check every claimed profile against the live page:

```bash
python run_pipeline.py --name "Jane Doe" --username janedoe123 --email janedoe@example.com --verify
```

Sherlock only proves its own check passed, which still accepts soft 404s. With
`--verify` each claimed URL is fetched again and only counts when the response is
2xx **and** the page mentions the username. Everything else is reported as
unconfirmed with a reason (`blocked at HTTP 403`, `username not in page`,
`request failed`), so a page that never names the subject cannot raise the score.
JavaScript-rendered profiles can be reported as unconfirmed by this check, so
review those by hand. Verification is opt-in because it makes one extra request
per claimed profile. A verification carries the timestamp of the scan it
checked and is used only for that scan, so a later run without `--verify` keeps
its fresh enrichment, and a failed scan is reported as incomplete instead of
borrowing an older success. If the verification cannot be saved, the run still
finishes and the report records that verification did not run.

## Following one subject over time

Put each run in its own directory inside a per-subject folder, and pass that folder
as the history root:

```bash
python run_pipeline.py --name "Jane Doe" --username janedoe123 --email janedoe@example.com \
    --output-dir reports/janedoe/2026-12-05 --history-dir reports/janedoe
```

Each run writes `history.json` into its own output directory, listing every analysis
found under `--history-dir` (the directory itself and its immediate subdirectories)
for the same username (matched case-insensitively), ordered by `generated_at`, with
the movement between the first and the latest run. The report adds a "Run History" table once there is more than one
run, so a monthly scan shows whether exposure is growing or being cleaned up.
Runs without a `generated_at` (written before the field existed) are listed first
as undated rather than dropped.

`--history-dir` must be a different directory from `--output-dir`; pointing both at
one directory is rejected with exit code `2`, because such a series would only ever
contain the run being written. The folder itself must already exist; the layout above
creates it as the parent of `--output-dir`.

`reports/` is gitignored, because these directories hold personal data.

## Exit codes

| Code | Meaning |
| ---- | ------- |
| `0` | Pipeline completed and a report was written |
| `1` | A stage failed (bad output directory, unreadable or mismatched baseline, missing analysis input, report error) |
| `2` | Invalid arguments (empty name, malformed username or email, empty directory argument, baseline or history equal to the output directory) |

An incomplete assessment (for example Sherlock is not installed) exits `0` but
reports `Incomplete - not assessed` instead of a risk verdict.

## Profile verification

Sherlock marks a platform `Claimed` when its own check passes, but bot protection
and rate limiting often answer with a blocked status (the audit recorded a 419)
while serving no profile page. A match only counts as `verified` when the response
was a 2xx. Anything else stays in the report as an unconfirmed lead, with its HTTP
status and a `Status` column, but it is excluded from the platform count and the
reuse threshold, so a blocked site can no longer inflate the score.

## Development

```bash
pip install -r requirements-dev.txt
ruff check .
mypy
pytest
```

The test suite is hermetic: network calls are mocked and Sherlock is faked, so
it passes offline in CI. `tests/test_report_live_pdf.py` is skipped unless
`wkhtmltopdf` is installed; the deployment CI job installs it, renders one real
PDF, and builds the Docker image so both deployment paths are exercised.

## Docker

Build:

```bash
docker build -t personal-osint-pipeline .
```

Run:

```bash
docker run --rm -v "$PWD/output:/app/output" personal-osint-pipeline --name "Jane Doe" --username janedoe123 --email janedoe@example.com
```

The image does not install wkhtmltopdf, so a container run writes the HTML
report and skips PDF export; extend the image if you need PDF output there.

With optional breach API:

```bash
docker run --rm -e RAPIDAPI_KEY="$RAPIDAPI_KEY" -v "$PWD/output:/app/output" personal-osint-pipeline --name "Jane Doe" --username janedoe123 --email janedoe@example.com --use-breach-api
```

## Output

Generated files are written to `output/` by default:

- `enumeration_result.json`
- `enriched_<username>.json`
- `verified_<username>.json` when `--verify` is used
- `analysis_result.json`
- `run_diff.json` when `--compare-baseline` is used
- `report_<username>.html`
- `report_<username>.pdf` when wkhtmltopdf is installed and working
- `history.json` when `--history-dir` is used

The analysis JSON records `generated_at`, an ISO-8601 UTC timestamp, so repeated
runs of the same subject can be ordered from their own contents.

The report intentionally summarizes breach exposure only. It does not store or display leaked passwords.

## Recommended workflow

1. Run the pipeline on yourself or an explicitly authorized subject.
2. Manually verify each returned profile URL before treating it as a true match.
3. Use the report to identify cleanup actions: reduce username reuse, remove stale profiles, strengthen MFA, and rotate exposed credentials.
4. Keep generated output private and do not commit it to GitHub.

## License

MIT. See [LICENSE](https://github.com/mahirxspencer/personal-osint-pipeline/blob/main/LICENSE).
