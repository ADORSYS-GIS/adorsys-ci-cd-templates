# SAST Scans

Static Application Security Testing (SAST) reusable workflows / templates that scan
first-party code and publish results as **SARIF 2.1.0** artifacts. Both platforms are
covered; each scanner is **opt-in**, so existing pipelines are unaffected.

## GitLab

Include the SAST templates, then extend the alias for each language you scan:

```yaml
include:
  - project: "${ADORSYS_CI_TEMPLATES_PROJECT}"
    ref: "${ADORSYS_CI_TEMPLATES_REF}"
    file:
      - "ci/gitlab/jobs/security/sast-semgrep.yml"
      - "ci/gitlab/jobs/security/sast-bandit.yml"
      - "ci/gitlab/jobs/security/sast-gosec.yml"
      - "ci/gitlab/jobs/security/sast-shellcheck.yml"
      - "ci/gitlab/jobs/security/sast-psscriptanalyzer.yml"
      - "ci/gitlab/jobs/security/sast-checkov.yml"
      - "ci/gitlab/jobs/security/sast-eslint.yml"
```

| Language / technology                                           | Alias to extend          |
| --------------------------------------------------------------- | ------------------------ |
| Java, JavaScript/TypeScript, Rust (and other Semgrep languages) | `.sast-semgrep`          |
| JavaScript/TypeScript (ESLint `eslint-plugin-security`)         | `.sast-eslint`           |
| Python                                                          | `.sast-bandit`           |
| Go                                                              | `.sast-gosec`            |
| Shell (`*.sh`, `*.bash`, `*.zsh`)                               | `.sast-shellcheck`       |
| PowerShell (`*.ps1`, `*.psm1`, `*.psd1`)                        | `.sast-psscriptanalyzer` |
| Terraform / Helm (IaC)                                          | `.sast-checkov`          |

Example:

```yaml
SAST (Python):
  extends: .sast-bandit

SAST (Go):
  extends: .sast-gosec
```

Each job runs in the `Security` stage and produces a SARIF artifact.

### Findings surfaced in GitLab + severity gate (Semgrep, ShellCheck, Checkov, ESLint)

The `.sast-semgrep`, `.sast-shellcheck`, `.sast-checkov`, and `.sast-eslint` jobs do
three extra things beyond emitting SARIF:

1. **Surface findings in GitLab.** Each converts its SARIF into a GitLab SAST
   report (`gl-sast-report.json`, via the shared `scripts/sast/sarif-to-gitlab.py`)
   and publishes it as `artifacts: reports: sast:`, so findings appear in the
   merge request Security widget and the project Vulnerability Report — not only
   inside the HTML/SARIF artifacts.
2. **Gate on severity.** The converter exits non-zero when any finding reaches a
   severity listed in `SAST_FAIL_SEVERITIES` (default `CRITICAL,HIGH`). Because
   these jobs are no longer `allow_failure: true`, that fails the pipeline. Set
   `SAST_FAIL_SEVERITIES: ""` on a job to make it report-only. Severity is taken
   from the SARIF `security-severity` (CVSS) when present, otherwise mapped from
   the SARIF level (`error`→High, `warning`→Medium, `note`→Low).
3. **Guard against silent no-ops.** A scanner that errors out (bad config, an
   unreachable rule registry, a crash) now fails the job instead of passing green
   with an empty result: the scanner's fatal exit codes are checked, and a
   missing/invalid SARIF makes the converter exit non-zero.

The HTML and GitLab converters honor active SARIF suppressions. Results with
an accepted suppression, or an omitted suppression status such as Semgrep's
`nosemgrep` output, are excluded from displayed findings and severity counts.
Rejected and under-review suppressions remain reportable and gated. Raw SARIF
artifacts retain suppression metadata for audit. Run the converter regression
tests with `python3 scripts/sast/test-sarif-reports.py -v`.

Each of these jobs ships the **same execution policy as every other security
scanner** (OWASP, Trivy, CycloneDX, Gitleaks): it **hard-fails** on protected
pushes and merge requests targeting a protected branch (and on `security-scan`
schedules), and **soft-fails** (`allow_failure: true`) on non-protected pushes and
merge requests — release/rollback runs and the duplicate push-with-open-MR
pipeline are skipped. This is built into the templates, so a consumer gets it
without overriding `rules`; projects may still override `rules:` with
`!reference [.pipeline-security-all, rules]` to stay aligned with their other
security jobs.

> Rollout note: enabling the gate on a repository with pre-existing HIGH/CRITICAL
> findings will block merge requests until they are triaged. To phase it in, start
> with `SAST_FAIL_SEVERITIES: "CRITICAL"` (or `""` for report-only) and tighten
> once a clean baseline is reached.

> ESLint note: `.sast-eslint` runs `eslint-plugin-security` over TS/JS in an
> isolated tool install (it never touches the project's own dependencies). Those
> rules are heuristic, so they are set to `warn` (→ Medium) and therefore
> **surface but do not block** under the default `CRITICAL,HIGH` gate. Add `MEDIUM`
> to `SAST_FAIL_SEVERITIES` to enforce them. It covers the security‑relevant TS/JS
> behind Angular templates; dedicated HTML template linting needs `angular-eslint`
> and is out of scope here.

## GitHub

Add a caller workflow in `.github/workflows/sast.yml`. Pin `@main` to a release tag or
commit SHA when available.

```yaml
name: SAST

on:
  pull_request:
    branches: [develop, main]
  push:
    branches: [develop, main]

jobs:
  python:
    uses: ADORSYS-GIS/adorsys-ci-cd-templates/.github/workflows/sast-python.yml@main
    with:
      runner: ubuntu-latest
      working-directory: "."
      python-version: "3.12"
```

All GitHub SAST workflows accept `runner` and `working-directory` (repo-relative path).

| Workflow                         | Scanner                  | Additional required inputs |
| -------------------------------- | ------------------------ | -------------------------- |
| `sast-semgrep.yml`               | Semgrep (auto-detect)    | none                       |
| `sast-python.yml`                | Bandit                   | `python-version`           |
| `sast-go.yml`                    | Gosec                    | `go-version`               |
| `sast-java.yml`                  | Semgrep (Java)           | none                       |
| `sast-javascript-typescript.yml` | Semgrep (JS/TS)          | none                       |
| `sast-rust.yml`                  | Clippy + Semgrep         | `rust-version`             |
| `sast-shell.yml`                 | ShellCheck               | none                       |
| `sast-powershell.yml`            | PSScriptAnalyzer         | none                       |
| `sast-iac.yml`                   | Checkov (Terraform/Helm) | none                       |
| `secret-scan.yml`                | Gitleaks                 | none                       |

### Secret scanning (Gitleaks)

The `secret-scan.yml` reusable workflow runs Gitleaks on `push` and `pull_request`, uploads
a SARIF report as a `gitleaks-report` artifact, and gates on the same protected-branch
policy as the other security workflows (hard-fail on protected branches, advisory on feature
branches). GitLab consumers can use the `.gitleaks` job for the same current-state scan.

By default the workflow scans the full git history (`history: true`, `--log-opts=--all`).
Set `history: false` to scan only the current working tree (`--no-git`), which does not
fail on secrets that were removed from history.

```yaml
jobs:
  secret-scan:
    uses: ADORSYS-GIS/adorsys-ci-cd-templates/.github/workflows/secret-scan.yml@main
    with:
      runner: ubuntu-latest
      working-directory: "."
      history: false
    secrets:
      NOTIFY_WEBHOOK_URL: ${{ secrets.NOTIFY_WEBHOOK_URL }}
```

For a CI gate that never blocks on historical secrets, run this job with `history: false`,
and schedule a separate full-history scan (`history: true`) that is advisory only. Add the
scheduled job to a caller workflow with a `schedule` trigger and `continue-on-error: true`
so it reports historical findings without failing builds.

The optional `NOTIFY_WEBHOOK_URL` secret posts a notification (Slack-compatible JSON)
whenever Gitleaks reports a finding; omit it to skip notifications. Point it at any channel
your team uses for security alerts (e.g. a Slack webhook or an alerting/log-collection
endpoint).

If no notification is configured, results are still fully available: the `gitleaks-report`
SARIF artifact and the Gitleaks step log (values redacted) capture every finding, and the
scan check fails on protected branches when secrets are present. Unlike the `sast-*`
workflows, `secret-scan.yml` does not use reviewdog: history-based findings often reference
files that no longer exist, so results are exposed via the SARIF artifact and the Gitleaks
step log instead of inline check annotations.

Each GitHub SAST workflow pipes its SARIF results through
[`reviewdog`](https://github.com/reviewdog/reviewdog) (`-f=sarif`, `-filter-mode=file`),
so findings in any file the PR touches appear as **check annotations** on the PR (or on
the commit for pushes to protected branches). This includes pre-existing findings in a
modified file, so they are surfaced (and can gate) the moment the file is touched rather
than only when the exact line changes. This avoids the GitHub Advanced Security /
code-scanning upload requirement (`github/codeql-action/upload-sarif` is **not** used, so
no paid GHAS entitlement is needed on private repos). The workflows request
`checks: write` permission for this. GitLab jobs publish the SARIF file as a build
artifact.

## Gating

Most GitHub security scans run with `continue-on-error` on feature branches, and GitLab
jobs use `allow_failure` on non-protected branches, so they do not block pull
requests/merge requests. They fail on protected branches (`develop`, `main`, `master`).
The GitHub Checkov workflow (`sast-iac.yml`) does not use `continue-on-error`, so a
Checkov scan failure fails the job on every branch.

On GitHub, reviewdog also enforces **severity gating**: on protected branches it runs
with `-fail-level=error`, so the CI check fails if the scanner reports a High/Critical
finding (SARIF severity `error`) in a file the PR touches, including pre-existing
findings that surface when the file is modified; on feature branches it runs with
`-fail-level=none` (advisory annotations only). A scanner crash is still reported as a
step failure regardless of findings.

The GitHub Semgrep and Checkov workflows (`sast-semgrep.yml` and `sast-iac.yml`) also
enforce that threshold on `release/**` branches and on pull requests targeting them.
The Java, JavaScript/TypeScript, and Rust SAST workflows call `sast-semgrep.yml`, so
their Semgrep scans follow that workflow. The Rust workflow's Clippy job, the Go,
Python, ShellCheck, and PowerShell SAST workflows, and the `security-*` workflows still
treat only `develop`, `main`, and `master` as protected.

Semgrep and Checkov require `jq` on the runner to validate their SARIF reports. They
fail on every branch when the scanner does not produce a usable SARIF report, and when
reviewdog cannot publish the results. Both use reviewdog v0.21.3 and call it directly,
so a publishing failure that remains after reviewdog's built-in retry fails the job.
The Go, Python, ShellCheck, and PowerShell SAST workflows still use reviewdog v0.21.2
and treat a reviewdog publishing failure as advisory after retries.

## Optional deeper analysis

The reusable workflows favour scanners that run without per-project configuration. For
deeper analysis the following can be added at the project level:

- **Java (SpotBugs + FindSecBugs):** add `com.github.spotbugs:spotbugs-maven-plugin:4.10.4.1`
  with the `com.h3xstream.findsecbugs:findsecbugs-plugin:1.14.0` dependency and
  `sarifOutput=true`; run after `mvn compile`.
- **JavaScript/TypeScript (ESLint):** run `npx eslint . --format
@microsoft/eslint-formatter-sarif --output-file eslint-results.sarif` with
  `eslint-plugin-security`.
