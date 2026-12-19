# pipeline-doctor-demo

A deliberately tiny repository whose pipeline **fails on purpose**, used to
demonstrate [Pipeline Doctor](../pipeline-doctor) end to end: a real CI failure
becomes a real Jira issue, a repeat failure becomes a comment, and a recovery is
recorded without touching Jira.

## What is in here

| Path | Purpose |
|---|---|
| `src/calculator.js` | Trivial application code |
| `test/calculator.test.js` | Two passing tests and **one intentional failure** |
| `scripts/report-ci.mjs` | The reporter that signs and sends the failure |
| `lib/redact.js`, `lib/fingerprint.js` | Vendored from the Forge app so CI needs no second checkout |
| `.github/workflows/ci.yml` | Runs the tests, then always reports the result |

The intentional failure also prints an AWS-style key, a bearer token and an
email address, so the Jira issue visibly proves redaction.

## Run it locally (no GitHub needed)

```powershell
cd ci-demo
npm test *> ci.log

$env:PD_WEB_TRIGGER_URL = "<your web trigger URL>"
$env:PD_SECRET          = "<your shared secret>"
$env:PD_LOG_FILE        = "ci.log"
$env:PD_STATUS          = "failed"
$env:PD_REPO            = "acme/calculator"
$env:PD_PIPELINE        = "unit-tests"
$env:PD_BRANCH          = "main"
$env:PD_COMMIT          = "abc1234"

node scripts/report-ci.mjs
```

Expected: a new issue in the Jira project, with `[REDACTED]` where the key and
token were. Run the same command again — the second report becomes a comment on
the same issue instead of a new one.

## Run it on GitHub Actions

From the `ci-demo` root in PowerShell, commit the setup notes and create a new
**public** GitHub repository. The existing local `main` branch already contains
the demo's initial commit:

```powershell
git add .gitignore README.md
git commit -m "Document public demo setup"
gh repo create pipeline-doctor-demo --public --source . --remote origin
git push -u origin main
```

Then set these two repository-level Actions values. The first is a public URL,
so it is a variable; the HMAC signing key is a secret:

| GitHub setting | Name | Value |
|---|---|---|
| Actions variable | `PIPELINE_DOCTOR_WEB_TRIGGER_URL` | The URL shown in Pipeline Doctor's Setup tab on the target Jira site |
| Actions secret | `PIPELINE_DOCTOR_SECRET` | The same shared secret saved in that site's Setup tab |

With GitHub CLI authenticated (`gh auth login`), enter each value at its
interactive prompt:

```powershell
gh variable set PIPELINE_DOCTOR_WEB_TRIGGER_URL --repo <OWNER>/pipeline-doctor-demo
gh secret set PIPELINE_DOCTOR_SECRET --repo <OWNER>/pipeline-doctor-demo
```

The first push runs the intentionally failing tests and reports the failure;
the Actions run page links back to the Jira issue. Re-running the same failing
pipeline adds a comment to that issue instead of creating another one.

## Demonstrate a recovery

Change the last assertion in `test/calculator.test.js` from `17.01` to `16.99`,
push, and the build passes. Pipeline Doctor records the pass (so the agent can
call the failure flaky or recovered) and does **not** create or comment on any
issue.

## Why the vendored files

CI runs in a different repository from the Forge app, so it cannot import
`../pipeline-doctor/src/lib/...`. The two modules are copied unchanged apart from
the import paths. If you change redaction rules in the app, copy them here again.
