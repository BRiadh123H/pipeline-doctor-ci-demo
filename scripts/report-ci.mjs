#!/usr/bin/env node
/**
 * Pipeline Doctor CI reporter.
 *
 * This script runs on your CI runner, not inside Forge. It turns "the build
 * just finished" into one HTTP request to the Pipeline Doctor web trigger.
 *
 * Why a script instead of a raw curl in the pipeline? Three reasons:
 *
 *   1. Logs are dangerous. A CI log can contain tokens, private keys or email
 *      addresses. This script redacts them *before* the data leaves the runner.
 *      The Forge function redacts again, but it should never receive the raw
 *      secret in the first place.
 *   2. Logs are huge. We keep only the tail (the part that contains the error)
 *      and cap it well below the web trigger's 512 KB limit.
 *   3. Reporting must never break the build. Transport errors, a missing
 *      secret or a 401 all print a warning and exit 0 unless you pass --strict.
 *
 * Redaction and truncation are imported from the app itself (src/lib/redact.js)
 * so the runner and the Forge function cannot drift apart.
 *
 * Usage:
 *   node scripts/report-ci.mjs --status failed --repo acme/api --pipeline unit-tests \
 *     --branch main --commit abc123 --log-file ci.log
 *
 * Everything can also come from environment variables (PD_*), and GitHub
 * Actions is detected automatically. Run with --help for the full list.
 */

import { openSync, fstatSync, readSync, closeSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { createHmac } from 'node:crypto';

// The app's own redaction rules. Same module the Forge function uses, so a
// secret that is stripped on the runner is stripped identically in the backend.
//
// This demo repository vendors the module rather than depending on the Forge
// app repository, so CI has no cross-repository checkout.
import {
  redactText,
  truncateLog,
  sanitizeAuthor,
  sanitizeUrl,
} from '../lib/redact.js';

// The same error-line picker the function uses. It lets metadata-only mode keep
// "same error -> same issue" working without sending the log at all.
import { extractErrorExcerpt } from '../lib/fingerprint.js';

/** How much of the log file we read from disk before redacting. */
const MAX_LOG_READ_BYTES = 256 * 1024;

/** Character budget kept after redaction (the server truncates to the same). */
const MAX_LOG_CHARS = 20000;

/** Give up on the web trigger after this long so a hung request cannot stall CI. */
const REQUEST_TIMEOUT_MS = 15000;

/** Jira/web trigger payload fields are short; cap them before sending. */
const MAX_FIELD_LENGTH = 200;

/**
 * Maps CI-specific status words onto the two values the web trigger accepts.
 * Anything else (cancelled, skipped) is deliberately not reported: a cancelled
 * build says nothing about the health of the pipeline.
 */
const STATUS_MAP = {
  success: 'passed',
  succeeded: 'passed',
  passed: 'passed',
  pass: 'passed',
  green: 'passed',
  failure: 'failed',
  failed: 'failed',
  fail: 'failed',
  error: 'failed',
  errored: 'failed',
  timed_out: 'failed',
  cancelled: 'skip',
  canceled: 'skip',
  skipped: 'skip',
  neutral: 'skip',
};

/**
 * Flags that take no value.
 */
const BOOLEAN_FLAGS = new Set([
  'dry-run',
  'strict',
  'skip-success',
  'no-logs',
  'plain-secret',
  'help',
]);

/**
 * CLI flag -> option name. Keeping this explicit means a typo in a flag fails
 * loudly instead of silently producing an empty payload.
 */
const VALUE_FLAGS = {
  status: 'status',
  repo: 'repo',
  pipeline: 'pipeline',
  branch: 'branch',
  commit: 'commit',
  author: 'author',
  'run-url': 'runUrl',
  'log-file': 'logFile',
  'changed-files': 'changedFiles',
  'web-trigger-url': 'webTriggerUrl',
  secret: 'secret',
};

/**
 * Parses `--flag value` and `--flag=value`, plus the boolean flags.
 *
 * @param {string[]} argv - process.argv
 * @returns {{options: object, flags: Set<string>, unknown: string[]}}
 */
function parseArgs(argv) {
  const options = {};
  const flags = new Set();
  const unknown = [];

  for (let index = 2; index < argv.length; index += 1) {
    const token = argv[index];
    if (!token.startsWith('--')) {
      unknown.push(token);
      continue;
    }

    const equals = token.indexOf('=');
    const name = equals === -1 ? token.slice(2) : token.slice(2, equals);

    if (BOOLEAN_FLAGS.has(name)) {
      flags.add(name);
      continue;
    }

    const key = VALUE_FLAGS[name];
    if (!key) {
      unknown.push(token);
      continue;
    }

    const value = equals === -1 ? argv[(index += 1)] : token.slice(equals + 1);
    options[key] = value;
  }

  return { options, flags, unknown };
}

/**
 * Returns the first non-empty string from a list of candidates.
 * Used to implement "CLI beats environment beats CI default" precedence.
 *
 * @param {...unknown} candidates
 * @returns {string}
 */
function firstValue(...candidates) {
  for (const candidate of candidates) {
    if (typeof candidate === 'string' && candidate.trim() !== '') {
      return candidate.trim();
    }
  }
  return '';
}

/**
 * Reads only the last `maxBytes` of a file.
 *
 * CI logs can be hundreds of megabytes; reading the whole thing would waste
 * memory and time for a 20 KB payload.
 *
 * @param {string} filePath
 * @param {number} [maxBytes]
 * @returns {string}
 */
function readLogTail(filePath, maxBytes = MAX_LOG_READ_BYTES) {
  const descriptor = openSync(filePath, 'r');
  try {
    const { size } = fstatSync(descriptor);
    const encoding = detectTextEncoding(descriptor, size);

    // UTF-16 stores each character in two bytes, so the slice must stay on an
    // even boundary or the first character decodes as garbage.
    const unit = encoding === 'utf16le' ? 2 : 1;
    const length = Math.min(size, maxBytes) - (Math.min(size, maxBytes) % unit);
    const start = size - length;

    const buffer = Buffer.alloc(length);
    readSync(descriptor, buffer, 0, length, start);

    let text = buffer.toString(encoding === 'utf16le' ? 'utf16le' : 'utf8');

    // Remove a byte-order mark if it landed inside the slice.
    text = text.replace(/^\uFEFF/, '');

    // PowerShell's `>` writes UTF-16 by default. If the file has no BOM we may
    // have decoded it as UTF-8, which leaves a NUL between every character.
    // Dropping control characters recovers the readable text; newlines and tabs
    // are kept because the error excerpt depends on line structure.
    text = text.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '');

    // If we started mid-line, drop that partial line.
    if (start > 0) {
      const firstNewline = text.indexOf('\n');
      if (firstNewline !== -1) {
        text = text.slice(firstNewline + 1);
      }
    }

    return text;
  } finally {
    closeSync(descriptor);
  }
}

/**
 * Guesses the text encoding of a log file.
 *
 * GitHub Actions produces UTF-8. Windows PowerShell's `>` redirection produces
 * UTF-16LE, sometimes without a byte-order mark. Sending that as UTF-8 makes
 * Jira reject the issue summary with "contains '\u0000' null characters", so
 * the reporter has to notice and decode correctly before anything else runs.
 *
 * @param {number} descriptor - Open file descriptor.
 * @param {number} size - File size in bytes.
 * @returns {'utf8' | 'utf16le'}
 */
function detectTextEncoding(descriptor, size) {
  const probeLength = Math.min(size, 512);
  if (probeLength < 2) {
    return 'utf8';
  }

  const probe = Buffer.alloc(probeLength);
  readSync(descriptor, probe, 0, probeLength, 0);

  // UTF-16LE byte-order mark.
  if (probe[0] === 0xff && probe[1] === 0xfe) {
    return 'utf16le';
  }

  // UTF-8 byte-order mark: definitely not UTF-16.
  if (probeLength >= 3 && probe[0] === 0xef && probe[1] === 0xbb && probe[2] === 0xbf) {
    return 'utf8';
  }

  // UTF-16LE with no BOM: ASCII text has a zero byte in every second position.
  let oddBytes = 0;
  let oddNuls = 0;
  for (let index = 1; index < probeLength; index += 2) {
    oddBytes += 1;
    if (probe[index] === 0x00) {
      oddNuls += 1;
    }
  }

  if (oddBytes >= 8 && oddNuls / oddBytes > 0.9) {
    return 'utf16le';
  }

  return 'utf8';
}

/**
 * Best-effort list of files changed by the current commit.
 *
 * Requires the checkout to have at least two commits of history
 * (`fetch-depth: 2` in GitHub Actions). Failures are ignored: changed files are
 * a nice-to-have, never a reason to lose the report.
 *
 * @returns {string[]}
 */
function changedFilesFromGit() {
  try {
    const output = execFileSync('git', ['diff', '--name-only', 'HEAD^', 'HEAD'], {
      encoding: 'utf8',
      timeout: 5000,
      stdio: ['ignore', 'pipe', 'ignore'],
    });

    return output
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
  } catch {
    return [];
  }
}

/**
 * Trims a short field and removes control characters so it cannot break the
 * payload or inject newlines into a Jira description.
 *
 * @param {unknown} value
 * @param {number} [maxLength]
 * @returns {string}
 */
function cleanField(value, maxLength = MAX_FIELD_LENGTH) {
  if (typeof value !== 'string') {
    return '';
  }

  return value
    .replace(/[\u0000-\u001F\u007F]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLength);
}

/**
 * Builds the request body from CLI args, environment and CI auto-detection.
 *
 * @param {object} input
 * @returns {object}
 */
function buildPayload({ options, sendLogs }) {
  const isGitHub = process.env.GITHUB_ACTIONS === 'true';

  // GitHub exposes these automatically; other CI systems can set the PD_*
  // equivalents. Explicit flags always win.
  const repo = firstValue(
    options.repo,
    process.env.PD_REPO,
    process.env.GITHUB_REPOSITORY,
    process.env.CI_PROJECT_PATH
  );

  const pipeline = firstValue(
    options.pipeline,
    process.env.PD_PIPELINE,
    process.env.GITHUB_WORKFLOW,
    process.env.CI_JOB_NAME,
    process.env.CI_PIPELINE_NAME
  );

  const branch = firstValue(
    options.branch,
    process.env.PD_BRANCH,
    process.env.GITHUB_HEAD_REF,
    process.env.GITHUB_REF_NAME,
    process.env.CI_COMMIT_REF_NAME
  );

  const commit = firstValue(
    options.commit,
    process.env.PD_COMMIT,
    process.env.GITHUB_SHA,
    process.env.CI_COMMIT_SHA
  );

  const author = firstValue(
    options.author,
    process.env.PD_AUTHOR,
    process.env.GITHUB_TRIGGERING_ACTOR,
    process.env.GITHUB_ACTOR,
    process.env.CI_COMMIT_AUTHOR
  );

  const defaultRunUrl = isGitHub
    ? `${process.env.GITHUB_SERVER_URL ?? 'https://github.com'}/${
        process.env.GITHUB_REPOSITORY ?? ''
      }/actions/runs/${process.env.GITHUB_RUN_ID ?? ''}`
    : '';

  const runUrl = firstValue(
    options.runUrl,
    process.env.PD_RUN_URL,
    defaultRunUrl,
    process.env.CI_PIPELINE_URL
  );

  const changedFiles = firstValue(
    options.changedFiles,
    process.env.PD_CHANGED_FILES
  )
    ? firstValue(options.changedFiles, process.env.PD_CHANGED_FILES)
        .split(',')
        .map((file) => cleanField(file))
        .filter(Boolean)
    : changedFilesFromGit();

  // --- Log handling: redact FIRST, then truncate -------------------------
  // Order matters. Truncating first could cut a secret in half so the pattern
  // no longer matches, leaving half a token in the payload.
  const logFile = firstValue(options.logFile, process.env.PD_LOG_FILE);
  const rawLog = logFile ? readLogTail(logFile) : '';

  const secret = firstValue(options.secret, process.env.PD_SECRET);
  const extraSecrets = secret ? [secret] : [];
  const redacted = redactText(rawLog, extraSecrets);

  // Metadata-only mode still needs a dedupe signal. The error lines are picked
  // locally and redacted, then sent as a short summary; the full log is never
  // transmitted. The function fingerprints from this summary, so repeated
  // failures still land on one issue instead of one issue per commit.
  const localExcerpt = extractErrorExcerpt(redacted) || redacted.slice(-400);
  const errorSummary = redactText(localExcerpt, extraSecrets).slice(0, 400);

  const logs = sendLogs ? truncateLog(redacted, 150, MAX_LOG_CHARS) : '';

  return {
    status: firstValue(options.status, process.env.PD_STATUS).toLowerCase(),
    repo: cleanField(repo),
    pipeline: cleanField(pipeline),
    branch: cleanField(branch) || 'unknown',
    commit: cleanField(commit, 64),
    author: sanitizeAuthor(author),
    runUrl: sanitizeUrl(runUrl),
    changedFiles: [...new Set(changedFiles)].slice(0, 50),
    logs,
    errorSummary,
  };
}

/**
 * Human-readable summary of an accepted payload, for --dry-run.
 * The log itself is only previewed; printing 20 KB into a CI console is noise.
 *
 * @param {object} payload
 * @returns {string}
 */
function describePayload(payload) {
  const preview = payload.logs
    ? payload.logs.split(/\r?\n/).slice(0, 8).join('\n')
    : payload.errorSummary || '(no log content)';

  return [
    `  status:       ${payload.status}`,
    `  repo:         ${payload.repo}`,
    `  pipeline:     ${payload.pipeline}`,
    `  branch:       ${payload.branch}`,
    `  commit:       ${payload.commit || '(none)'}`,
    `  author:       ${payload.author}`,
    `  run URL:      ${payload.runUrl || '(none)'}`,
    `  changed:      ${payload.changedFiles.length} file(s)`,
    `  log sent:     ${payload.logs.length} chars${payload.logs.length === 0 ? ' (metadata-only mode)' : ''}`,
    `  error summary: ${payload.errorSummary.length} chars`,
    '  preview:',
    preview
      .split('\n')
      .map((line) => `    ${line}`)
      .join('\n'),
  ].join('\n');
}

/**
 * Sends the payload to the web trigger.
 *
 * By default the request is signed with HMAC-SHA256 over
 * `<timestamp>.<body>`, so the secret never travels on the wire. `plainSecret`
 * exists only for migrating a deployment that still expects the old header.
 *
 * @param {{url: string, secret: string, payload: object, plainSecret?: boolean}} input
 * @returns {Promise<object>} Parsed response body from the app.
 */
async function send({ url, secret, payload, plainSecret = false }) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  // Serialise once: the signature must cover exactly the bytes we send.
  const body = JSON.stringify(payload);

  const headers = { 'Content-Type': 'application/json' };

  if (plainSecret) {
    headers['x-pipeline-doctor-secret'] = secret;
  } else {
    const timestamp = Math.floor(Date.now() / 1000).toString();
    const signature = createHmac('sha256', secret)
      .update(`${timestamp}.${body}`, 'utf8')
      .digest('hex');

    headers['x-pipeline-doctor-timestamp'] = timestamp;
    headers['x-pipeline-doctor-signature'] = `v1=${signature}`;
  }

  try {
    const response = await fetch(url, {
      method: 'POST',
      headers,
      body,
      signal: controller.signal,
    });

    const text = await response.text();
    let responseBody = {};
    try {
      responseBody = text ? JSON.parse(text) : {};
    } catch {
      responseBody = { raw: text.slice(0, 300) };
    }

    if (!response.ok) {
      const error = new Error(
        `web trigger returned HTTP ${response.status}: ${
          responseBody.error ?? responseBody.message ?? 'unknown error'
        }`
      );
      error.status = response.status;
      error.body = responseBody;
      throw error;
    }

    return responseBody;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Prints the usage block.
 */
function printHelp() {
  process.stdout.write(`Pipeline Doctor CI reporter

Usage:
  node scripts/report-ci.mjs [options]

Options:
  --status <passed|failed>     Build result. Accepts success/failure too.
  --repo <owner/name>          Repository, e.g. acme/api.
  --pipeline <name>            Pipeline or workflow name.
  --branch <name>              Git branch. Defaults to "unknown".
  --commit <sha>               Commit SHA.
  --author <name>              Commit author (emails are removed).
  --run-url <url>              Link to the CI run.
  --changed-files <a,b,c>      Comma-separated changed files (auto-detected via git).
  --log-file <path>            File to read the log tail from.
  --web-trigger-url <url>      Web trigger URL. Env: PD_WEB_TRIGGER_URL.
  --secret <value>             Shared secret.   Env: PD_SECRET (preferred).
  --dry-run                    Print the redacted payload, send nothing.
  --no-logs                    Send metadata plus a short error summary only.
  --skip-success               Do not report passed builds at all.
  --plain-secret               Use the legacy static header instead of a signature.
  --strict                     Exit non-zero on any failure (default: never fail).
  --help                       Show this help.

GitHub Actions is detected automatically (GITHUB_* variables).
Other CI systems can set PD_REPO, PD_PIPELINE, PD_BRANCH, PD_COMMIT, PD_RUN_URL.
Set PD_SEND_LOGS=false to enable metadata-only mode without changing the command.
`);
}

/**
 * Entry point.
 */
async function main() {
  const { options, flags, unknown } = parseArgs(process.argv);

  if (flags.has('help')) {
    printHelp();
    return 0;
  }

  if (unknown.length > 0) {
    process.stderr.write(
      `[pipeline-doctor] ignoring unrecognised argument(s): ${unknown.join(' ')}\n`
    );
  }

  const strict = flags.has('strict');
  const dryRun = flags.has('dry-run');

  // Logs are sent unless explicitly disabled. The server can also enforce
  // metadata-only mode independently, so a misconfigured runner cannot leak.
  const sendLogs = !flags.has('no-logs') && process.env.PD_SEND_LOGS !== 'false';

  const payload = buildPayload({ options, sendLogs });

  // Unknown status words are a configuration bug in the pipeline. Report it
  // clearly, but only fail the build when --strict was requested.
  const status = STATUS_MAP[payload.status];
  if (!status) {
    process.stderr.write(
      `[pipeline-doctor] cannot report: unknown status "${
        payload.status || '(empty)'
      }". Set --status or PD_STATUS to passed or failed.\n`
    );
    return strict ? 1 : 0;
  }

  // A cancelled build is not evidence of a broken pipeline, so it is ignored.
  if (status === 'skip') {
    process.stdout.write(
      `[pipeline-doctor] status "${payload.status}" is not reported (not a pass or fail).\n`
    );
    return 0;
  }

  payload.status = status;

  // Optional hard suppression. Off by default because the web trigger already
  // stores at most one consecutive pass; this only saves the HTTP call itself.
  if (status === 'passed' && flags.has('skip-success')) {
    process.stdout.write(
      '[pipeline-doctor] passed build, --skip-success set: not sending.\n'
    );
    return 0;
  }

  const url = firstValue(options.webTriggerUrl, process.env.PD_WEB_TRIGGER_URL);
  const secret = firstValue(options.secret, process.env.PD_SECRET);

  // A dry run is a pure preview: it does not need an endpoint, and a missing
  // secret only means the exact-value redaction pass is skipped.
  if (dryRun) {
    if (!secret) {
      process.stderr.write(
        '[pipeline-doctor] no secret supplied: only pattern-based redaction was applied.\n'
      );
    }
    process.stdout.write(
      '[pipeline-doctor] dry run, nothing was sent:\n' + describePayload(payload) + '\n'
    );
    return 0;
  }

  const missing = [];
  if (!url) missing.push('web trigger URL (--web-trigger-url or PD_WEB_TRIGGER_URL)');
  if (!secret) missing.push('shared secret (--secret or PD_SECRET)');
  if (!payload.repo) missing.push('repo (--repo or PD_REPO)');
  if (!payload.pipeline) missing.push('pipeline (--pipeline or PD_PIPELINE)');

  if (missing.length > 0) {
    process.stderr.write(
      `[pipeline-doctor] not reporting, missing: ${missing.join(', ')}\n`
    );
    return strict ? 1 : 0;
  }

  try {
    const result = await send({
      url,
      secret,
      payload,
      plainSecret: flags.has('plain-secret'),
    });

    const parts = [`[pipeline-doctor] reported ${status}: ${result.action ?? 'ok'}`];
    if (result.reason) parts.push(`(${result.reason})`);
    if (result.issueKey) parts.push(`issue ${result.issueKey}`);
    if (result.issueUrl) parts.push(result.issueUrl);
    process.stdout.write(`${parts.join(' ')}\n`);

    return 0;
  } catch (error) {
    // Deliberately no URL or headers in the message: only the outcome.
    const detail =
      error?.name === 'AbortError'
        ? `request timed out after ${REQUEST_TIMEOUT_MS} ms`
        : String(error?.message ?? error);

    process.stderr.write(`[pipeline-doctor] report failed: ${detail}\n`);

    // 401 is almost always a mismatched secret or a clock that is far off.
    if (error?.status === 401) {
      process.stderr.write(
        '[pipeline-doctor] the request was rejected. Check that PD_SECRET matches PIPELINE_DOCTOR_SECRET and that the runner clock is within 5 minutes of real time.\n'
      );
    }

    return strict ? 1 : 0;
  }
}

// `process.exitCode` (not process.exit) lets stdout/stderr flush before Node
// terminates, which matters on Windows where exit() can truncate output.
process.exitCode = await main();
