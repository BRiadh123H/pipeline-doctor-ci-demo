import { createHash } from 'node:crypto';

/**
 * Error fingerprinting.
 *
 * The goal is to map "the same failure" to the same key even when timestamps,
 * line numbers, commit SHAs, temporary paths, UUIDs or numeric values change
 * between runs.
 *
 * We compute two hashes:
 *   - fingerprint: scoped to repo + pipeline + normalised error. This is the
 *     dedupe key, so two different repositories do not share one Jira issue.
 *   - signature: normalised error only. Later phases use this to find similar
 *     failures across repositories.
 */

/**
 * Lines that usually carry the actual failure.
 *
 * The alternatives are deliberately broad: CI tools word failures differently
 * ("FAIL", "TypeError", "npm ERR!", "panic", ...). Without this, a log whose
 * only failure marker is "FAIL" or "TypeError" would fall back to the last
 * lines of the log, and unrelated trailing warnings would change the
 * fingerprint between runs.
 */
const ERROR_HINT =
  /\b(\w*error|fail|failed|failure|exception|fatal|panic|assert(?:ion)?|denied|timeout|timed out|cannot|unable|not found|refused|exit code|segmentation fault|traceback|npm err!)\b/i;

/**
 * Picks the most useful failure lines from a log.
 *
 * If the log contains recognisable error lines we take the last few of them;
 * otherwise we fall back to the last lines of the log.
 *
 * @param {string} log - Redacted, truncated log text.
 * @param {number} [maxLines=8]
 * @returns {string}
 */
export function extractErrorExcerpt(log, maxLines = 8) {
  const lines = String(log ?? '')
    .split(/\r?\n/)
    .filter((line) => line.trim().length > 0);

  if (lines.length === 0) {
    return '';
  }

  const errorLines = lines.filter((line) => ERROR_HINT.test(line));
  const selected = errorLines.length > 0 ? errorLines.slice(-maxLines) : lines.slice(-maxLines);

  return selected.join('\n').slice(0, 4000);
}

/**
 * Normalises error text so equivalent failures collapse to the same string.
 *
 * This intentionally removes volatile data only; words are kept so different
 * errors remain different.
 *
 * @param {string} text
 * @returns {string}
 */
export function normalizeError(text) {
  let value = String(text ?? '');

  // Remove ANSI escapes and normalise case.
  value = value.replace(/\x1B\[[0-?]*[ -/]*[@-~]/g, ' ');
  value = value.toLowerCase();

  // UUIDs before hashes: a UUID is also a long hex-ish string.
  value = value.replace(
    /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/g,
    '<uuid>'
  );

  // ISO timestamps, dates, clock times and epoch seconds/milliseconds.
  value = value.replace(/\b\d{4}-\d{2}-\d{2}[t ]\d{2}:\d{2}:\d{2}(?:\.\d+)?z?\b/g, '<timestamp>');
  value = value.replace(/\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b/g, '<time>');
  value = value.replace(/\b\d{4}-\d{2}-\d{2}\b/g, '<date>');
  value = value.replace(/\b(?:1[6-9]\d{8}|2\d{9})(?:\.\d+)?\b/g, '<epoch>');

  // Commit SHAs and other long hex identifiers.
  value = value.replace(/\b[0-9a-f]{7,64}\b/g, '<hash>');

  // Temporary and workspace paths.
  value = value.replace(
    /(?:\/tmp|\/var\/folders|\/private\/var|\/home\/runner\/work|\/github\/workspace|\/builds|\/workspace)\/[^\s"'`]+/g,
    '<path>'
  );
  value = value.replace(/[a-z]:\\[^\s"'`]*\\temp\\[^\s"'`]+/gi, '<path>');

  // Line numbers in common formats: "line 42", "42: error", "file.js:10:5".
  value = value.replace(/\bline\s+\d+\b/g, 'line <n>');
  value = value.replace(/(^|\n)\s*\d+\s*[:|]\s*/g, '$1');
  value = value.replace(/:\d+:\d+/g, ':<n>:<n>');

  // Remaining numbers (durations, ports, counts, exit codes).
  value = value.replace(/\b\d+(?:\.\d+)?\b/g, '<n>');

  // Collapse whitespace so formatting differences do not matter.
  return value.replace(/\s+/g, ' ').trim();
}

/**
 * Hashes a string with SHA-256 and returns a short hex digest.
 *
 * 32 hex characters (128 bits) keeps storage keys compact while making
 * accidental collisions vanishingly unlikely for this use case.
 *
 * @param {string} text
 * @param {number} [length=32]
 * @returns {string}
 */
export function sha256Short(text, length = 32) {
  return createHash('sha256').update(String(text), 'utf8').digest('hex').slice(0, length);
}

/**
 * Builds the dedupe fingerprint for a failure.
 *
 * @param {{repo: string, pipeline: string, normalizedError: string}} input
 * @returns {string}
 */
export function buildFingerprint({ repo, pipeline, normalizedError }) {
  return sha256Short(`${repo}\n${pipeline}\n${normalizedError}`);
}

/**
 * Builds a cross-repository signature for the same error text.
 *
 * @param {string} normalizedError
 * @returns {string}
 */
export function buildSignature(normalizedError) {
  return sha256Short(normalizedError);
}

/**
 * Builds a stable id for a repository/branch/pipeline context.
 *
 * Pass events are recorded against this id so a later failure can be classified
 * as flaky when the same pipeline passed between failures.
 *
 * @param {{repo: string, branch: string, pipeline: string}} input
 * @returns {string}
 */
export function buildPipelineId({ repo, branch, pipeline }) {
  return sha256Short(`${repo}\n${branch}\n${pipeline}`);
}
