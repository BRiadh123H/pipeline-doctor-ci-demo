/**
 * Redaction and sanitisation helpers.
 *
 * CI logs routinely contain credentials even when the pipeline tries to hide
 * them. We redact on the Forge side as a second line of defence (the CI script
 * also redacts before sending). Nothing in this module logs its input.
 */

const REDACTED = '[REDACTED]';

/**
 * Ordered list of redaction rules. Order matters: private keys and
 * Authorization headers are removed before generic key=value rules so that a
 * multi-line block cannot be partially rewritten.
 *
 * Each entry is [regex, replacement]. Regexes use the global flag so every
 * occurrence is replaced.
 */
const REDACTION_RULES = [
  // PEM private keys (multi-line).
  [
    /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
    '[REDACTED_PRIVATE_KEY]',
  ],

  // Authorization / proxy-authorization headers, including Bearer and Basic.
  [/\b(authorization|proxy-authorization)\s*[:=]\s*[^\r\n]+/gi, '$1: [REDACTED]'],

  // Common API-key headers.
  [/\b(x-api-key|api-key|x-auth-token|x-access-token)\s*[:=]\s*[^\r\n]+/gi, '$1: [REDACTED]'],

  // Credentials embedded in URLs: https://user:password@host
  [/\b([a-z][a-z0-9+.-]*:\/\/)[^\s/:@]+:[^\s/@]+@/gi, '$1[REDACTED]@'],

  // GitHub tokens.
  [/\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, REDACTED],

  // npm tokens.
  [/\bnpm_[A-Za-z0-9]{20,}\b/g, REDACTED],

  // OpenAI / Anthropic style keys.
  [/\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b/g, REDACTED],

  // Slack tokens.
  [/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, REDACTED],

  // AWS access key IDs.
  [/\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, REDACTED],

  // JSON Web Tokens.
  [/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, REDACTED],

  // Generic bearer tokens that were not part of an Authorization header.
  [/\bBearer\s+[A-Za-z0-9._~+/=-]{16,}/gi, 'Bearer [REDACTED]'],

  // key=value / key: value pairs whose key looks sensitive.
  [
    /\b([A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|client[_-]?secret|private[_-]?key|auth[_-]?key|credential)[A-Za-z0-9_.-]*)\s*[:=]\s*("[^"\r\n]*"|'[^'\r\n]*'|[^\s,;]+)/gi,
    '$1=[REDACTED]',
  ],

  // Email addresses are personal data; keep the log useful without storing them.
  [/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi, '[EMAIL]'],
];

/**
 * Removes ANSI colour/control sequences so logs render cleanly in Jira and
 * fingerprint consistently.
 *
 * @param {string} text
 * @returns {string}
 */
function stripAnsi(text) {
  return text.replace(/\x1B\[[0-?]*[ -/]*[@-~]/g, '');
}

/**
 * Redacts secrets and personal data from a string.
 *
 * @param {string} input - Raw text (usually CI logs).
 * @param {string[]} [extraSecrets] - Exact values to remove, such as the
 *   shared web trigger secret if it ever appears in a log.
 * @returns {string}
 */
export function redactText(input, extraSecrets = []) {
  if (typeof input !== 'string' || input.length === 0) {
    return '';
  }

  let text = stripAnsi(input);

  for (const [pattern, replacement] of REDACTION_RULES) {
    text = text.replace(pattern, replacement);
  }

  // Exact-value redaction is intentionally last: it catches the shared secret
  // or any other value we know about even if it does not match a pattern.
  for (const secret of extraSecrets) {
    if (typeof secret === 'string' && secret.length >= 8) {
      text = text.split(secret).join(REDACTED);
    }
  }

  return text;
}

/**
 * Keeps only the tail of a log and enforces a character budget.
 *
 * The last lines of a CI log usually contain the failure, so we keep the end
 * rather than the beginning. This is what gets stored and sent to Jira; it is
 * deliberately much smaller than the 512 KB web trigger limit.
 *
 * @param {string} text - Already-redacted log text.
 * @param {number} [maxLines=150]
 * @param {number} [maxChars=20000]
 * @returns {string}
 */
export function truncateLog(text, maxLines = 150, maxChars = 20000) {
  if (typeof text !== 'string' || text.length === 0) {
    return '';
  }

  const lines = text.split(/\r?\n/);
  let tail = lines.slice(-maxLines).join('\n').trim();

  if (tail.length > maxChars) {
    tail = `...[truncated]\n${tail.slice(-maxChars)}`;
  }

  return tail;
}

/**
 * Normalises a commit author without storing an email address.
 *
 * Accepts "Name <email>", a bare email, or a plain name. Returns "unknown"
 * when nothing useful remains.
 *
 * @param {string} author
 * @returns {string}
 */
export function sanitizeAuthor(author) {
  if (typeof author !== 'string') {
    return 'unknown';
  }

  const withoutAngleEmail = author.replace(/<[^>]*>/g, ' ');
  const withoutEmail = withoutAngleEmail.replace(
    /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi,
    ' '
  );
  const cleaned = withoutEmail.replace(/[\r\n\t]/g, ' ').replace(/\s+/g, ' ').trim();

  return cleaned.slice(0, 120) || 'unknown';
}

/**
 * Returns a safe http(s) URL or an empty string.
 *
 * Run URLs come from CI and are attacker-controlled. We only accept http(s)
 * so a payload cannot inject a javascript: link into Jira's ADF.
 *
 * @param {string} value
 * @returns {string}
 */
export function sanitizeUrl(value) {
  if (typeof value !== 'string' || value.length === 0) {
    return '';
  }

  try {
    const url = new URL(value);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      return '';
    }
    return url.href.slice(0, 2000);
  } catch {
    return '';
  }
}
