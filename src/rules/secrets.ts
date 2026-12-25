// ── Secret detection and masking ──────────────────────────────────────────────
//
// Shared by the secret rules (EXF-007, EXF-008, MCP-015, SKL-007), by every
// finding's evidence (ruleToFinding masks it) and by the runtime guard's
// output checks. Detection patterns are strict, because a match is a
// finding; masking patterns are broad, because masking something that is not
// a secret costs nothing.

// Provider token formats that are unambiguous on their own (EXF-008).
export const PROVIDER_SECRET = new RegExp([
  'sk-(?:proj-|ant-(?:api\\d\\d-)?)?[A-Za-z0-9_-]{20,}',
  '[sr]k_live_[0-9A-Za-z]{24,}',
  'AKIA[0-9A-Z]{16}',
  'gh[pousr]_[A-Za-z0-9]{36,}',
  'github_pat_[A-Za-z0-9_]{50,}',
  'xox[abprs]-[A-Za-z0-9-]{10,}',
  'AIza[0-9A-Za-z_-]{35}',
  'glpat-[A-Za-z0-9_-]{20,}',
  'hf_[A-Za-z0-9]{30,}',
  'npm_[A-Za-z0-9]{36}',
  '-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----',
].join('|'));

// A literal assigned to a secret-named key: `password: "..."`, `api_key = '...'`.
export const ASSIGNED_SECRET = /\b(?:api[_-]?key|secret(?:[_-]?key)?|token|password|passwd|pwd|client[_-]?secret)["']?\s*[:=]\s*["']([^"'\s]{12,})["']/i;

export const SECRET_PLACEHOLDER = /your|xxx|example|placeholder|changeme|dummy|sample|redacted|<|>|\$\{|\.\.\.|\*\*\*|test|fake|todo|replace/i;

// Masked but not reported on their own: too common in examples to be a
// finding, but still worth keeping out of reports.
const MASK_ONLY = [
  // Google OAuth access tokens, Slack app tokens
  /ya29\.[0-9A-Za-z_-]{20,}|xapp-[0-9A-Za-z-]{20,}/g,
  // Slack and Discord webhook secrets
  /hooks\.slack\.com\/services\/[A-Za-z0-9/]+|discord(?:app)?\.com\/api\/webhooks\/[0-9]+\/[A-Za-z0-9_-]+/g,
];
// JSON Web Tokens. The lookahead captures any text glued on before the first
// "eyJ" of a run, so a long run of "eyJ" is not rescanned from each one.
const JWT = /(?<![A-Za-z0-9_-])(?=([A-Za-z0-9_-]*?)eyJ[A-Za-z0-9_-]{10})\1(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})/g;
// Password in a connection string or URL: scheme://user:password@host.
// Anchored on "://" with bounded runs: a leading /[a-z][a-z0-9+.-]*/ would
// restart at every letter of a long word and go quadratic.
const URL_PASSWORD = /(:\/\/[^\s:/@]{1,256}:)([^\s@/]{3,256})@/g;
// Authorization header values
const AUTH_HEADER = /(\bauthorization["']?\s*[:=]\s*["']?(?:Bearer|Basic|Token)\s+)([A-Za-z0-9._~+/=-]{12,})/gi;
// Secret-named command-line flags (--api-key VALUE, --token=VALUE), URL query
// parameters (?api_key=VALUE) and headers (X-Api-Key: VALUE). Each starts with
// a fixed alternation of names, never an unbounded character class, so
// masking stays linear on long evidence lines.
const SECRET_NAME = '(?:api[_-]?key|apikey|api[_-]?secret|access[_-]?token|auth[_-]?token|refresh[_-]?token|client[_-]?secret|secret[_-]?key|token|secret|password|passwd|pwd)';
const CLI_SECRET = new RegExp(`(--?${SECRET_NAME}(?:=|\\s+)["']?)([^\\s"'&]{8,})`, 'gi');
const QUERY_SECRET = new RegExp(`([?&]${SECRET_NAME}=)([^&\\s#"'<>)]{8,})`, 'gi');
const HEADER_SECRET = /(\b(?:x-)?(?:api-key|api-token|auth-token|access-token|token|secret)\s*:\s*["']?)([A-Za-z0-9._~+/=-]{12,})/gi;

// Any value assigned to a secret-named key, quoted or not: `password: hunter22`,
// `DB_PASSWORD=...`, `pwd := ...`, escaped JSON. The value needs a digit, so
// prose ("password: required") and type names stay readable. Template and shell
// expressions, placeholders in angle brackets and unquoted environment lookups,
// calls or index expressions are not values. Query parameters are left to
// QUERY_SECRET, which stops at "&". Every lookahead is bounded, so masking
// stays linear.
const ASSIGNED_VALUE = new RegExp(
  `((?<![?&])${SECRET_NAME}(?:\\\\?["'])?\\s*(?::=|=>|[!=]==?|[:=])\\s*(?:\\\\?["'\`])?)` +
  '(?![<>={[(]|\\$[{(])' +
  '(?:(?<=["\'`])|(?!process\\.env|import\\.meta|os\\.environ|[A-Za-z_][\\w.]{0,64}(?:\\(|\\[\\w{1,32}\\])))' +
  '(?=[^\\s"\'`]{0,128}\\d)([^\\s"\'`]{8,})', 'gi');

export function looksRandom(value: string): boolean {
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter(r => r.test(value)).length;
  const counts = new Map<string, number>();
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let entropy = 0;
  for (const n of counts.values()) { const p = n / value.length; entropy -= p * Math.log2(p); }
  return classes >= 3 && entropy >= 3.2;
}

const mask = (v: string) => (v.startsWith('-----') ? v : `${v.slice(0, 4)}********`);

/**
 * Mask secret-looking values in a string so reports (SARIF uploads, PR
 * comments, shared HTML, SIEM events) never carry the credential itself.
 * Tokens keep their first four characters so a reader can tell which one it is.
 */
export function maskSecrets(text: string): string {
  let out = text
    .replace(new RegExp(PROVIDER_SECRET.source, 'g'), m => mask(m))
    .replace(new RegExp(ASSIGNED_SECRET.source, 'gi'), (m, v: string) => m.replace(v, mask(v)))
    .replace(URL_PASSWORD, (_m, head: string) => `${head}********@`)
    .replace(AUTH_HEADER, (_m, head: string, v: string) => `${head}${mask(v)}`)
    .replace(CLI_SECRET, (_m, head: string, v: string) => `${head}${mask(v)}`)
    .replace(QUERY_SECRET, (_m, head: string, v: string) => `${head}${mask(v)}`)
    .replace(HEADER_SECRET, (_m, head: string, v: string) => `${head}${mask(v)}`)
    .replace(ASSIGNED_VALUE, (_m, head: string, v: string) => `${head}${mask(v)}`)
    .replace(JWT, (_m, head: string, v: string) => `${head}${mask(v)}`);
  for (const re of MASK_ONLY) out = out.replace(re, m => mask(m));
  return out;
}

/** True when a value contains a known provider token format (sk-, ghp_, AKIA, ...) that is not a placeholder. */
export function isProviderToken(value: string): boolean {
  const m = PROVIDER_SECRET.exec(value);
  return !!m && !SECRET_PLACEHOLDER.test(m[0]);
}

/** The secret value on this line, or null. */
export function findSecretValue(line: string): string | null {
  const provider = PROVIDER_SECRET.exec(line);
  if (provider && !SECRET_PLACEHOLDER.test(provider[0])) return provider[0];
  const assigned = ASSIGNED_SECRET.exec(line);
  return assigned && !SECRET_PLACEHOLDER.test(assigned[1]) && looksRandom(assigned[1]) ? assigned[1] : null;
}
