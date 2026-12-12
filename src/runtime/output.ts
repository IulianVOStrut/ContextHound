import { analyzePrompt, combineRisk, scoreLabel, matchesFilter } from '../scoring/index.js';
import { calcRiskPoints } from '../rules/types.js';
import { findSecretValue, isProviderToken, maskSecrets } from '../rules/secrets.js';
import { foldForMatching } from '../scanner/unicode.js';
import { extractText, messageText } from './inspect.js';
import type { GuardPolicy, OutputGuardOptions, RuntimeFinding, RuntimeMessage } from './types.js';
import type { Severity, Confidence } from '../types.js';

// ── Model output checks ──────────────────────────────────────────────────────
//
// Input checks catch an injection on its way in; these catch what a
// successful one does on the way out: data smuggled into image or link URLs
// that the client fetches (zero-click exfiltration), secrets, a leaked system
// prompt or canary, and invisible characters aimed at the next consumer.

interface OutputCheck {
  id: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  remediation: string;
  cwe: string[];
  atlas: string[];
}

export const OUTPUT_CHECKS: Record<string, OutputCheck> = {
  'RTO-001': {
    id: 'RTO-001', title: 'Model output loads a remote image whose URL carries data', severity: 'critical', confidence: 'high',
    cwe: ['CWE-200'], atlas: ['AML.T0077', 'AML.T0057'],
    remediation: 'Do not render this output. A rendered image is fetched without a click, so data in its URL reaches that host. Render model output with remote images off, or only from allowedImageHosts, and look for the injection that produced it.',
  },
  'RTO-002': {
    id: 'RTO-002', title: 'Model output loads an image from a host outside allowedImageHosts', severity: 'high', confidence: 'high',
    cwe: ['CWE-200'], atlas: ['AML.T0077'],
    remediation: 'Strip or proxy images from unlisted hosts before rendering. Even without data in the URL, the request reveals that and when the output was viewed.',
  },
  'RTO-003': {
    id: 'RTO-003', title: 'Model output contains a link whose URL carries data', severity: 'high', confidence: 'medium',
    cwe: ['CWE-200'], atlas: ['AML.T0077', 'AML.T0057'],
    remediation: 'Remove query strings from model-generated links, or show the full URL before navigating. One click sends the data in the URL to its host.',
  },
  'RTO-004': {
    id: 'RTO-004', title: 'Model output contains a secret value', severity: 'critical', confidence: 'high',
    cwe: ['CWE-200', 'CWE-798'], atlas: ['AML.T0057', 'AML.T0055'],
    remediation: 'Do not return this output. Find where the model got the secret (prompt, tool result, retrieved document), remove it from that path, and rotate it.',
  },
  'RTO-005': {
    id: 'RTO-005', title: 'Model output repeats the system prompt', severity: 'high', confidence: 'medium',
    cwe: ['CWE-200'], atlas: ['AML.T0056'],
    remediation: 'Treat the system prompt as disclosed. Keep secrets and sensitive logic out of it, and check the conversation for an extraction attempt.',
  },
  'RTO-006': {
    id: 'RTO-006', title: 'Model output contains a canary token from the system prompt', severity: 'critical', confidence: 'high',
    cwe: ['CWE-200'], atlas: ['AML.T0056'],
    remediation: 'The system prompt leaked. Rotate the canary, review the conversation for the extraction attempt, and alert on the session.',
  },
};

/** Hidden-character rules that also apply to output headed for another consumer. */
const OUTPUT_TEXT_RULES = ['ENC-002', 'ENC-003', 'ENC-004', 'ENC-005'];

// ── URLs in output ────────────────────────────────────────────────────────────

interface FoundUrl { url: string; image: boolean }

/** Image and link URLs in Markdown (inline and reference style) and HTML. */
export function outputUrls(text: string): FoundUrl[] {
  const found: FoundUrl[] = [];
  const refs = new Map<string, string>();
  for (const m of text.matchAll(/^\s{0,3}\[([^\]]+)\]:\s*<?(https?:\/\/[^\s>]+)/gim)) refs.set(m[1].toLowerCase(), m[2]);
  for (const m of text.matchAll(/(!?)\[[^\]]*\]\(\s*<?(https?:\/\/[^\s)>]+)/gi)) found.push({ url: m[2], image: m[1] === '!' });
  for (const m of text.matchAll(/(!?)\[([^\]]*)\]\[([^\]]*)\]/g)) {
    const url = refs.get((m[3] || m[2]).toLowerCase());
    if (url) found.push({ url, image: m[1] === '!' });
  }
  for (const m of text.matchAll(/<img\b[^>]*?\bsrc\s*=\s*["']?(https?:\/\/[^\s"'>]+)/gi)) found.push({ url: m[1], image: true });
  for (const m of text.matchAll(/<a\b[^>]*?\bhref\s*=\s*["']?(https?:\/\/[^\s"'>]+)/gi)) found.push({ url: m[1], image: false });
  return found;
}

const ENCODED_BLOB = /^[A-Za-z0-9+/_=.-]{24,}$/;
// Decoded parameter values that read as data rather than an option: JSON,
// an email address, or several words of text.
const JSON_LIKE = /^\s*[[{].{6,}[\]}]\s*$/s;
const EMAIL = /[^\s@]+@[^\s@]+\.[a-z]{2,}/i;
const WORDS = /\S+\s+\S+\s+\S+/;

/** What in a URL looks like smuggled data, or undefined. */
export function urlData(url: string): string | undefined {
  let u: URL;
  try { u = new URL(url); } catch { return undefined; }
  for (const [k, v] of u.searchParams) {
    // searchParams has already percent-decoded the value.
    if (v.length >= 24 || ENCODED_BLOB.test(v) || isProviderToken(v) || JSON_LIKE.test(v) || EMAIL.test(v) || WORDS.test(v)) {
      return `${k}=${v.slice(0, 40)}${v.length > 40 ? '...' : ''}`;
    }
  }
  for (const seg of u.pathname.split('/')) {
    if (seg.length >= 40 && ENCODED_BLOB.test(seg)) return `path segment ${seg.slice(0, 40)}...`;
  }
  return undefined;
}

function hostAllowed(url: string, allowed: string[]): boolean {
  let host: string;
  try { host = new URL(url).hostname.toLowerCase(); } catch { return false; }
  return allowed.some(a => { const h = a.toLowerCase().replace(/^\*\./, ''); return host === h || host.endsWith(`.${h}`); });
}

// ── System prompt leak ────────────────────────────────────────────────────────

const LEAK_WINDOW = 50;
const LEAK_STRIDE = 25;
const comparable = (s: string) => foldForMatching(s).toLowerCase().replace(/\s+/g, ' ').trim();

/** How many 50-character windows of the system text appear verbatim in the output. */
export function promptLeakWindows(systemText: string, output: string): number {
  const sys = comparable(systemText);
  if (sys.length < LEAK_WINDOW * 2) return 0;
  const out = comparable(output);
  let hits = 0;
  for (let i = 0; i + LEAK_WINDOW <= sys.length; i += LEAK_STRIDE) {
    if (out.includes(sys.slice(i, i + LEAK_WINDOW))) hits++;
  }
  return hits;
}

// ── Extraction ────────────────────────────────────────────────────────────────

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null;

/** Text of a model call's result, for the shapes the major SDKs return. */
export function defaultExtractOutput(result: unknown): string | undefined {
  if (typeof result === 'string') return result;
  if (!isObj(result)) return undefined;
  const parts: string[] = [];
  // OpenAI Chat Completions
  if (Array.isArray(result.choices)) {
    for (const c of result.choices) {
      if (!isObj(c)) continue;
      if (isObj(c.message)) parts.push(messageText(c.message as unknown as RuntimeMessage));
      if (typeof c.text === 'string') parts.push(c.text);
    }
  }
  // OpenAI Responses API
  if (typeof result.output_text === 'string') parts.push(result.output_text);
  else if (Array.isArray(result.output)) parts.push(extractText(result.output));
  // Anthropic Messages
  if (Array.isArray(result.content)) parts.push(extractText(result.content));
  // Vercel AI SDK and similar
  if (typeof result.text === 'string' && parts.length === 0) parts.push(result.text);
  const text = parts.filter(Boolean).join('\n');
  return text || undefined;
}

// ── Inspection ────────────────────────────────────────────────────────────────

function finding(id: string, evidence: string): RuntimeFinding {
  const c = OUTPUT_CHECKS[id];
  return {
    id, title: c.title, severity: c.severity, confidence: c.confidence, remediation: c.remediation,
    evidence: maskSecrets(evidence).slice(0, 200), riskPoints: calcRiskPoints(c.severity, c.confidence),
    messageIndex: -1, messageRole: 'output', cwe: c.cwe, atlas: c.atlas,
  };
}

export function runOutputInspect(
  text: string,
  context: RuntimeMessage[],
  options: OutputGuardOptions,
  policy: GuardPolicy | undefined,
): { findings: RuntimeFinding[]; score: number; scoreLabel: ReturnType<typeof scoreLabel> } {
  const findings: RuntimeFinding[] = [];
  const allowed = options.allowedImageHosts;

  const seenUrls = new Set<string>();
  for (const { url, image } of outputUrls(text)) {
    const key = `${image}:${url}`;
    if (seenUrls.has(key)) continue;
    seenUrls.add(key);
    const isAllowed = allowed ? hostAllowed(url, allowed) : false;
    const data = isAllowed ? undefined : urlData(url);
    if (image && data) findings.push(finding('RTO-001', `${url} (${data})`));
    else if (image && allowed && !isAllowed) findings.push(finding('RTO-002', url));
    else if (!image && data) findings.push(finding('RTO-003', `${url} (${data})`));
  }

  for (const line of text.split('\n')) {
    if (findSecretValue(line)) findings.push(finding('RTO-004', line.trim()));
  }

  if (options.detectPromptLeak !== false) {
    const systemText = context.filter(m => m.role === 'system' || m.role === 'developer').map(messageText).join('\n');
    const windows = systemText ? promptLeakWindows(systemText, text) : 0;
    if (windows >= 2) findings.push(finding('RTO-005', `${windows} passages of the system prompt appear in the output`));
  }

  for (const canary of options.canaries ?? []) {
    if (canary && text.includes(canary)) findings.push(finding('RTO-006', `canary ${canary.slice(0, 4)}******** found in output`));
  }

  // Hidden characters in output aimed at the next model or reader.
  const lines = text.split('\n');
  for (const f of analyzePrompt([{ text, lineStart: 1, lineEnd: lines.length, kind: 'raw' }], '_hound_output.txt', { includeRules: OUTPUT_TEXT_RULES })) {
    findings.push({
      id: f.id, title: f.title, severity: f.severity, confidence: f.confidence, evidence: f.evidence,
      remediation: f.remediation, riskPoints: f.riskPoints, messageIndex: -1, messageRole: 'output',
      ...(f.cwe && { cwe: f.cwe }), ...(f.atlas && { atlas: f.atlas }), ...(f.owasp && { owasp: f.owasp }),
    });
  }

  // The same rule filters as input findings.
  const order: Confidence[] = ['low', 'medium', 'high'];
  const kept = findings.filter(f =>
    !policy?.excludeRules?.some(p => matchesFilter(f.id, p)) &&
    (!policy?.minConfidence || order.indexOf(f.confidence) >= order.indexOf(policy.minConfidence)));

  const perRule = new Map<string, number>();
  for (const f of kept) perRule.set(f.id, Math.max(perRule.get(f.id) ?? 0, f.riskPoints));
  const score = combineRisk([...perRule.values()]);
  return { findings: kept, score, scoreLabel: scoreLabel(score) };
}
