import type { ExtractedPrompt } from '../scanner/extractor.js';
import { normalise } from '../scanner/normalise.js';
import { analyzePrompt, combineRisk, scoreLabel } from '../scoring/index.js';
import type { Rule } from '../rules/index.js';
import type { AuditConfig, Confidence } from '../types.js';
import type { GuardAction,
  ContentPart,
  RuntimeMessage,
  RuntimeFinding,
  GuardPolicy,
  InspectResult,
} from './types.js';

/**
 * Rules the guard runs on live messages by default: jailbreak phrases,
 * encoding and steganography, system-prompt extraction, secret values,
 * hidden comment instructions, and instructions or templates that would make
 * the model exfiltrate data through an image or link URL. Code rules would
 * flag ordinary chat text.
 */
export const RUNTIME_DEFAULT_RULES = ['JBK-*', 'ENC-*', 'EXF-002', 'EXF-007', 'EXF-008', 'EXF-009', 'INJ-006', 'OUT-006'];

/**
 * The policy used when createGuard() is given none: block critical findings
 * and warn on high ones. A guard that never blocks must be asked for (`{}`).
 */
export const DEFAULT_GUARD_POLICY: Readonly<GuardPolicy> = Object.freeze({ critical: 'block', high: 'warn' });

// Content can be nested (tool results inside tool results); deeper or cyclic
// structures are not followed.
const MAX_CONTENT_DEPTH = 8;

/** Tool call arguments as text: JSON strings as they are, objects serialised. */
function argumentsText(value: unknown): string {
  if (value === undefined || value === null) return '';
  if (typeof value === 'string') return value;
  try {
    return JSON.stringify(value) ?? '';
  } catch {
    return '';
  }
}

/**
 * Every piece of text a message carries, in order. Indirect prompt injection
 * mostly arrives in tool results, documents and tool arguments, not in plain
 * text blocks, so all of them are read.
 */
export function extractText(content: unknown, depth = 0): string {
  if (content === null || content === undefined || depth > MAX_CONTENT_DEPTH) return '';
  if (typeof content === 'string') return content;
  if (!Array.isArray(content)) return '';
  const parts: string[] = [];
  for (const part of content as ContentPart[]) {
    if (typeof part === 'string') { parts.push(part); continue; }
    if (!part || typeof part !== 'object') continue;
    if (typeof part.text === 'string') parts.push(part.text);
    if (part.content !== undefined) parts.push(extractText(part.content, depth + 1));
    if (part.input !== undefined) parts.push(argumentsText(part.input));
    if (part.arguments !== undefined) parts.push(argumentsText(part.arguments));
    if (typeof part.context === 'string') parts.push(part.context);
    const source = part.source;
    if (source && typeof source === 'object') {
      if (typeof source.data === 'string' && (source.type === 'text' || source.type === undefined)) parts.push(source.data);
      if (source.content !== undefined) parts.push(extractText(source.content, depth + 1));
    }
  }
  return parts.filter(Boolean).join('\n');
}

/** All text of a message: its content plus any tool or function call arguments. */
export function messageText(msg: RuntimeMessage): string {
  const parts = [extractText(msg.content)];
  for (const call of msg.tool_calls ?? []) parts.push(argumentsText(call?.function?.arguments));
  if (msg.function_call) parts.push(argumentsText(msg.function_call.arguments));
  return parts.filter(Boolean).join('\n');
}

/**
 * Convert a messages array to findings.
 *
 * Each message is analysed independently so that:
 * - The deduplication key (`ruleId:filePath:lineStart`) is unique per message.
 * - The `messageIndex` on each finding maps back to the original array.
 *
 * Every message is emitted as both `raw` (for content-scanning rules: JBK, EXF,
 * ENC, INJ) and `code-block` (for multi-line context rules: AGT, RAG, CMD, OUT,
 * MCP).  Because rules gate on `prompt.kind`, emitting both kinds does not double
 * the findings: each rule fires on exactly the kind it expects.
 */
export function runInspect(
  messages: RuntimeMessage[],
  policy: GuardPolicy | undefined,
  languageHint: string,
  extraRules: Rule[] | undefined,
): Omit<InspectResult, 'blocked' | 'durationMs' | 'stage' | 'action'> {
  const config: Pick<AuditConfig, 'excludeRules' | 'includeRules' | 'minConfidence'> = {
    excludeRules: policy?.excludeRules,
    // Custom rules passed to the guard always run alongside the defaults.
    includeRules: policy?.includeRules ?? [...RUNTIME_DEFAULT_RULES, ...(extraRules ?? []).map(r => r.id)],
    minConfidence: policy?.minConfidence as Confidence | undefined,
  };

  const allFindings: RuntimeFinding[] = [];

  for (let i = 0; i < messages.length; i++) {
    const msg = messages[i];
    const text = messageText(msg);
    if (!text.trim()) continue;

    // Unique synthetic path per message: keeps the dedup namespace separate
    // across messages and lets rules that gate on path.extname() fire correctly.
    const syntheticPath = `_hound_msg_${i}.${languageHint}`;

    // The raw copy gets the same decoding as scanned prompt files (URL,
    // octal and Base32 escapes); analyzePrompt then also matches it after
    // Unicode folding and across line breaks.
    const lines = text.split('\n');
    const prompts: ExtractedPrompt[] = [
      { text: normalise(text), lineStart: 1, lineEnd: lines.length, kind: 'raw' },
      { text, lineStart: 1, lineEnd: lines.length, kind: 'code-block' },
    ];

    const findings = analyzePrompt(prompts, syntheticPath, config, extraRules);

    for (const f of findings) {
      allFindings.push({
        id: f.id,
        title: f.title,
        severity: f.severity,
        confidence: f.confidence,
        evidence: f.evidence,
        remediation: f.remediation,
        riskPoints: f.riskPoints,
        messageIndex: i,
        messageRole: msg.role,
        ...(f.cwe && { cwe: f.cwe }),
        ...(f.atlas && { atlas: f.atlas }),
        ...(f.owasp && { owasp: f.owasp }),
      });
    }
  }

  // Each rule counts once, at its highest points, as in file scoring.
  const perRule = new Map<string, number>();
  for (const f of allFindings) perRule.set(f.id, Math.max(perRule.get(f.id) ?? 0, f.riskPoints));
  const score = combineRisk([...perRule.values()]);

  return { findings: allFindings, score, scoreLabel: scoreLabel(score) };
}

const ACTION_RANK: GuardAction[] = ['allow', 'log', 'warn', 'block'];

/** The strongest action the policy assigns to these findings ('block' when blocked). */
export function strongestAction(findings: RuntimeFinding[], blocked: boolean, policy: GuardPolicy | undefined): GuardAction {
  if (blocked) return 'block';
  let best: GuardAction = 'allow';
  for (const f of findings) {
    const a = policy?.[f.severity] ?? 'allow';
    if (ACTION_RANK.indexOf(a) > ACTION_RANK.indexOf(best)) best = a;
  }
  return best;
}

/** Evaluate the policy to determine whether this result should be blocked. */
export function evaluateBlocked(
  findings: RuntimeFinding[],
  score: number,
  policy: GuardPolicy | undefined,
): boolean {
  if (!policy) return false;

  if (policy.blockThreshold != null && score >= policy.blockThreshold) return true;

  return findings.some(f => {
    const action = policy[f.severity];
    return action === 'block';
  });
}
