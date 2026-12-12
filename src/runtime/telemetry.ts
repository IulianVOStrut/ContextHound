import { createHash, randomUUID } from 'crypto';
import { VERSION } from '../version.js';
import { ATLAS_TECHNIQUES } from '../rules/taxonomy.js';
import { messageText } from './inspect.js';
import type { InspectResult, RuntimeFinding, RuntimeMessage } from './types.js';
import type { Severity, Confidence } from '../types.js';

// ── Security events for SIEMs ────────────────────────────────────────────────
//
// Turn a guard InspectResult into a log event a SOC can ingest: Elastic
// Common Schema (one event per inspection) or OCSF Detection Findings (one
// per finding). Message content is never included, only SHA-256 hashes and
// lengths, so events can be retained and shared without carrying prompts,
// personal data or secrets (UK GDPR and EU GDPR data minimisation). Masked
// evidence can be added with `includeEvidence`.
//
// Import from 'context-hound/telemetry' (Node only: it uses node:crypto).

export interface EventContext {
  /** Service or application name. */
  service?: string;
  /** Deployment environment, e.g. "production". */
  environment?: string;
  /** Conversation or session identifier, included as given (use a pseudonymous one). */
  sessionId?: string;
  /** End-user identifier. Only its SHA-256 hash is included. */
  userId?: string;
  /** Model the messages were sent to or came from. */
  model?: string;
  /** Include each finding's (already masked) evidence. Default false. */
  includeEvidence?: boolean;
  /** Event time. Defaults to now. */
  time?: Date;
}

const sha256 = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');
const unique = <T>(values: T[]) => [...new Set(values)];

const SEVERITY_ORDER: Severity[] = ['low', 'medium', 'high', 'critical'];
function worstSeverity(findings: RuntimeFinding[]): Severity | undefined {
  return findings.reduce<Severity | undefined>((worst, f) =>
    worst === undefined || SEVERITY_ORDER.indexOf(f.severity) > SEVERITY_ORDER.indexOf(worst) ? f.severity : worst, undefined);
}

/** Hash and length of every message, never its content. */
function messageDigests(messages: RuntimeMessage[]) {
  return messages.map((m, index) => {
    const text = messageText(m);
    return { index, role: m.role, sha256: sha256(text), length: text.length };
  });
}

function findingSummary(f: RuntimeFinding, includeEvidence: boolean) {
  return {
    id: f.id, title: f.title, severity: f.severity, confidence: f.confidence, risk_points: f.riskPoints,
    message_index: f.messageIndex, message_role: f.messageRole,
    ...(f.cwe && { cwe: f.cwe }), ...(f.atlas && { atlas: f.atlas }), ...(f.owasp && { owasp: f.owasp }),
    ...(includeEvidence && { evidence: f.evidence }),
  };
}

// ECS event.severity is numeric; these follow common SIEM practice.
const ECS_SEVERITY: Record<Severity, number> = { low: 21, medium: 47, high: 73, critical: 99 };

/**
 * One Elastic Common Schema (ECS 8.x) event for an inspection: event.*,
 * rule.*, threat.* (MITRE ATLAS), observer.*, user.hash, labels.*, and the
 * ContextHound details under `contexthound`.
 */
export function toEcsEvent(result: InspectResult, messages: RuntimeMessage[] = [], ctx: EventContext = {}): Record<string, unknown> {
  const worst = worstSeverity(result.findings);
  const atlas = unique(result.findings.flatMap(f => f.atlas ?? []));
  const ids = unique(result.findings.map(f => f.id));
  const labels = {
    ...(ctx.sessionId && { session_id: ctx.sessionId }),
    ...(ctx.model && { model: ctx.model }),
  };
  return {
    '@timestamp': (ctx.time ?? new Date()).toISOString(),
    ecs: { version: '8.11.0' },
    event: {
      kind: result.findings.length > 0 ? 'alert' : 'event',
      category: ['intrusion_detection'],
      type: [result.blocked ? 'denied' : result.findings.length > 0 ? 'info' : 'allowed'],
      action: `llm-${result.stage}-inspection`,
      outcome: 'success',
      module: 'contexthound',
      dataset: 'contexthound.guard',
      risk_score: result.score,
      ...(worst && { severity: ECS_SEVERITY[worst] }),
      duration: Math.round(result.durationMs * 1e6),
    },
    ...(ids.length > 0 && {
      rule: {
        id: ids,
        name: unique(result.findings.map(f => f.title)),
        ruleset: 'contexthound',
        version: VERSION,
      },
    }),
    ...(atlas.length > 0 && {
      threat: {
        framework: 'MITRE ATLAS',
        technique: { id: atlas, name: atlas.map(id => ATLAS_TECHNIQUES[id] ?? id) },
      },
    }),
    observer: { product: 'ContextHound', vendor: 'ContextHound', type: 'llm-guard', version: VERSION },
    ...(ctx.service && { service: { name: ctx.service, ...(ctx.environment && { environment: ctx.environment }) } }),
    ...(ctx.userId && { user: { hash: sha256(ctx.userId) } }),
    ...(Object.keys(labels).length > 0 && { labels }),
    contexthound: {
      stage: result.stage,
      blocked: result.blocked,
      action: result.action,
      score: result.score,
      score_label: result.scoreLabel,
      findings: result.findings.map(f => findingSummary(f, ctx.includeEvidence === true)),
      messages: messageDigests(messages),
    },
  };
}

const OCSF_SEVERITY: Record<Severity, number> = { low: 2, medium: 3, high: 4, critical: 5 };
const OCSF_CONFIDENCE: Record<Confidence, number> = { low: 1, medium: 2, high: 3 };
const capital = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

/**
 * OCSF 1.3 Detection Finding events (class_uid 2004), one per finding. An
 * inspection with no findings produces none.
 */
export function toOcsfFindings(result: InspectResult, messages: RuntimeMessage[] = [], ctx: EventContext = {}): Record<string, unknown>[] {
  const time = (ctx.time ?? new Date()).getTime();
  const correlation = randomUUID();
  const digests = messageDigests(messages);
  return result.findings.map((f, i) => ({
    class_uid: 2004,
    class_name: 'Detection Finding',
    category_uid: 2,
    category_name: 'Findings',
    activity_id: 1,
    activity_name: 'Create',
    type_uid: 200401,
    type_name: 'Detection Finding: Create',
    time,
    severity_id: OCSF_SEVERITY[f.severity],
    severity: capital(f.severity),
    confidence_id: OCSF_CONFIDENCE[f.confidence],
    confidence: capital(f.confidence),
    status_id: 1,
    status: 'New',
    action_id: result.blocked ? 2 : 1,
    action: result.blocked ? 'Denied' : 'Allowed',
    disposition_id: result.blocked ? 2 : 1,
    disposition: result.blocked ? 'Blocked' : 'Allowed',
    risk_score: f.riskPoints,
    message: f.title,
    metadata: {
      version: '1.3.0',
      product: { name: 'ContextHound', vendor_name: 'ContextHound', version: VERSION },
      log_name: 'contexthound.guard',
      correlation_uid: correlation,
    },
    finding_info: {
      uid: `${correlation}-${i}`,
      title: f.title,
      desc: f.remediation,
      types: [result.stage === 'output' ? 'LLM output' : 'LLM input'],
      analytic: { uid: f.id, name: f.title, type_id: 1, type: 'Rule' },
    },
    ...(ctx.includeEvidence && { evidences: [{ data: { evidence: f.evidence } }] }),
    unmapped: {
      stage: result.stage,
      inspection_score: result.score,
      guard_action: result.action,
      message_index: f.messageIndex,
      message_role: f.messageRole,
      ...(f.messageIndex >= 0 && digests[f.messageIndex] && { message_sha256: digests[f.messageIndex].sha256 }),
      ...(f.cwe && { cwe: f.cwe }),
      ...(f.atlas && { atlas: f.atlas }),
      ...(f.owasp && { owasp: f.owasp }),
      ...(ctx.service && { service: ctx.service }),
      ...(ctx.environment && { environment: ctx.environment }),
      ...(ctx.sessionId && { session_id: ctx.sessionId }),
      ...(ctx.userId && { user_sha256: sha256(ctx.userId) }),
      ...(ctx.model && { model: ctx.model }),
    },
  }));
}
