import type { Severity, Confidence } from '../types.js';
import type { Rule } from '../rules/index.js';

/**
 * One content block, in the shapes the major chat APIs use. Text is read from
 * `text` (OpenAI and Anthropic text blocks, Responses API input_text and
 * output_text), from nested `content` (Anthropic tool_result), from tool call
 * arguments (`input`, `arguments`) and from text documents (`source.data`).
 * Images carry no text and are skipped.
 */
export interface ContentPart {
  type: 'text' | 'image_url' | 'image' | 'input_text' | 'output_text' | 'tool_result' | 'tool_use' | 'document' | (string & {});
  text?: string;
  image_url?: { url: string };
  /** Anthropic tool_result: a string or nested blocks. */
  content?: string | ContentPart[];
  /** Anthropic tool_use input. */
  input?: unknown;
  /** Function call arguments (usually a JSON string). */
  arguments?: unknown;
  /** Anthropic document block. */
  source?: { type?: string; data?: unknown; content?: string | ContentPart[]; [key: string]: unknown };
  /** Anthropic document context. */
  context?: string;
  [key: string]: unknown;
}

/** OpenAI-style tool call on an assistant message. */
export interface RuntimeToolCall {
  type?: string;
  function?: { name?: string; arguments?: unknown };
  [key: string]: unknown;
}

export interface RuntimeMessage {
  role: 'system' | 'developer' | 'user' | 'assistant' | 'tool' | 'function';
  /** null is allowed for assistant messages that only carry tool calls. */
  content: string | ContentPart[] | null;
  /** OpenAI Chat Completions tool calls; their arguments are inspected too. */
  tool_calls?: RuntimeToolCall[];
  /** Legacy OpenAI function call. */
  function_call?: { name?: string; arguments?: unknown };
}

export interface RuntimeFinding {
  id: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  evidence: string;
  remediation: string;
  riskPoints: number;
  /** Zero-based index of the message in the array that triggered this finding; -1 for model output. */
  messageIndex: number;
  /** Role of that message ('system' | 'developer' | 'user' | 'assistant' | 'tool' | 'function'), or 'output'. */
  messageRole: string;
  /** CWE, MITRE ATLAS and OWASP IDs of the rule, for SIEM enrichment. */
  cwe?: string[];
  atlas?: string[];
  owasp?: string[];
}

export type GuardAction = 'block' | 'warn' | 'log' | 'allow';

export interface GuardPolicy {
  /** Action to take when a finding of this severity is found. Defaults to 'allow'. */
  critical?: GuardAction;
  high?: GuardAction;
  medium?: GuardAction;
  low?: GuardAction;
  /** Block if the aggregate score meets or exceeds this value (0 to 100). */
  blockThreshold?: number;
  /** Skip findings below this confidence level. */
  minConfidence?: Confidence;
  /** Rule IDs (or prefix globs like 'JBK*') to skip entirely. */
  excludeRules?: string[];
  /**
   * If set, only these rule IDs (or prefix globs) are run. Defaults to
   * RUNTIME_DEFAULT_RULES, the rules that apply to message content; the
   * static code rules (CMD, OUT, AGT, MCP, ...) are not meaningful on chat text.
   */
  includeRules?: string[];
}

export interface InspectResult {
  /** What was inspected: the messages sent to the model, or what it returned. */
  stage: 'input' | 'output';
  findings: RuntimeFinding[];
  /** Aggregate risk score (0-100), combined the same way as scan scores. */
  score: number;
  scoreLabel: 'low' | 'medium' | 'high' | 'critical';
  blocked: boolean;
  /** The strongest policy action the findings triggered: block, warn, log or allow. */
  action: GuardAction;
  /** Wall-clock time the inspection took in milliseconds. */
  durationMs: number;
}

/** Checks on what the model returns, run by inspectOutput() and by wrap(). */
export interface OutputGuardOptions {
  /** Inspect the value wrap() returns (default true). inspectOutput() always runs. */
  enabled?: boolean;
  /**
   * Hosts model output may load images from; subdomains match. When set, any
   * other image host is a finding (RTO-002) and allowed hosts are never
   * reported as data beacons. Unset: only images whose URL carries data are.
   */
  allowedImageHosts?: string[];
  /** Unique strings planted in the system prompt; one in the output means it leaked (RTO-006). */
  canaries?: string[];
  /** Report output that repeats the system or developer messages (RTO-005). Default true. */
  detectPromptLeak?: boolean;
  /** Policy for output findings. Defaults to the guard's policy. */
  policy?: GuardPolicy;
  /**
   * Turn wrap()'s return value into text. The default understands strings,
   * OpenAI Chat Completions and Responses API results, Anthropic messages and
   * `{ text }` results; streams are not inspected.
   */
  extract?: (result: unknown) => string | undefined;
}

export interface GuardConfig {
  /**
   * What to do with findings. Defaults to DEFAULT_GUARD_POLICY (block
   * critical, warn on high). Pass `{}` to inspect without ever blocking.
   */
  policy?: GuardPolicy;
  /** Called after every inspection, regardless of action. */
  onInspect?: (result: InspectResult, messages: RuntimeMessage[]) => void;
  /** Called only when the guard blocks a call. */
  onBlock?: (result: InspectResult, messages: RuntimeMessage[]) => void;
  /**
   * File-extension hint used to steer language-specific rules.
   * Defaults to 'ts'. Set to 'py' when inspecting Python agent calls.
   */
  languageHint?: 'ts' | 'js' | 'py' | 'go' | 'rs' | 'java' | 'php';
  /** Checks on model output. */
  output?: OutputGuardOptions;
  /** Additional custom rules to run alongside the built-in rules. */
  extraRules?: Rule[];
}

export class HoundBlockedError extends Error {
  constructor(
    public readonly result: InspectResult,
    public readonly messages: RuntimeMessage[],
  ) {
    super(
      `HoundGuard blocked${result.stage === 'output' ? ' model output' : ''}: score=${result.score}, findings=${result.findings.length}`,
    );
    this.name = 'HoundBlockedError';
  }
}
