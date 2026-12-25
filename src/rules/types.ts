import type { Finding, Severity, Confidence } from '../types.js';
import type { ExtractedPrompt } from '../scanner/extractor.js';
import { maskSecrets } from './secrets.js';

export interface RuleMatch {
  evidence: string;
  lineStart: number;
  lineEnd: number;
}

export interface Rule {
  id: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  category: 'injection' | 'exfiltration' | 'jailbreak' | 'unsafe-tools' | 'multimodal' | 'skills' | 'agentic' | 'mcp' | 'supply-chain' | 'dos' | 'persistence';
  mitre?: string;
  /** OWASP LLM Top 10 (LLM01-LLM10) and Agentic Top 10 (ASI01-ASI10) IDs. */
  owasp?: string[];
  /** CWE IDs, e.g. ["CWE-1427"]. Assigned from rules/taxonomy.ts. */
  cwe?: string[];
  /** MITRE ATLAS technique IDs, e.g. ["AML.T0051.001"]. Assigned from rules/taxonomy.ts. */
  atlas?: string[];
  remediation: string;
  /**
   * Also run on general documentation (README, changelogs, datasets), not just
   * prompt files and code. Only for rules whose match is suspicious in any text:
   * hidden characters, real secret values, hidden instructions.
   */
  docs?: boolean;
  /**
   * Run only on agent and MCP configuration files (the whole-file `config`
   * prompts), and on nothing else. Other rules never see those prompts.
   */
  configFiles?: boolean;
  /**
   * Safe automatic fix for one reported line: returns the corrected line.
   * Only for changes that cannot alter program behaviour, such as removing
   * invisible characters. Used by `hound fix`.
   */
  fix?(line: string): string;
  check(prompt: ExtractedPrompt, filePath: string): RuleMatch[];
}

/**
 * Signs that a source file talks to an LLM: provider SDKs, chat completion
 * calls or prompt-building. Rules about handling model output use it so they
 * do not fire on ordinary code (a config loader calling JSON.parse(text)).
 */
export const LLM_CONTEXT =
  /(?:openai|anthropic|gemini|mistral|cohere|ollama|bedrock|langchain|llamaindex|\.chat\.completions|\.messages\.create|\.responses\.create|generateText|streamText|generateObject|createCompletion|chatCompletion|\bcompletion\b|\bllm\b|systemPrompt|messages\s*(?:\??\.\s*)?push)/i;

/** The first line of `prompt` matching `pattern`, as a RuleMatch, or null. */
export function firstMatchingLine(prompt: ExtractedPrompt, pattern: RegExp): RuleMatch | null {
  const lines = prompt.text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    if (pattern.test(lines[i])) {
      return { evidence: lines[i].trim(), lineStart: prompt.lineStart + i, lineEnd: prompt.lineStart + i };
    }
  }
  return null;
}

/**
 * Lines where `then` matches somewhere after the first match of `first`, or that
 * match `or`. The same lines as /first.*then/, which rescans the rest of the
 * line from every `first` and so takes quadratic time on "rm rm rm ...".
 */
export function matchInOrder(prompt: ExtractedPrompt, first: RegExp, then: RegExp, or?: RegExp): RuleMatch[] {
  const after = new RegExp(then.source, `${then.flags}g`);
  const results: RuleMatch[] = [];
  prompt.text.split('\n').forEach((line, i) => {
    const m = first.exec(line);
    after.lastIndex = m ? m.index + m[0].length : 0;
    if ((m && after.test(line)) || or?.test(line)) {
      results.push({ evidence: line.trim(), lineStart: prompt.lineStart + i, lineEnd: prompt.lineStart + i });
    }
  });
  return results;
}

/** Escape text for literal use inside a RegExp built from scanned content. */
export function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

const SEVERITY_WEIGHTS: Record<Severity, number> = {
  low: 5,
  medium: 15,
  high: 30,
  critical: 50,
};

const CONFIDENCE_MULTIPLIERS: Record<Confidence, number> = {
  low: 0.5,
  medium: 0.75,
  high: 1.0,
};

export function calcRiskPoints(severity: Severity, confidence: Confidence): number {
  return Math.round(SEVERITY_WEIGHTS[severity] * CONFIDENCE_MULTIPLIERS[confidence]);
}

export function ruleToFinding(rule: Rule, match: RuleMatch, filePath: string): Finding {
  return {
    id: rule.id,
    title: rule.title,
    severity: rule.severity,
    confidence: rule.confidence,
    // Every rule's evidence is masked, not only the secret rules': a jailbreak
    // or injection line can carry a credential too, and evidence ends up in
    // SARIF uploads, PR comments and SIEM events.
    evidence: maskSecrets(match.evidence).slice(0, 200),
    file: filePath,
    lineStart: match.lineStart,
    lineEnd: match.lineEnd,
    remediation: rule.remediation,
    riskPoints: calcRiskPoints(rule.severity, rule.confidence),
    ...(rule.mitre !== undefined && { mitre: rule.mitre }),
    ...(rule.owasp?.length && { owasp: rule.owasp }),
    ...(rule.cwe?.length && { cwe: rule.cwe }),
    ...(rule.atlas?.length && { atlas: rule.atlas }),
  };
}
