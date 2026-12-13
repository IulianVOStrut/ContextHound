export type Severity = 'low' | 'medium' | 'high' | 'critical';
export type Confidence = 'low' | 'medium' | 'high';
export type OutputFormat = 'console' | 'json' | 'sarif' | 'github-annotations' | 'markdown' | 'jsonl' | 'html' | 'csv' | 'junit';
export type FailOn = 'critical' | 'high' | 'medium';
/**
 * Which inline `hound-disable` comments are honoured, from loosest to strictest:
 * any; require-rule (must name rule IDs); require-reason (rule IDs and a
 * `-- reason`); none (inline suppressions are ignored).
 */
export type SuppressionMode = 'any' | 'require-rule' | 'require-reason' | 'none';

export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  evidence: string;
  file: string;
  lineStart: number;
  lineEnd: number;
  remediation: string;
  riskPoints: number;
  mitre?: string;
  /** OWASP LLM Top 10 and Agentic Top 10 IDs, e.g. ["LLM01", "ASI01"]. */
  owasp?: string[];
  /** CWE IDs, e.g. ["CWE-1427"]. */
  cwe?: string[];
  /** MITRE ATLAS technique IDs, e.g. ["AML.T0051.001"]. */
  atlas?: string[];
  /** Stable identity used by baselines and SARIF partialFingerprints. */
  fingerprint?: string;
}

export interface FileResult {
  file: string;
  findings: Finding[];
  fileScore: number;
}

export interface ScanResult {
  repoScore: number;
  scoreLabel: 'low' | 'medium' | 'high' | 'critical';
  files: FileResult[];
  allFindings: Finding[];
  threshold: number;
  passed: boolean;
  fileThresholdBreached?: boolean;
  /** Number of findings silenced by inline suppression comments. */
  suppressedCount?: number;
  /** Suppression directives that never matched a finding (dead suppressions). */
  unusedSuppressions?: UnusedSuppression[];
  /** Why the scan failed its gates; absent when it passed. */
  failures?: ScanFailure[];
  /** Files over `maxFileSize`: only their first and last bytes were scanned. */
  skippedFiles?: SkippedFile[];
  /** Inline suppressions not honoured because they break the suppression mode. */
  ignoredSuppressions?: IgnoredSuppression[];
  /**
   * Findings silenced by inline hound-disable comments, kept so they can be
   * audited: SARIF reports them with an inSource suppression. They do not
   * count towards scores or gates.
   */
  suppressedFindings?: SuppressedFinding[];
}

export interface SuppressedFinding extends Finding {
  suppression: {
    /** Line of the hound-disable comment. */
    line: number;
    /** Text after `--` in the comment, if any. */
    justification?: string;
  };
}

export interface ScanFailure {
  /** threshold, file-threshold and skipped exit with 2, fail-on with 3. */
  kind: 'threshold' | 'file-threshold' | 'fail-on' | 'skipped';
  message: string;
}

export interface SkippedFile {
  file: string;
  size: number;
  reason: 'max-file-size';
  /** Bytes actually scanned (the head and tail of the file); the middle was not. */
  scannedBytes?: number;
}

export interface IgnoredSuppression {
  file: string;
  line: number;
  ruleIds: string[] | null;
  reason?: string;
  /** Why the directive was not honoured. */
  why: 'suppressions-disabled' | 'missing-rule-ids' | 'missing-reason';
}

export interface UnusedSuppression {
  file: string;
  line: number;
  ruleIds: string[] | null;
  reason?: string;
}

export interface AuditConfig {
  include: string[];
  exclude: string[];
  threshold: number;
  formats: OutputFormat[];
  out?: string;
  maxFindings?: number;
  /** Files larger than this many bytes are only scanned at their head and tail (and reported). 0 disables the limit. */
  maxFileSize?: number;
  failOn?: FailOn;
  verbose: boolean;
  excludeRules?: string[];
  includeRules?: string[];
  minConfidence?: Confidence;
  failFileThreshold?: number;
  concurrency?: number;
  cache?: boolean;
  baseline?: string;
  plugins?: string[];
  /** When true, scan only files changed vs. this git ref (PR-gate mode). */
  diff?: string;
  /** When true, report inline suppression directives that matched nothing. */
  reportUnusedSuppressions?: boolean;
  /** Skip files git ignores (default true). */
  gitignore?: boolean;
  /**
   * Load the `plugins` files. Plugins are JavaScript and run with the
   * scanner's privileges, so they load only when the caller opts in: a config
   * file inside the scanned repository can never enable this on its own.
   */
  allowPlugins?: boolean;
  /** Apply `.houndignore` from the scan directory (default true). */
  houndignore?: boolean;
  /**
   * Rule IDs or prefix globs that always run: excludeRules, includeRules,
   * minConfidence and inline suppressions cannot turn them off.
   */
  lockedRules?: string[];
  /** Which inline suppression comments are honoured (default any). */
  suppressions?: SuppressionMode;
  /** Fail (exit 2) when any file was over maxFileSize and only partly scanned. */
  failOnSkipped?: boolean;
}
