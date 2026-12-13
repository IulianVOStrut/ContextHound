import fs from 'fs';
import type { AuditConfig, Confidence, FailOn, SuppressionMode } from '../types.js';
import { CONFIDENCE_LEVELS, FAIL_ON_LEVELS, SUPPRESSION_MODES, checkField } from './schema.js';
import type { FieldSpec } from './schema.js';
import { ConfigError } from './loader.js';

// ── Policy ───────────────────────────────────────────────────────────────────
//
// A policy is a JSON file kept outside the scanned repository (an
// organisation's central repo, a CI secret, a path on the runner) and passed
// with --policy or HOUND_POLICY. It sets a floor: the repository's own config
// and the command line can make the scan stricter than the policy, never
// looser. That stops a pull request from passing the gate by editing
// .contexthoundrc.json, .houndignore or adding a bare hound-disable-file.

export interface Policy {
  /** Highest repo score threshold allowed. */
  threshold?: number;
  /** Loosest fail-on level allowed (medium is stricter than high). */
  failOn?: FailOn;
  /** Highest file score threshold allowed. */
  failFileThreshold?: number;
  /** Highest minConfidence allowed, so a repo cannot hide lower-confidence rules. */
  minConfidence?: Confidence;
  /** Rules that always run and cannot be suppressed. Added to the config's own list. */
  lockedRules?: string[];
  /** Loosest suppression mode allowed. */
  suppressions?: SuppressionMode;
  /** Force failing when a file is only partly scanned. */
  failOnSkipped?: boolean;
  /** Never read the scanned repository's config file or .houndignore. */
  ignoreRepoConfig?: boolean;
  /** false: never apply .houndignore. */
  houndignore?: boolean;
}

export const POLICY_FIELDS: Record<keyof Policy, FieldSpec> = {
  threshold: { kind: 'integer', min: 0, max: 100, description: 'Highest repo score threshold a config may set.' },
  failOn: { kind: 'enum', values: FAIL_ON_LEVELS, description: 'Loosest fail-on level a config may set.' },
  failFileThreshold: { kind: 'integer', min: 0, description: 'Highest file score threshold a config may set.' },
  minConfidence: { kind: 'enum', values: CONFIDENCE_LEVELS, description: 'Highest minConfidence a config may set.' },
  lockedRules: { kind: 'string[]', description: 'Rule IDs or prefix globs that always run and cannot be suppressed.' },
  suppressions: { kind: 'enum', values: SUPPRESSION_MODES, description: 'Loosest inline suppression mode a config may set.' },
  failOnSkipped: { kind: 'boolean', description: 'Fail when a file over maxFileSize was only partly scanned.' },
  ignoreRepoConfig: { kind: 'boolean', description: 'Ignore the scanned repository\'s config file and .houndignore.' },
  houndignore: { kind: 'boolean', description: 'false: never apply .houndignore.' },
};

/** Validate a parsed policy file. Keys starting with "$" or "_" are allowed for $schema and comments. */
export function validatePolicyObject(raw: unknown): string[] {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return ['the policy file must contain a JSON object'];
  }
  const problems: string[] = [];
  for (const [key, value] of Object.entries(raw)) {
    if (key.startsWith('$') || key.startsWith('_')) continue;
    const spec = POLICY_FIELDS[key as keyof Policy];
    if (!spec) {
      problems.push(`unknown policy option "${key}"; allowed: ${Object.keys(POLICY_FIELDS).join(', ')}`);
      continue;
    }
    const problem = checkField(spec, value);
    if (problem) problems.push(`"${key}" ${problem}`);
  }
  return problems;
}

/** Read and validate a policy file. Throws ConfigError on any problem. */
export function loadPolicy(file: string): Policy {
  let raw: unknown;
  try {
    raw = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (err) {
    throw new ConfigError(`could not read policy ${file}: ${(err as Error).message}`);
  }
  const problems = validatePolicyObject(raw);
  if (problems.length > 0) {
    throw new ConfigError(`invalid policy in ${file}:\n${problems.map(p => `  - ${p}`).join('\n')}`);
  }
  return raw as Policy;
}

const rank = <T extends string>(values: readonly T[], value: T | undefined, unset: number): number =>
  value === undefined ? unset : values.indexOf(value);

/**
 * Tighten `config` to the policy. Returns the new config and one line per
 * setting the policy changed, so the CLI can say why the scan is stricter
 * than the repository asked for.
 */
export function applyPolicy(config: AuditConfig, policy: Policy): { config: AuditConfig; changes: string[] } {
  const out: AuditConfig = { ...config };
  const changes: string[] = [];

  if (policy.threshold !== undefined && out.threshold > policy.threshold) {
    changes.push(`threshold lowered from ${out.threshold} to ${policy.threshold}`);
    out.threshold = policy.threshold;
  }

  // FAIL_ON_LEVELS runs critical, high, medium: a higher index is stricter.
  if (policy.failOn !== undefined && rank(FAIL_ON_LEVELS, out.failOn, -1) < rank(FAIL_ON_LEVELS, policy.failOn, -1)) {
    changes.push(`failOn raised from ${out.failOn ?? 'unset'} to ${policy.failOn}`);
    out.failOn = policy.failOn;
  }

  if (policy.failFileThreshold !== undefined && (out.failFileThreshold == null || out.failFileThreshold > policy.failFileThreshold)) {
    changes.push(`failFileThreshold set from ${out.failFileThreshold ?? 'unset'} to ${policy.failFileThreshold}`);
    out.failFileThreshold = policy.failFileThreshold;
  }

  // CONFIDENCE_LEVELS runs low, medium, high: a higher minConfidence hides more rules.
  if (policy.minConfidence !== undefined && rank(CONFIDENCE_LEVELS, out.minConfidence, 0) > rank(CONFIDENCE_LEVELS, policy.minConfidence, 0)) {
    changes.push(`minConfidence lowered from ${out.minConfidence} to ${policy.minConfidence}`);
    out.minConfidence = policy.minConfidence;
  }

  if (policy.lockedRules?.length) {
    out.lockedRules = [...new Set([...(out.lockedRules ?? []), ...policy.lockedRules])];
  }

  if (policy.suppressions !== undefined && rank(SUPPRESSION_MODES, out.suppressions, 0) < rank(SUPPRESSION_MODES, policy.suppressions, 0)) {
    changes.push(`suppressions raised from ${out.suppressions ?? 'any'} to ${policy.suppressions}`);
    out.suppressions = policy.suppressions;
  }

  if (policy.failOnSkipped && !out.failOnSkipped) {
    changes.push('failOnSkipped turned on');
    out.failOnSkipped = true;
  }

  if ((policy.houndignore === false || policy.ignoreRepoConfig) && out.houndignore !== false) {
    changes.push('.houndignore ignored');
    out.houndignore = false;
  }

  return { config: out, changes };
}
