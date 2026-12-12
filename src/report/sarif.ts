import type { ScanResult, Finding, Severity, Confidence } from '../types.js';
import type { Rule } from '../rules/types.js';
import { allRules } from '../rules/index.js';
import { owaspLabel } from '../rules/owasp.js';
import { cweTag, cweLabel, cweUrl, atlasLabel, atlasUrl } from '../rules/taxonomy.js';
import { VERSION } from '../version.js';
import { FINGERPRINT_VERSION } from '../scanner/fingerprint.js';

const INFORMATION_URI = 'https://github.com/IulianVOStrut/ContextHound';

interface SarifLog {
  version: string;
  $schema: string;
  runs: SarifRun[];
}

interface SarifRun {
  tool: { driver: SarifDriver };
  invocations: SarifInvocation[];
  results: SarifResult[];
}

interface SarifDriver {
  name: string;
  version: string;
  semanticVersion: string;
  informationUri: string;
  rules: SarifRule[];
}

interface SarifRule {
  id: string;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  help: { text: string; markdown: string };
  helpUri?: string;
  defaultConfiguration: { level: string };
  properties: {
    tags: string[];
    precision: string;
    'problem.severity': string;
    'security-severity': string;
  };
}

interface SarifResult {
  ruleId: string;
  ruleIndex: number;
  level: string;
  message: { text: string };
  locations: SarifLocation[];
  partialFingerprints?: Record<string, string>;
  /** inSource: silenced by a hound-disable comment in the scanned file. */
  suppressions?: Array<{ kind: 'inSource'; status: 'accepted'; justification?: string; location?: SarifLocation }>;
  properties: { confidence: string; severity: string };
}

interface SarifLocation {
  physicalLocation: {
    artifactLocation: { uri: string; uriBaseId: string };
    region: { startLine: number; endLine: number };
  };
}

interface SarifInvocation {
  executionSuccessful: boolean;
  toolExecutionNotifications: {
    level: string;
    message: { text: string };
    locations?: { physicalLocation: { artifactLocation: { uri: string; uriBaseId: string }; region?: { startLine: number } } }[];
  }[];
}

/** The metadata SARIF needs about a rule, from a Rule or a Finding. */
interface RuleInfo {
  id: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  remediation: string;
  category?: string;
  mitre?: string;
  owasp?: string[];
  cwe?: string[];
  atlas?: string[];
}

function severityToLevel(severity: string): string {
  switch (severity) {
    case 'critical':
    case 'high': return 'error';
    case 'medium': return 'warning';
    default: return 'note';
  }
}

/**
 * CVSS-style score GitHub code scanning uses to label alerts Critical (9.0+),
 * High (7.0-8.9), Medium (4.0-6.9) or Low.
 */
function securitySeverity(severity: string): string {
  switch (severity) {
    case 'critical': return '9.5';
    case 'high': return '8.0';
    case 'medium': return '5.5';
    default: return '3.0';
  }
}

function mitreUri(mitre: string): string {
  return `https://attack.mitre.org/techniques/${mitre.replace('.', '/')}`;
}

function toSarifRule(info: RuleInfo): SarifRule {
  const tags = ['security', 'prompt-injection'];
  if (info.category) tags.push(info.category);
  if (info.mitre) tags.push(`attack:${info.mitre}`);
  for (const id of info.owasp ?? []) tags.push(`owasp:${id}`);
  for (const id of info.cwe ?? []) tags.push(cweTag(id));
  for (const id of info.atlas ?? []) tags.push(`atlas:${id}`);

  const markdown = [
    `**${info.id}: ${info.title}**`,
    '',
    `Severity: ${info.severity}. Confidence: ${info.confidence}.`,
    '',
    `**Remediation:** ${info.remediation}`,
    ...(info.mitre ? ['', `MITRE ATT&CK: [${info.mitre}](${mitreUri(info.mitre)})`] : []),
    ...(info.owasp?.length ? ['', `OWASP: ${info.owasp.map(owaspLabel).join(', ')}`] : []),
    ...(info.cwe?.length ? ['', `CWE: ${info.cwe.map(id => `[${cweLabel(id)}](${cweUrl(id)})`).join(', ')}`] : []),
    ...(info.atlas?.length ? ['', `MITRE ATLAS: ${info.atlas.map(id => `[${atlasLabel(id)}](${atlasUrl(id)})`).join(', ')}`] : []),
    '',
    `Run \`hound explain ${info.id}\` for details and the suppression comment.`,
  ].join('\n');

  return {
    id: info.id,
    name: info.id,
    shortDescription: { text: info.title },
    fullDescription: { text: `${info.title}. ${info.remediation}` },
    help: { text: `${info.title}. Remediation: ${info.remediation}`, markdown },
    ...(info.mitre && { helpUri: mitreUri(info.mitre) }),
    defaultConfiguration: { level: severityToLevel(info.severity) },
    properties: {
      tags,
      precision: info.confidence,
      'problem.severity': info.severity,
      'security-severity': securitySeverity(info.severity),
    },
  };
}

/**
 * Build a SARIF 2.1.0 log. `driver.rules` lists every rule in `rules` (all
 * built-in rules by default) so code scanning can show rule help for any
 * alert, plus any rule that only appears in findings, such as plugin rules.
 */
export function buildSarifReport(result: ScanResult, rules: readonly Rule[] = allRules): string {
  const descriptors: SarifRule[] = [];
  const indexById = new Map<string, number>();
  const add = (info: RuleInfo) => {
    if (indexById.has(info.id)) return;
    indexById.set(info.id, descriptors.length);
    descriptors.push(toSarifRule(info));
  };
  for (const rule of rules) add(rule);
  for (const finding of result.allFindings) add(finding);
  for (const finding of result.suppressedFindings ?? []) add(finding);

  const toResult = (f: Finding): SarifResult => ({
    ruleId: f.id,
    ruleIndex: indexById.get(f.id) as number,
    level: severityToLevel(f.severity),
    message: { text: `${f.title}: ${f.evidence}` },
    locations: [{
      physicalLocation: {
        artifactLocation: {
          uri: f.file.replace(/\\/g, '/'),
          uriBaseId: '%SRCROOT%',
        },
        region: {
          startLine: f.lineStart,
          endLine: f.lineEnd,
        },
      },
    }],
    ...(f.fingerprint && { partialFingerprints: { [FINGERPRINT_VERSION]: f.fingerprint } }),
    properties: { confidence: f.confidence, severity: f.severity },
  });
  // Suppressed findings are reported too, marked as suppressed in source, so
  // code scanning and auditors can see what was silenced and why.
  const results: SarifResult[] = [
    ...result.allFindings.map(toResult),
    ...(result.suppressedFindings ?? []).map(f => ({
      ...toResult(f),
      suppressions: [{
        kind: 'inSource' as const,
        status: 'accepted' as const,
        ...(f.suppression.justification && { justification: f.suppression.justification }),
        location: {
          physicalLocation: {
            artifactLocation: { uri: f.file.replace(/\\/g, '/'), uriBaseId: '%SRCROOT%' },
            region: { startLine: f.suppression.line, endLine: f.suppression.line },
          },
        },
      }],
    })),
  ];

  const notifications: SarifInvocation['toolExecutionNotifications'] = (result.skippedFiles ?? []).map(s => ({
    level: 'warning',
    message: {
      text: s.scannedBytes !== undefined
        ? `Partly scanned ${s.file}: ${s.size} bytes is over the maxFileSize limit, so only the first and last ${s.scannedBytes} bytes were scanned.`
        : `Skipped ${s.file}: ${s.size} bytes is over the maxFileSize limit.`,
    },
    locations: [{ physicalLocation: { artifactLocation: { uri: s.file.replace(/\\/g, '/'), uriBaseId: '%SRCROOT%' } } }],
  }));
  for (const i of result.ignoredSuppressions ?? []) {
    notifications.push({
      level: 'warning',
      message: { text: `Ignored the inline suppression at ${i.file}:${i.line} (${i.why}).` },
      locations: [{ physicalLocation: { artifactLocation: { uri: i.file.replace(/\\/g, '/'), uriBaseId: '%SRCROOT%' }, region: { startLine: i.line } } }],
    });
  }
  if (result.suppressedCount) {
    notifications.push({
      level: 'note',
      message: { text: `${result.suppressedCount} finding(s) suppressed by inline hound-disable comments.` },
    });
  }

  const log: SarifLog = {
    version: '2.1.0',
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    runs: [{
      tool: {
        driver: {
          name: 'ContextHound',
          version: VERSION,
          semanticVersion: VERSION,
          informationUri: INFORMATION_URI,
          rules: descriptors,
        },
      },
      invocations: [{ executionSuccessful: true, toolExecutionNotifications: notifications }],
      results,
    }],
  };

  return JSON.stringify(log, null, 2);
}
