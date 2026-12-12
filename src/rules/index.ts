import type { Rule } from './types.js';
import { injectionRules } from './injection.js';
import { exfiltrationRules } from './exfiltration.js';
import { jailbreakRules } from './jailbreak.js';
import { unsafeToolsRules } from './unsafeTools.js';
import { commandInjectionRules } from './commandInjection.js';
import { ragRules } from './rag.js';
import { encodingRules } from './encoding.js';
import { outputHandlingRules } from './outputHandling.js';
import { multimodalRules } from './multimodal.js';
import { skillsRules } from './skills.js';
import { agenticRules } from './agentic.js';
import { mcpRules } from './mcp.js';
import { agentConfigRules } from './agentConfig.js';
import { supplyChainRules } from './supplyChain.js';
import { dosRules } from './dos.js';
import { persistenceRules } from './persistence.js';
import { taintRules } from './taint.js';
import { OWASP_BY_RULE } from './owasp.js';
import { CWE_BY_RULE, ATLAS_BY_RULE } from './taxonomy.js';

export const allRules: Rule[] = [
  ...injectionRules,
  ...exfiltrationRules,
  ...jailbreakRules,
  ...unsafeToolsRules,
  ...commandInjectionRules,
  ...ragRules,
  ...encodingRules,
  ...outputHandlingRules,
  ...multimodalRules,
  ...skillsRules,
  ...agenticRules,
  ...mcpRules,
  ...agentConfigRules,
  ...supplyChainRules,
  ...dosRules,
  ...persistenceRules,
  ...taintRules,
];

for (const rule of allRules) {
  if (!rule.owasp && OWASP_BY_RULE[rule.id]) rule.owasp = OWASP_BY_RULE[rule.id];
  if (!rule.cwe && CWE_BY_RULE[rule.id]) rule.cwe = CWE_BY_RULE[rule.id];
  if (!rule.atlas && ATLAS_BY_RULE[rule.id]) rule.atlas = ATLAS_BY_RULE[rule.id];
}

export { injectionRules, exfiltrationRules, jailbreakRules, unsafeToolsRules, commandInjectionRules, ragRules, encodingRules, outputHandlingRules, multimodalRules, skillsRules, agenticRules, mcpRules, agentConfigRules, supplyChainRules, dosRules, persistenceRules, taintRules };
export type { Rule, RuleMatch } from './types.js';
export { calcRiskPoints, ruleToFinding } from './types.js';
export { OWASP_CATEGORIES, OWASP_BY_RULE, owaspLabel } from './owasp.js';
export { CWE_BY_RULE, ATLAS_BY_RULE, CWE_NAMES, ATLAS_TECHNIQUES, cweLabel, atlasLabel, cweUrl, atlasUrl } from './taxonomy.js';
export { scoreMitigations, mitigationReductionFor } from './mitigation.js';
