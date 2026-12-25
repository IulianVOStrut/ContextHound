// `context-hound/rules`: the rule engine without the command line, the config
// loader or any file access, for tools that bring their own text. Like
// `context-hound/runtime`, it must not import Node modules, directly or not, so
// that it can be bundled for a browser (tests/browser.test.ts checks this).

export { allRules, OWASP_CATEGORIES, owaspLabel, cweLabel, cweUrl, atlasLabel, atlasUrl } from './index.js';
export { analyzePrompt, matchesFilter, combineRisk, scoreFile, scoreLabel } from '../scoring/index.js';
export { normalise } from '../scanner/normalise.js';
export { maskSecrets } from './secrets.js';

export type { Rule, RuleMatch } from './types.js';
export type { ExtractedPrompt } from '../scanner/extractor.js';
export type { Finding, Severity, Confidence } from '../types.js';
