import { extname } from '../filePath.js';
import type { RuleMatch } from '../types.js';
import type { ExtractedPrompt } from '../../scanner/extractor.js';
import { analyzeFlows, type Flow } from './analyze.js';
import { languageOf } from './lexer.js';

const MAX_EVIDENCE = 300;

// Several rules ask about the same file one after another: keep the last answer.
let last: { text: string; language: string; flows: Flow[] } | null = null;

/**
 * Lines of a source file where one of the given flows arrives. Empty for text
 * that is not a whole source file, and for languages the tracker does not read.
 */
export function flowMatches(prompt: ExtractedPrompt, filePath: string, types: Array<Flow['type']>): Array<RuleMatch & { offset: number }> {
  if (prompt.kind !== 'code-block') return [];
  const language = languageOf(extname(filePath));
  if (!language) return [];
  if (last === null || last.text !== prompt.text || last.language !== language) {
    last = { text: prompt.text, language, flows: analyzeFlows(prompt.text, language).sort((a, b) => a.offset - b.offset) };
  }

  const matches: Array<RuleMatch & { offset: number }> = [];
  let line = prompt.lineStart;
  let at = 0;
  let reported = -1;
  for (const flow of last.flows) {
    if (!types.includes(flow.type)) continue;
    for (let nl = prompt.text.indexOf('\n', at); nl !== -1 && nl < flow.offset; nl = prompt.text.indexOf('\n', at)) { at = nl + 1; line++; }
    if (line === reported) continue;
    reported = line;
    const end = prompt.text.indexOf('\n', flow.offset);
    const evidence = prompt.text.slice(at, end === -1 ? undefined : end).trim();
    matches.push({ evidence: evidence.slice(0, MAX_EVIDENCE), lineStart: line, lineEnd: line, offset: flow.offset });
  }
  return matches;
}
