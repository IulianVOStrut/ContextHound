import type { RuleMatch } from './types.js';
import type { ExtractedPrompt } from '../scanner/extractor.js';
import { lex } from './flow/lexer.js';
import { RUNS_SHELL } from './flow/catalog.js';

/** Longest text looked at for one call: many calls must not each read a whole file. */
const MAX_SPAN = 2000;
const MAX_EVIDENCE = 300;

const START_PROCESS = /\bgetRuntime\s{0,40}\(\s{0,40}\)\s{0,40}\.\s{0,40}exec\s{0,40}\(|(?:(?<![.\w])|(?<=\bjava\.lang\.))ProcessBuilder\s{0,40}\(/g;
const RUNTIME_VARIABLE = /\b(\w{1,60})(?:\s{0,40}:\s{0,40}Runtime)?\s{0,40}=\s{0,40}(?:java\.lang\.)?Runtime\s{0,40}\.\s{0,40}getRuntime\s{0,40}\(\s{0,40}\)(?!\s{0,40}[.!?])/g;
const LIST = /^\s{0,200}(?:arrayOf|listOf|mutableListOf)\s{0,40}\(/;
/** After `-c` one argument is the command; after `/c` the rest of the line is. */
const SHELL_FLAG = /["'](?:-\w{0,3}c|-Command|\/[ck])["']/i;
const ESCAPING_CALL = /\b\w{0,40}(?:quote|escape|saniti[sz]e)\w{0,40}\s{0,10}\([^()]{0,200}\)/gi;

/**
 * Kotlin calls that start a process from a string with a variable in it:
 * `getRuntime().exec("ls $dir")`, `ProcessBuilder("sh", "-c", "ls $dir")`.
 * A list of arguments without a shell is safe, so it is not reported.
 */
export function kotlinShellMatches(prompt: ExtractedPrompt): RuleMatch[] {
  const text = prompt.text;
  if (!/getRuntime|ProcessBuilder/.test(text)) return [];
  const { code, strings } = lex(text, 'kt');
  const literalEnd = new Map(strings.map(s => [s.start, s.end]));

  // String contents are blank in `code`; only interpolated expressions remain.
  const interpolated = (from: number, to: number): boolean =>
    /[A-Za-z_]/.test(code.slice(from, Math.min(to, from + MAX_SPAN)).replace(ESCAPING_CALL, ''));

  /** Whether the argument at `from` is such a string, or a variable that was just given one. */
  const builtFromVariable = (from: number, to: number, before: number): boolean => {
    const start = from + (/^\s*/.exec(code.slice(from, to))?.[0].length ?? 0);
    const end = literalEnd.get(start);
    if (end !== undefined) return interpolated(start, Math.min(end, to));
    const name = /^(\w{1,60})\s*$/.exec(code.slice(start, to))?.[1];
    if (!name) return false;
    let windowStart = before;
    const earliest = Math.max(0, before - MAX_SPAN);
    for (let lines = 0; windowStart > earliest && lines < 6; windowStart--) if (code[windowStart - 1] === '\n') lines++;
    // A variable of the same name in the function above is another variable.
    windowStart += [...code.slice(windowStart, before).matchAll(/\bfun\s/g)].pop()?.index ?? 0;
    // The last assignment counts, whatever it is; `f(name = ...)` and `other.name = ...` are not one.
    const assigned = [...code.slice(windowStart, before).matchAll(new RegExp(`(?<![.\\w])${name}(?:\\s{0,10}:\\s{0,10}String\\??)?\\s{0,10}=(?!=)\\s{0,40}`, 'g'))]
      .filter(m => !/[(,]\s{0,40}$/.test(code.slice(Math.max(0, windowStart + m.index - 41), windowStart + m.index)))
      .pop();
    if (!assigned) return false;
    const at = windowStart + assigned.index + assigned[0].length;
    const valueEnd = literalEnd.get(at);
    return valueEnd !== undefined && interpolated(at, valueEnd);
  };

  const calls = [...code.matchAll(START_PROCESS)].map(m => ({ at: m.index, open: m.index + m[0].length, builder: m[0].startsWith('P') }));
  for (const name of new Set([...code.matchAll(RUNTIME_VARIABLE)].slice(0, 20).map(m => m[1]))) {
    for (const m of code.matchAll(new RegExp(`(?<![.\\w])${name}\\s{0,40}\\.\\s{0,40}exec\\s{0,40}\\(`, 'g'))) {
      calls.push({ at: m.index, open: m.index + m[0].length, builder: false });
    }
  }
  calls.sort((a, b) => a.at - b.at);

  const matches: RuleMatch[] = [];
  let line = prompt.lineStart;
  let lineAt = 0;
  let lineEnd = text.indexOf('\n');
  for (const call of calls) {
    let args = splitArguments(code, call.open);
    const list = LIST.exec(code.slice(call.open, args[0].to));
    if (list) args = splitArguments(code, call.open + list[0].length);

    let dangerous = false;
    if (!list && !call.builder) {
      dangerous = builtFromVariable(args[0].from, args[0].to, call.at);
    } else {
      const source = args.map(a => text.slice(a.from, a.to));
      const flag = source.findIndex(a => SHELL_FLAG.test(a));
      if (flag > 0 && RUNS_SHELL.test(source.slice(0, flag).join(','))) {
        const commands = args.slice(flag + 1, source[flag].includes('/') ? undefined : flag + 2);
        dangerous = commands.some(a => builtFromVariable(a.from, a.to, call.at));
      }
    }
    if (!dangerous) continue;

    for (; lineEnd !== -1 && lineEnd < call.at; lineEnd = text.indexOf('\n', lineAt)) { lineAt = lineEnd + 1; line++; }
    if (matches[matches.length - 1]?.lineStart === line) continue;
    matches.push({ evidence: text.slice(lineAt, lineEnd === -1 ? undefined : lineEnd).trim().slice(0, MAX_EVIDENCE), lineStart: line, lineEnd: line });
  }
  return matches;
}

/** The arguments of the call whose `(` ends at `open`, up to the matching `)`. */
function splitArguments(code: string, open: number): Array<{ from: number; to: number }> {
  const args: Array<{ from: number; to: number }> = [];
  const limit = Math.min(code.length, open + MAX_SPAN);
  let depth = 0;
  let from = open;
  let i = open;
  for (; i < limit; i++) {
    const c = code[i];
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') { if (depth-- === 0) break; }
    else if (c === ',' && depth === 0) { args.push({ from, to: i }); from = i + 1; }
  }
  args.push({ from, to: i });
  return args;
}
