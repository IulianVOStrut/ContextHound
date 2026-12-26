import type { RuleMatch } from './types.js';
import type { ExtractedPrompt } from '../scanner/extractor.js';
import { lex } from './flow/lexer.js';
import { RUNS_SHELL } from './flow/catalog.js';

/** Longest text looked at for one call: many calls must not each read a whole file. */
const MAX_SPAN = 2000;
const MAX_EVIDENCE = 300;

const START_PROCESS = /\bgetRuntime\s{0,40}\(\s{0,40}\)\s{0,40}\.\s{0,40}exec\s{0,40}\(|(?:(?<![.\w])|(?<=\bjava\.lang\.))ProcessBuilder\s{0,40}\(/g;
const RUNTIME_VARIABLE = /\b(\w{1,60})(?:\s{0,40}:\s{0,40}Runtime)?\s{0,40}=\s{0,40}(?:java\.lang\.)?Runtime\s{0,40}\.\s{0,40}getRuntime\s{0,40}\(\s{0,40}\)(?!\s{0,40}[.!?])/g;
/** The start of a list of arguments, up to and including its bracket. */
const LIST = /^\s{0,200}(?:(?:arrayOf|listOf|mutableListOf|(?:List|Stream)\s{0,10}\.\s{0,10}of|Arrays\s{0,10}\.\s{0,10}asList)\s{0,40}\(|new\s{1,40}String\s{0,10}\[\s{0,10}\]\s{0,40}\{|\{)/;
/** After `-c` one argument is the command; after `/c` the rest of the line is. */
const SHELL_FLAG = /["'](?:-\w{0,3}c|-Command|\/[ck])["']/i;
/** Where a method starts. A variable of the same name before it is another variable. */
const FUNCTION_START = {
  kt: /\bfun\s/g,
  java: /\b(?:void|int|long|boolean|[A-Z]\w{0,40}(?:<[^<>\n]{0,60}>)?(?:\[\])?)\s{1,10}\w{1,60}\s{0,10}\((?:[^()]|\([^()]{0,80}\)){0,300}\)\s{0,10}(?:throws\s[\w.,\s]{1,100})?\{/g,
};

/** Parts of a command that cannot carry a shell command of their own. */
const HARMLESS = [
  /(?:\w{1,60}\s{0,4}\.\s{0,4}){0,4}\w{0,40}(?:quote|escape|saniti[sz]e|parseInt|parseLong|toInt|toLong|(?:Integer|Long)\s{0,4}\.\s{0,4}valueOf)\w{0,40}\s{0,10}\((?:[^()]|\([^()]{0,80}\)){0,200}\)/gi,
  /\bFile\s{0,4}\.\s{0,4}(?:pathS|s)eparator(?:Char)?\b|\bSystem\s{0,4}\.\s{0,4}lineSeparator\s{0,4}\(\s{0,4}\)/g,
  // Constants: DIR, Config.DIR
  /(?<![\w.])(?:\w{1,60}\.){0,4}[A-Z][A-Z0-9_]{1,60}\b(?!\s{0,4}[.(\w])/g,
  // (verbose ? "-v" : "-q")
  /\([^()"]{1,200}\?\s{0,10}"[^"]{0,200}"\s{0,10}:\s{0,10}"[^"]{0,200}"\s{0,10}\)/g,
];

interface Span { from: number; to: number }

/**
 * Java and Kotlin calls that start a process from a string with a variable in it:
 * `getRuntime().exec("ls " + dir)`, `ProcessBuilder("sh", "-c", "ls $dir")`.
 * A list of arguments without a shell is safe, so it is not reported.
 */
export function jvmShellMatches(prompt: ExtractedPrompt, language: 'java' | 'kt'): RuleMatch[] {
  const text = prompt.text;
  if (!/getRuntime|ProcessBuilder/.test(text)) return [];
  const { code, strings } = lex(text, language);
  const literalEnd = new Map(strings.map(s => [s.start, s.end]));

  const skipSpace = (from: number, to: number): number => {
    while (from < to && /\s/.test(code[from])) from++;
    return from;
  };

  // String contents are blank in `code`; only interpolated expressions remain.
  const hasVariable = (from: number, to: number): boolean => {
    let rest = code.slice(from, Math.min(to, from + MAX_SPAN));
    for (const harmless of HARMLESS) rest = rest.replace(harmless, '');
    return /[A-Za-z_]/.test(rest);
  };

  /** A string with a variable in it, or strings and variables joined with `+`. */
  const isBuiltString = (value: Span): boolean => {
    // ("ls " + dir) and ("ls " + dir).trim()
    const from = skipSpace(value.from, value.to);
    if (code[from] === '(') {
      const inner = { from: from + 1, to: split(code, from + 1, ',', value.to).pop()!.to };
      if (/^\)\s{0,40}(?:\.|$)/.test(code.slice(inner.to, Math.min(value.to, inner.to + 60)))) return joinsVariable(inner);
    }
    return branches(code, value, language).some(joinsVariable);
  };
  const joinsVariable = (value: Span): boolean => {
    let hasLiteral = false;
    let variable = false;
    for (const part of split(code, value.from, '+', value.to)) {
      const start = skipSpace(part.from, part.to);
      const end = literalEnd.get(start);
      if (end !== undefined) hasLiteral = true;
      if (hasVariable(start, end === undefined ? part.to : Math.min(end, part.to))) variable = true;
    }
    return hasLiteral && variable;
  };

  /** What a variable was last given in the lines before `before`, in the same function. */
  const lastValue = (argument: Span, before: number): Span | null => {
    const name = /^\s*(?:this\s{0,4}\.\s{0,4})?(\w{1,60})\s*$/.exec(code.slice(argument.from, argument.to))?.[1];
    if (!name) return null;
    let start = before;
    const earliest = Math.max(0, before - MAX_SPAN);
    for (let lines = 0; start > earliest && lines < 6; start--) if (code[start - 1] === '\n') lines++;
    start += [...code.slice(start, before).matchAll(FUNCTION_START[language])].pop()?.index ?? 0;
    // `this.name = ...` counts; `f(name = ...)` and `other.name = ...` are not assignments of it.
    const assigned = [...code.slice(start, before).matchAll(new RegExp(`(?:(?<![.\\w])|(?<=\\bthis\\.))${name}(?:\\s{0,10}:\\s{0,10}[\\w<>]{1,40}\\??)?(?:\\s{0,4}\\[\\s{0,4}\\])?\\s{0,10}=(?!=)\\s{0,40}`, 'g'))]
      .filter(m => !/[(,]\s{0,40}$/.test(code.slice(Math.max(0, start + m.index - 41), start + m.index)))
      .pop();
    if (!assigned) return null;
    const from = start + assigned.index + assigned[0].length;
    return { from, to: endOfValue(code, from, before, language) };
  };

  /** A list that starts a shell and gives it a command with a variable in it. */
  const isShellList = (args: Span[], before: number): boolean => {
    const source = args.map(a => text.slice(a.from, a.to));
    const flag = source.findIndex(a => SHELL_FLAG.test(a));
    if (flag <= 0 || !RUNS_SHELL.test(source.slice(0, flag).join(','))) return false;
    return args.slice(flag + 1, source[flag].includes('/') ? undefined : flag + 2).some(a => isBuiltString(lastValue(a, before) ?? a));
  };

  const isDangerous = (args: Span[], before: number, builder: boolean): boolean => {
    const first = lastValue(args[0], before) ?? args[0];
    const list = LIST.exec(code.slice(first.from, first.to));
    if (list) return isShellList(split(code, first.from + list[0].length, ','), before);
    return builder ? isShellList(args, before) : isBuiltString(first);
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
  let argumentsEnd = 0;
  for (const call of calls) {
    // Each piece of a crafted file is read once: skip calls inside the last one, without an end, or on a reported line.
    if (call.at < argumentsEnd) continue;
    for (; lineEnd !== -1 && lineEnd < call.at; lineEnd = text.indexOf('\n', lineAt)) { lineAt = lineEnd + 1; line++; }
    if (matches[matches.length - 1]?.lineStart === line) continue;
    const args = split(code, call.open, ',');
    argumentsEnd = args[args.length - 1].to;
    if (code[argumentsEnd] !== ')' || !isDangerous(args, call.at, call.builder)) continue;
    matches.push({ evidence: text.slice(lineAt, lineEnd === -1 ? undefined : lineEnd).trim().slice(0, MAX_EVIDENCE), lineStart: line, lineEnd: line });
  }
  return matches;
}

/** The parts between `separator`, from `open` up to the bracket that closes it or to `end`. */
function split(code: string, open: number, separator: ',' | '+' | '?' | ':', end = code.length): Span[] {
  const parts: Span[] = [];
  const limit = Math.min(end, open + MAX_SPAN);
  let depth = 0;
  let from = open;
  let i = open;
  for (; i < limit; i++) {
    const c = code[i];
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') { if (depth-- === 0) break; }
    else if (c === separator && depth === 0) { parts.push({ from, to: i }); from = i + 1; }
  }
  parts.push({ from, to: i });
  return parts;
}

/** The possible values of `a ? b : c` and `if (a) b else c`, without the condition; otherwise the value itself. */
function branches(code: string, value: Span, language: 'java' | 'kt'): Span[] {
  if (language === 'java') {
    const question = split(code, value.from, '?', value.to);
    return question.length > 1 ? split(code, question[1].from, ':', value.to) : [value];
  }
  const condition = /^\s{0,200}if\s{0,10}\(/.exec(code.slice(value.from, value.to));
  if (!condition) return [value];
  const from = split(code, value.from + condition[0].length, ',', value.to).pop()!.to + 1;
  const otherwise = /\belse\b/.exec(code.slice(from, Math.min(value.to, from + MAX_SPAN)));
  if (!otherwise) return [value];
  return [{ from, to: from + otherwise.index }, { from: from + otherwise.index + 4, to: value.to }];
}

/** Where an assigned value ends: at `;`, or in Kotlin at a line break that does not continue it. */
function endOfValue(code: string, from: number, limit: number, language: 'java' | 'kt'): number {
  let depth = 0;
  let last = '';
  for (let i = from; i < limit; i++) {
    const c = code[i];
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') { if (depth-- === 0) return i; }
    else if (c === ';' && depth === 0) return i;
    else if (c === '\n' && depth === 0 && language === 'kt' && last !== '+' && last !== '') return i;
    if (!/\s/.test(c)) last = c;
  }
  return limit;
}
