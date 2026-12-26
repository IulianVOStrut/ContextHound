// Splits blanked source into statements and marks where blocks open and close.

import type { Language, LexedSource } from './lexer.js';

export type CodeEvent =
  | { type: 'statement'; start: number; end: number; opensBlock: boolean }
  | { type: 'close' };

/** Statements longer than this mean the brackets were misread: start afresh. */
const MAX_STATEMENT = 20_000;

/** Languages where a line break can end a statement. */
const NEWLINE_ENDS = new Set<Language>(['py', 'js', 'go', 'kt', 'rb', 'swift']);
const CONTINUES_AFTER = new Set([...'+-*/%=,.&|?:<([{\\']);
/** Endings that are not operators: `if x:`, `empty?`, `do |x|`. */
const ENDS_ANYWAY: Partial<Record<Language, string>> = { py: ':', rb: '?|:' };
const NULLABLE_TYPES = new Set<Language>(['kt', 'swift', 'cs']);
const LITERAL_BEFORE = new Set([...'=:([,?&|+']);
const LITERAL_KEYWORD = /\b(?:const|let|var|import|export|return|default|yield|await|in|of)\s{0,8}$/;
const RETURN_TYPE = /\)\s{0,8}:\s{0,8}[\w$][\w.$<>[\]|, ]{0,200}>\s{0,8}$/;
const NEW_OBJECT = /\bnew\s+[\w.<>,]{0,80}\s{0,40}(?:\([^()]{0,200}\))?\s{0,80}$/;

/** Whether the `?` at `i` belongs to a type, `String?`, and not to `a ? b : c`, which has a space before it. */
function isNullableMark(code: string, i: number, lang: Language): boolean {
  return code[i] === '?' && NULLABLE_TYPES.has(lang) && /[\w>\])]/.test(code[i - 1] ?? '');
}

/** Whether the `{` at `i` starts a block of statements, not an object or struct literal. */
function opensBlock(code: string, i: number, lang: Language): boolean {
  if (lang === 'py' || lang === 'rb') return false;
  let p = i - 1;
  while (p >= 0 && i - p < 400 && (code[p] === ' ' || code[p] === '\n' || code[p] === '\t' || code[p] === '\r')) p--;
  if (p < 0) return true;
  const before = code[p];
  if (isNullableMark(code, p, lang)) return true; // fun ask(): String? {
  if (LITERAL_BEFORE.has(before)) return false;
  const tail = code.slice(Math.max(0, p - 300), i);
  if (before === '>' && lang === 'js') return code[p - 1] === '=' || RETURN_TYPE.test(tail); // not JSX
  if (lang === 'js' && LITERAL_KEYWORD.test(tail)) return false;
  if (lang === 'cs' && NEW_OBJECT.test(tail)) return false;
  if (/\w/.test(before) && p === i - 1) return false; // Go and Rust: Type{...}
  return true;
}

function continuesOnNextLine(code: string, next: number, lang: Language): boolean {
  const c = code[next];
  if (c === undefined) return false;
  if (lang === 'py') return false;
  if (c === '.' || (lang !== 'rb' && (c === '?' || c === '+' || c === ':'))) return true;
  const two = code.slice(next, next + 2);
  return two === '->' || two === '||' || two === '&&' || two === '&.' || two === '=>';
}

export function splitStatements({ code, strings }: LexedSource, lang: Language): CodeEvent[] {
  const events: CodeEvent[] = [];
  const brackets: string[] = []; // '(' '[' '{' (literal) 'B' (block)
  let start = 0;
  let last = ''; // last character that is not whitespace
  let lastAt = 0;
  let s = 0;
  let i = 0;

  const emit = (end: number, opens = false): void => {
    if (last !== '' || opens) events.push({ type: 'statement', start, end, opensBlock: opens });
    last = '';
  };
  const atStatementLevel = (): boolean => brackets.length === 0 || brackets[brackets.length - 1] === 'B';

  while (i < code.length) {
    while (s < strings.length && strings[s].end <= i) s++;
    if (s < strings.length && strings[s].start === i) { i = Math.max(i + 1, strings[s].end); last = '"'; continue; }

    const c = code[i];
    if (c === '\n') {
      let next = i + 1;
      while (next < code.length && (code[next] === ' ' || code[next] === '\n' || code[next] === '\t' || code[next] === '\r')) next++;
      if (atStatementLevel() && NEWLINE_ENDS.has(lang) && last !== '' &&
          (!CONTINUES_AFTER.has(last) || ENDS_ANYWAY[lang]?.includes(last) || isNullableMark(code, lastAt, lang)) && !continuesOnNextLine(code, next, lang)) {
        emit(i);
        start = i + 1;
      }
      if (i - start > MAX_STATEMENT) {
        while (!atStatementLevel()) brackets.pop();
        emit(i);
        start = i + 1;
      }
      i = next;
      continue;
    }
    if (c === ' ' || c === '\t' || c === '\r') { i++; continue; }

    if (c === '(' || c === '[') brackets.push(c);
    else if (c === '{') {
      // Go: []Message{{Role: ...}}
      const nested = last === '{' && brackets[brackets.length - 1] === '{';
      if (!nested && opensBlock(code, i, lang)) {
        emit(i, true);
        brackets.push('B');
        start = i + 1;
        i++;
        continue;
      }
      brackets.push('{');
    } else if (c === ')' || c === ']') {
      if (brackets[brackets.length - 1] === (c === ')' ? '(' : '[')) brackets.pop();
    } else if (c === '}') {
      while (brackets.length > 0 && brackets[brackets.length - 1] !== 'B' && brackets[brackets.length - 1] !== '{') brackets.pop();
      if (brackets.pop() === 'B') {
        emit(i);
        events.push({ type: 'close' });
        start = i + 1;
        i++;
        continue;
      }
    } else if (c === ';' && atStatementLevel()) {
      emit(i);
      start = i + 1;
      i++;
      continue;
    }
    last = c;
    lastAt = i;
    i++;
  }
  emit(code.length);
  return events;
}
