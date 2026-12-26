// Follows values through a source file: from a web request, a model's reply or
// a secret, through assignments and helper functions, to a prompt, a shell, an
// evaluator or a database.
//
// It works on statements, not on a full syntax tree, and prefers missing a
// flow over inventing one: a value passed to an unknown function is dropped.
// It reads one file at a time. Running time is linear in the file's length.

import { lex, type Language, type LexedSource } from './lexer.js';
import { splitStatements } from './statements.js';
import {
  APPEND_STATEMENT, APPENDS, CS_INJECTED, CS_ROUTE, DECODES_REQUEST, FLUENT_MODEL_CALL, HARMLESS_MEMBER, MESSAGE_CALL, MODEL_CALL, MODEL_CALL_NAME, PASSES_THROUGH,
  PROMPT_TEXT, PROMPT_VARIABLE, PY_INJECTED, PY_ROUTE, REQUEST_ANNOTATION, RESPONSE_METADATA, RUNS_SHELL, SANITISES, SECRET_NAME, SECRET_READ,
  SHELL_FLAG, SINK_NAME, SINK_PROPERTY, SINKS, SYSTEM_MESSAGE_CALL, SYSTEM_PROMPT_VARIABLE, USER_MESSAGE_CALL, WEB_INPUT, type SinkKind,
} from './catalog.js';

export interface Flow {
  /** What arrives where. */
  type: 'input-to-prompt' | 'secret-to-prompt' | `output-to-${SinkKind}`;
  /** Offset in the source. */
  offset: number;
  /** The variable that carried the value, or the expression it was read from. */
  name: string;
}

// What a value is made of, as bit flags.
const INPUT = 1;  // from outside: HTTP request, command line
const OUTPUT = 2; // from a model
const SECRET = 4; // a password or key from the environment
const PROMPT = 8; // text that instructs a model
const FIXED_PROGRAM = 16; // a command list whose program is written in the code
const TRACKED = INPUT | OUTPUT | SECRET;

interface Read { start: number; bits: number; name: string }
interface Value { bits: number; level: number }
interface Scope { values: Map<string, Value>; indent: number; name: string; isFunction: boolean; level: number }

/** One argument, list item or operand chain. */
interface Carrier { name: string; offset: number }
interface Segment { start: number; bits: number; names: Map<number, Carrier> | null; literal: boolean; prompt: boolean }
/** A flow into prompt text that still depends on what surrounds it. */
interface Pending {
  type: Flow['type'];
  offset: number;
  name: string;
  /** The text around it instructs a model, or it is a system message. */
  certain: boolean;
  /** There is other text around it. */
  worded: boolean;
}
interface Frame {
  bracket: string;
  callee: string;
  calleeStart: number;
  start: number;
  end: number;
  segment: Segment;
  segments: Segment[];
  pending: Pending[];
  role: '' | 'user' | 'system';
}

const CONTROL = /^\W{0,20}(?:if|else|elsif|elif|for|foreach|while|switch|catch|except|using|lock|synchronized|do|try|finally|when|match|loop|unless|until|case|select|guard|defer|unsafe)\b/;
const TYPE_BLOCK = /\b(?:class|interface|struct|enum|impl|trait|object|namespace|extension|protocol|record|module|package|mod)\s+\w/;
const FUNCTION_WORD = /\b(?:function|func|fun|fn|def|init)\b/;
const GUARD = /^(?:(?:return|raise|next|break)\b.{0,200}\b(?:if|unless)\b|\W{0,10}(?:if|unless|guard|assert|elif|elsif|require|check|switch|match|when)\b)/;
const GUARD_TEST = /\bin\s+[A-Z][A-Z_]{2,}\b|allow|permitted|whitelist|is_?valid|is_?safe|validate|verify|approve|confirm/i;
const COMPARISON = /[=!]==?(?!=)|\bis\s+(?:not\s+)?None\b|\bnot\s+in\b/;
const TOKEN = /[A-Za-z_$@][\w$]*|\d[\w.]*|[()[\]{},]/g;
const MEMBER = /\s{0,40}(?:\?\.|!\.|\.|->|&\.)\s{0,40}([A-Za-z_]\w*)|\s{0,4}\[[^[\]]{0,80}\]/y;
const ROLE = /^\s{0,80}["'`]?role["'`]?\s{0,8}(?:=>|[:=])\s{0,8}["'`]?((?:\w{1,40}\s{0,2}\.\s{0,2}){0,4}\w{1,60})/i;
const KEYWORDS = new Set(['this', 'self', 'await', 'async', 'new', 'return', 'if', 'else', 'in', 'not', 'and', 'or', 'true', 'false', 'null', 'None', 'nil']);
const PROMPT_FLOWS = [[INPUT, 'input-to-prompt'], [SECRET, 'secret-to-prompt']] as const;
/** `UserMessage.from(x)`: the class names the role. */
const MESSAGE_FACTORY = /^(?:from|of|create|text|builder)$/;
const LISTS = /^(?:of|listof|arrayof|aslist|list|array|tuple)$/;
/** The opening of a list literal: `[`, `List.of(`, `listOf(`, `new String[] {`. */
const LIST_LITERAL = /^\s*(?:\[|(?:List\s*\.\s*of|Arrays\s*\.\s*asList|listOf|arrayOf|mutableListOf)\s*\(|new\s+\w{0,20}\s*\[\s*\]\s*\{|\{)/;
const GO_CONTEXT = /^\s*(?:\w{0,30}ctx|\w{0,30}[cC]ontext|(?:\w{1,30}\.){1,3}Context\(\)|context\.\w{1,20}\(\))\s*,/;
const MAX_LEAD = 400;
/** Enough for the longest model call that is matched by name. */
const MAX_MODEL_LEAD = 120;
/** Limits that keep hostile input (thousands of open brackets) linear. */
const MAX_SCOPES = 200;
const MAX_PENDING = 50;

const blankSegment = (start: number): Segment => ({ start, bits: 0, names: null, literal: false, prompt: false });

class Analysis {
  readonly flows: Flow[] = [];
  /** Functions in this file whose return value is model output. */
  readonly modelFunctions = new Set<string>();
  private scopes: Scope[] = [];
  private seen = new Set<string>();
  private routePending = false;
  private report = false;
  private reads: Read[];

  constructor(private src: string, private source: LexedSource, private lang: Language, private events = splitStatements(source, lang)) {
    this.reads = this.findReads();
  }

  run(): Flow[] {
    // Early passes find helper functions that return model output, however
    // they are ordered; the last one reports.
    for (let pass = 0; pass < 3; pass++) {
      const known = this.modelFunctions.size;
      this.walk();
      if (this.modelFunctions.size === known) break;
    }
    this.report = true;
    this.walk();
    return this.flows;
  }

  // ── Scopes ──────────────────────────────────────────────────────────────────

  private get scope(): Scope { return this.scopes[this.scopes.length - 1]; }

  private lookup(name: string): Value | undefined {
    for (let i = this.scopes.length - 1; i >= 0; i--) {
      const v = this.scopes[i].values.get(name);
      if (v) return v;
    }
    return undefined;
  }

  private assign(name: string, bits: number, level: number, adds: boolean): void {
    // Fields (`self.x`) live in the outermost scope, plain names in the
    // function that holds them.
    let target = this.scopes[0];
    if (!name.startsWith('.')) {
      target = this.scope;
      for (let i = this.scopes.length - 1; i > 0; i--) {
        if (this.scopes[i].values.has(name) || this.scopes[i].isFunction) { target = this.scopes[i]; break; }
      }
    }
    const old = target.values.get(name);
    if (adds) bits |= old?.bits ?? 0;
    // A clean value set only inside a branch does not clear the old one.
    else if (old && level > old.level && (old.bits & ~bits) !== 0) bits |= old.bits;
    target.values.set(name, { bits, level: old && level > old.level ? old.level : level });
  }

  // ── Statements ──────────────────────────────────────────────────────────────

  private walk(): void {
    this.scopes = [{ values: new Map(), indent: -1, name: '', isFunction: false, level: 0 }];
    this.routePending = false;
    const indented = this.lang === 'py' || this.lang === 'rb';
    let level = 0;
    let unscoped = 0; // blocks nested too deeply to get a scope
    for (const e of this.events) {
      if (e.type === 'close') {
        if (unscoped > 0) unscoped--;
        else if (this.scopes.length > 1) this.scopes.pop();
        level = Math.max(0, level - 1);
        continue;
      }
      let start = e.start;
      while (start < e.end && /\s/.test(this.source.code[start])) start++;
      const text = this.source.code.slice(start, e.end);
      if (indented) {
        level = start - (this.src.lastIndexOf('\n', start - 1) + 1);
        while (this.scopes.length > 1 && level <= this.scope.indent) this.scopes.pop();
      }
      if (this.scopes.length >= MAX_SCOPES && e.opensBlock) { unscoped++; level++; continue; }
      const isDef = indented && /^(?:async\s+)?def\s/.test(text);
      if (isDef || (e.opensBlock && this.isFunctionHeader(text))) {
        // The header can also assign or call: `app.post('/x', (req, res) => {`.
        this.openFunction(text, level);
        if (e.opensBlock) level++;
        continue;
      }
      if (indented) this.routePending = PY_ROUTE.test(text) || (this.routePending && text.startsWith('@'));
      // A one-line function: `string Get(string mood) => ...`, `fun get(mood: String) = ...`
      const body = e.opensBlock ? -1 : this.expressionBody(text);
      if (body !== -1) {
        this.openFunction(text.slice(0, body), level);
        this.returns(this.statement(start + body, e.end, text.slice(body), level + 1));
        this.scopes.pop();
        continue;
      }
      if (text !== '') this.statement(start, e.end, text, level);
      if (e.opensBlock) { this.scopes.push({ values: new Map(), indent: level, name: '', isFunction: false, level }); level++; }
    }
  }

  /** Where the body of a one-line C# or Kotlin function starts, or -1. */
  private expressionBody(text: string): number {
    if (this.scopes.length >= MAX_SCOPES) return -1;
    const head = text.slice(0, 1000);
    const m = this.lang === 'kt' ? /\bfun\s[^=]{1,900}?\)\s*(?::[^=]{1,100})?=(?!=)/.exec(head)
      : this.lang === 'cs' && /^(?:\[|public|private|protected|internal|static)/.test(head) ? /\)\s*=>/.exec(head) : null;
    return m ? m.index + m[0].length : -1;
  }

  private isFunctionHeader(text: string): boolean {
    if (FUNCTION_WORD.test(text)) return true;
    if (CONTROL.test(text) || TYPE_BLOCK.test(text)) return false;
    return /=>\s*$/.test(text) || (text.includes('(') && /[)\w>\]?]\s*$/.test(text) && !/^\s*(?:return|new|throw)\b/.test(text) && !/(?<![=!<>])=(?![=>])/.test(text.replace(/\([^()]{0,400}\)/g, '')));
  }

  /** The text of the parameter list of a function header, and the function's name. */
  private signature(text: string): { name: string; params: string } {
    let from = 0;
    let name = '';
    let m: RegExpMatchArray | null = null; // the last one: `app.get('/', async function (req, res)`
    for (const found of text.matchAll(/\b(?:function|func|fun|fn|def|init)\b/g)) m = found;
    if (m) {
      from = m.index! + m[0].length;
      const after = /^\s*(\([^()]{0,200}\)\s*(?=\w))?\s*(?:self\.)?([A-Za-z_]\w*[?!]?)?/.exec(text.slice(from, from + 400));
      if (after?.[2]) { name = after[2]; from += after[0].length; }
    }
    const groups: Array<{ start: number; end: number }> = [];
    let depth = 0;
    let open = 0;
    for (let i = from; i < text.length; i++) {
      if (text[i] === '(') { if (depth++ === 0) open = i; }
      else if (text[i] === ')' && depth > 0 && --depth === 0) groups.push({ start: open, end: i });
      if (m && groups.length > 0) break;
    }
    if (depth > 0) groups.push({ start: this.lastOpen(text), end: text.length }); // `app.post('/x', (req, res) =>`
    const group = groups[groups.length - 1];
    if (!group) {
      const single = /(?:^|[\s(,=])([A-Za-z_$][\w$]*)\s*=>\s*$/.exec(text.slice(-120));
      return { name, params: single?.[1] ?? (this.lang === 'rb' ? text.slice(from) : '') };
    }
    if (!name) name = /([A-Za-z_]\w*)\s*(?:<[^<>]{0,80}>)?\s*$/.exec(text.slice(Math.max(0, group.start - 160), group.start))?.[1] ?? '';
    if (/=>\s*$/.test(text)) name = /(?:const|let|var)\s+([A-Za-z_$][\w$]*)/.exec(text)?.[1] ?? name;
    return { name, params: text.slice(group.start + 1, group.end) };
  }

  /** Start of the last bracketed group in a header whose outer call is still open. */
  private lastOpen(text: string): number {
    const close = text.lastIndexOf(')');
    if (close === -1) return text.lastIndexOf('(');
    let depth = 0;
    for (let i = close; i >= 0; i--) {
      if (text[i] === ')') depth++;
      else if (text[i] === '(' && --depth === 0) return i;
    }
    return close;
  }

  private openFunction(text: string, level: number): void {
    const { name, params } = this.signature(text);
    const values = new Map<string, Value>();
    const route = this.routePending || (this.lang === 'cs' && CS_ROUTE.test(text));
    this.routePending = false;
    for (const part of splitTopLevel(params)) {
      const names = this.parameterNames(part);
      let bits = 0;
      if (REQUEST_ANNOTATION.test(part)) bits = INPUT;
      else if (route && !(this.lang === 'cs' ? CS_INJECTED : PY_INJECTED).test(part)) bits = INPUT;
      for (const n of names) values.set(n, { bits, level: level + 1 });
    }
    this.scopes.push({ values, indent: level, name, isFunction: true, level });
  }

  private parameterNames(part: string): string[] {
    const p = part.replace(/@\w{1,60}(?:\s*\([^()]{0,200}\))?|\[[^[\]]{0,120}\]/g, ' ');
    switch (this.lang) {
      case 'java': case 'cs': {
        const m = /([A-Za-z_]\w*)\s*$/.exec(p.split('=')[0].slice(-200));
        return m ? [m[1]] : [];
      }
      case 'rs': case 'kt': case 'swift': {
        const before = p.split(':')[0].match(/[A-Za-z_]\w*/g);
        return before ? [before[before.length - 1]] : [];
      }
      case 'php': return (/\$[A-Za-z_]\w*/.exec(p) ?? []).slice(0, 1);
      case 'js': {
        const destructured = /^\s*\{([^{}]{0,1000})\}/.exec(p);
        if (destructured) return destructured[1].split(',').map(x => /([A-Za-z_$][\w$]*)\s*(?:=.*)?$/s.exec(x.trim().slice(0, 200))?.[1] ?? '').filter(Boolean);
        break;
      }
    }
    const m = /[A-Za-z_$][\w$]*/.exec(p);
    return m ? [m[0]] : [];
  }

  /** Handles one statement and returns what its value is made of. */
  private statement(start: number, end: number, text: string, level: number): number {
    if (this.lang === 'go' || this.lang === 'js') {
      const decoded = this.lang === 'go' ? DECODES_REQUEST.exec(text.slice(0, 400)) : null;
      if (decoded) { this.assign(decoded[1], INPUT, level, false); return 0; }
    }
    // A check against an allowlist, or an approval step, ends the tracking.
    if (GUARD.test(text) && GUARD_TEST.test(this.source.view.slice(start, Math.min(end, start + 600)))) {
      for (const m of text.slice(0, 600).matchAll(/[A-Za-z_$][\w$]*/g)) {
        const v = this.lookup(m[0]);
        if (v) v.bits &= ~OUTPUT;
      }
    }

    const target = this.assignment(text);
    const from = start + (target?.valueAt ?? 0);
    const label = target?.names.join(' ') ?? '';
    const view = this.source.view.slice(start, Math.min(end, start + 2000));
    const raises = /^\W{0,4}(?:raise|throw|echo|print|puts|panic|assert|die|exit)\b/.test(text);
    const { bits, pending } = this.expression(from, end);

    // Text added to a prompt: `prompt += x`, `parts.append(x)`.
    const append = target ? null : APPEND_STATEMENT.exec(text.slice(0, 200));
    const appendTo = append ? (append[1] ?? append[2] ?? append[3] ? `.${append[4]}` : append[4]) : target?.adds ? target.names[0] : undefined;
    const extendsPrompt = appendTo !== undefined && ((this.lookup(appendTo)?.bits ?? 0) & PROMPT) !== 0;
    let reported = false;
    for (const p of pending) {
      const inPrompt = p.certain || SYSTEM_PROMPT_VARIABLE.test(label) || (p.worded && (extendsPrompt || PROMPT_VARIABLE.test(label)));
      if (raises || !inPrompt) continue;
      this.add(p.type, p.offset, p.name);
      reported = true;
    }

    if (this.report && (bits & OUTPUT) !== 0) this.statementSinks(text, start, from, target?.path ?? '', view);

    if (/^return\b/.test(text) || (this.lang === 'rs' || this.lang === 'rb' || this.lang === 'kt') && !target) this.returns(bits);
    // Once a prompt has been reported, the finished text is not reported again.
    let kept = reported ? bits & ~(INPUT | SECRET) : bits;
    if (target && this.fixedProgram(from, end)) kept |= FIXED_PROGRAM;
    if (append) this.assign(appendTo!, kept, level, true);
    if (!target) return bits;
    if (COMPARISON.test(text.slice(target.valueAt, target.valueAt + 400)) && !/[?]|\bif\b/.test(text.slice(target.valueAt, target.valueAt + 400))) kept = 0;
    for (const n of target.names) this.assign(n, kept, level, target.adds);
    return kept;
  }

  private returns(bits: number): void {
    if ((bits & OUTPUT) === 0) return;
    for (let i = this.scopes.length - 1; i > 0; i--) {
      if (!this.scopes[i].isFunction) continue;
      if (this.scopes[i].name.length > 1) this.modelFunctions.add(this.scopes[i].name);
      return;
    }
  }

  /** `cmd = ...`, `String cmd = ...`, `const { text } = ...`, `for chunk in ...`. */
  private assignment(text: string): { names: string[]; path: string; valueAt: number; adds: boolean } | null {
    const loop = /^\W{0,4}(?:async\s+|await\s+)?for(?:each)?\b\s*(?:await\s*)?\(?\s*/.exec(text);
    if (loop) {
      const rest = text.slice(loop[0].length, loop[0].length + 400);
      const as = /\bas\s+(?:\$\w{1,60}\s*=>\s*)?(\$\w{1,60})/.exec(rest);
      if (as) return { names: [as[1]], path: '', valueAt: loop[0].length, adds: false };
      const m = /^((?:[\w$<>[\],.]{1,80}\s+){0,3}?)([\w$]{1,60})\s*(?:\bin\b|\bof\b|(?<!:):(?!:|=))/.exec(rest);
      if (m) return { names: [m[2]], path: '', valueAt: loop[0].length + m[0].length, adds: false };
    }
    const each = /\.\s*each\s+do\s*\|\s*(\w{1,60})/.exec(text.slice(0, 400));
    if (each) return { names: [each[1]], path: '', valueAt: 0, adds: false };

    let depth = 0;
    const limit = Math.min(text.length, 1000);
    for (let i = 0; i < limit; i++) {
      const c = text[i];
      if (c === '(' || c === '[' || c === '{') depth++;
      else if (c === ')' || c === ']' || c === '}') depth--;
      else if (c === '=' && depth === 0) {
        const next = text[i + 1];
        const prev = text[i - 1];
        if (next === '=' || next === '>' || next === '~' || prev === '!' || prev === '<' || prev === '>' || prev === '=') {
          if (next === '=') i++;
          continue;
        }
        const adds = prev !== undefined && '+.|?&*-/%'.includes(prev);
        const left = text.slice(0, i).replace(/[:+.|?&*\-/%\s]+$/, '');
        return { ...this.targets(left), valueAt: i + 1, adds: adds && prev !== '?' && prev !== '|' };
      }
      if (c === '"' || c === "'") return null;
    }
    return null;
  }

  private targets(left: string): { names: string[]; path: string } {
    const field = /(?:\b(?:self|this)\s*\??\.|\$this\s*->|@)\s*(\w{1,60})$/.exec(left.slice(-120));
    if (field) return { names: [`.${field[1]}`], path: field[1] };
    const path = /[\w$]+(?:\s*(?:\.|->)\s*\w+)+$/.exec(left.slice(-200))?.[0] ?? '';
    if (path) return { names: [], path };
    const destructured = /[{[(]([^{}[\]()]{0,1000})[}\])]\s*$/.exec(left.slice(-1100));
    if (destructured) {
      return { names: destructured[1].split(',').map(p => /([A-Za-z_$][\w$]*)\s*$/.exec(p.slice(-100))?.[1] ?? '').filter(Boolean), path: '' };
    }
    const typed = /^(?:let|var|val|const|auto|final|guard let|if let|if var)?\s*(?:mut\s+)?([A-Za-z_$][\w$]*)\s*:/.exec(left.slice(0, 200));
    if (typed) return { names: [typed[1]], path: typed[1] };
    const names = left.slice(-400).split(',').map(p => /([A-Za-z_$][\w$]*)\s*$/.exec(p)?.[1] ?? '').filter(n => n && !KEYWORDS.has(n));
    return { names, path: names[names.length - 1] ?? '' };
  }

  /** Sinks that are not calls: `system cmd`, `` `#{cmd}` ``, `Arguments = cmd`. */
  private statementSinks(text: string, start: number, from: number, path: string, view: string): void {
    for (const p of SINK_PROPERTY) {
      if (p.langs.includes(this.lang) && p.name.test(path) && (!p.needsShell || SHELL_FLAG.test(view))) this.add(`output-to-${p.kind}`, start, path);
    }
    if (this.lang === 'rb') {
      const m = /^(system|exec|spawn|eval)\s+(?=[\w"'`@])/.exec(text.slice(from - start).trimStart());
      if (m) this.add(m[1] === 'eval' ? 'output-to-code' : 'output-to-shell', from, m[1]);
    }
    if (this.lang === 'php' && /^eval\b/.test(text)) this.add('output-to-code', start, 'eval');
  }

  // ── Expressions ─────────────────────────────────────────────────────────────

  /** Reads one expression: what it is made of, and flows into prompt text. */
  private expression(from: number, end: number): { bits: number; pending: Pending[] } {
    const { code, strings } = this.source;
    const frame = (bracket: string, callee: string, calleeStart: number, start: number): Frame =>
      ({ bracket, callee, calleeStart, start, end: start, segment: blankSegment(start), segments: [], pending: [], role: '' });
    const top = frame('', '', from, from);
    const stack: Frame[] = [top];
    const { reads } = this;
    let r = lowerBound(reads, from);
    let s = lowerBound(strings, from);
    let lastWordStart = -1;
    let lastWordEnd = -1;
    let parameterisedUntil = 0;

    const mark = (seg: Segment, bits: number, name: string, offset: number): void => {
      seg.bits |= bits;
      for (const bit of [INPUT, OUTPUT, SECRET]) if ((bits & bit) !== 0 && !seg.names?.has(bit)) (seg.names ??= new Map()).set(bit, { name, offset });
    };
    const literalsUpTo = (offset: number): void => {
      while (s < strings.length && strings[s].start < offset && strings[s].start < end) {
        const lit = strings[s++];
        const seg = stack[stack.length - 1].segment;
        // sql`... ${value}` sends the value as a parameter.
        if (lit.quote === '`' && this.lang === 'js' && /\bsql\s?$/.test(code.slice(Math.max(from, lit.start - 8), lit.start))) parameterisedUntil = lit.end;
        const raw = this.src.slice(lit.start, Math.min(lit.end, lit.start + 20_000));
        if (raw.includes(' ')) seg.literal = true;
        if (PROMPT_TEXT.test(raw)) seg.prompt = true;
      }
    };
    const readsUpTo = (offset: number): void => {
      while (r < reads.length && reads[r].start <= offset && reads[r].start < end) {
        mark(stack[stack.length - 1].segment, reads[r].bits, reads[r].name, reads[r].start);
        r++;
      }
    };

    // A copy of the expression, so that a search never runs on past its end.
    const body = code.slice(from, end);
    TOKEN.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = TOKEN.exec(body)) !== null) {
      const at = from + m.index;
      const t = m[0];
      literalsUpTo(at + 1);
      if (at < parameterisedUntil) continue;
      readsUpTo(at);
      const f = stack[stack.length - 1];

      if (t === '(' || t === '[' || t === '{') {
        let callee = '';
        let calleeStart = at;
        if (t === '(' && lastWordEnd !== -1 && /^[\s!<>\w,:]*$/.test(code.slice(lastWordEnd, Math.min(at, lastWordEnd + 80))) && at - lastWordEnd <= 80) {
          callee = code.slice(lastWordStart, lastWordEnd);
          calleeStart = lastWordStart;
          if (KEYWORDS.has(callee)) callee = '';
        } else if (t === '[' && at > from && /[\w)\]]/.test(code[at - 1])) callee = '[]';
        stack.push(frame(t, callee, calleeStart, at + 1));
        lastWordEnd = -1;
        continue;
      }
      if (t === ',') { this.finishSegment(f, at); f.segment = blankSegment(at + 1); lastWordEnd = -1; continue; }
      if (t === ')' || t === ']' || t === '}') {
        lastWordEnd = -1;
        if (stack.length === 1) continue;
        this.finishSegment(f, at);
        stack.pop();
        this.closeFrame(f, stack[stack.length - 1], mark);
        continue;
      }

      const wordEnd = at + t.length;
      if (/\d/.test(t[0])) { lastWordEnd = -1; continue; }
      lastWordStart = at;
      lastWordEnd = wordEnd;
      const quote = code[wordEnd];
      if ((this.lang === 'py' || this.lang === 'rs') && (quote === '"' || quote === "'") && t.length <= 2) continue; // f"..." and similar prefixes
      let name = t;
      const before = code[at - 1];
      if (t[0] === '@' && this.lang === 'rb') name = `.${t.slice(1)}`;
      else if (before === '.' || (before === '>' && code[at - 2] === '-')) {
        const owner = /(?:\bself|\bthis)\s{0,4}(?:\?\.|\.|->)$/.test(code.slice(Math.max(from, at - 14), at));
        // `range.x` in "a..b" aside, a name after a dot is a member, not a variable.
        if (!owner) continue;
        name = `.${t}`;
      }
      if (code[wordEnd] === ':' && f.bracket === '{' && code[wordEnd + 1] !== ':') continue; // an object key
      if (f.bracket === '(' && /^\s{0,4}(?:=(?!=)|:(?!:))/.test(code.slice(wordEnd, wordEnd + 6)) && f.segment.start + 40 > at && code.slice(f.segment.start, at).trim() === '') continue; // named argument
      const value = this.lookup(name);
      if (!value || value.bits === 0) continue;
      if ((value.bits & PROMPT) !== 0) f.segment.prompt = true;
      f.segment.bits |= value.bits & FIXED_PROGRAM;
      const bits = value.bits & TRACKED;
      if (bits !== 0 && !this.harmless(wordEnd, end, bits)) mark(f.segment, bits, name.replace(/^\./, ''), at);
    }
    literalsUpTo(end);
    readsUpTo(end);
    while (stack.length > 1) {
      const f = stack.pop()!;
      this.finishSegment(f, end);
      this.closeFrame(f, stack[stack.length - 1], mark);
    }
    this.finishSegment(top, end);
    this.backticks(from, end);
    let bits = 0;
    for (const seg of top.segments) bits |= seg.bits | (seg.prompt ? PROMPT : 0);
    return { bits, pending: top.pending };
  }

  /** Whether everything read from the value here is metadata: `r.usage.total_tokens`, `r.id`. */
  private harmless(at: number, end: number, bits: number): boolean {
    MEMBER.lastIndex = at;
    for (let hops = 0; hops < 8; hops++) {
      const from = MEMBER.lastIndex;
      const m = MEMBER.exec(this.source.code);
      if (!m || from >= end) return false;
      if (m[1] && HARMLESS_MEMBER.test(m[1])) return true;
      if (m[1] && bits === OUTPUT && RESPONSE_METADATA.test(m[1])) return true;
      if (m[1] && SANITISES.test(m[1])) return true;
    }
    return false;
  }

  /** Request data and secrets read directly, anywhere in the file. */
  private findReads(): Read[] {
    const end = this.source.code.length;
    const found: Read[] = [];
    const input = WEB_INPUT[this.lang];
    input.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = input.exec(this.source.code)) !== null) {
      if (!this.harmless(m.index + m[0].length, end, INPUT)) found.push({ start: m.index, bits: INPUT, name: m[0].replace(/[\s(]+$/, '').replace(/\s+/g, '') });
    }
    SECRET_READ.lastIndex = 0;
    while ((m = SECRET_READ.exec(this.source.view)) !== null) {
      const name = m[1] ?? m[2];
      // `view` keeps short strings: "process.env.API_KEY" as text reads nothing.
      const isCode = this.source.code[m.index] === this.source.view[m.index];
      if (isCode && SECRET_NAME.test(name)) found.push({ start: m.index, bits: SECRET, name });
    }
    return found.sort((a, b) => a.start - b.start);
  }

  private finishSegment(f: Frame, at: number): void {
    const seg = f.segment;
    f.end = at;
    f.segments.push(seg);
    const text = at - seg.start > 5 ? this.source.view.slice(seg.start, Math.min(at, seg.start + 160)) : '';
    if (f.role === '' && at - seg.start > 5) {
      const role = ROLE.exec(text)?.[1] ?? (f.bracket !== '{' && f.segments.length === 1 ? /^\s*["'](user|human|system)["']\s*$/.exec(text)?.[1] : undefined);
      if (role) f.role = /system|developer/i.test(role) ? 'system' : /user|human/i.test(role) ? 'user' : '';
    }
    if (seg.bits === 0) return;
    for (const [bit, type] of PROMPT_FLOWS) {
      const carrier = seg.names?.get(bit);
      if (!carrier) continue;
      // Without any text around it the value is only a prompt when the role says so.
      if (f.pending.length < MAX_PENDING) f.pending.push({ type, offset: carrier.offset, name: carrier.name, certain: seg.prompt, worded: seg.literal });
    }
    if (this.lang === 'cs' && f.bracket === '{' && (seg.bits & OUTPUT) !== 0) {
      const property = /^\s*(\w{1,40})\s*=(?!=)/.exec(text)?.[1];
      for (const p of SINK_PROPERTY) {
        if (!property || !p.langs.includes('cs') || !p.name.test(property)) continue;
        this.add(`output-to-${p.kind}`, seg.names!.get(OUTPUT)!.offset, property);
        seg.bits &= ~OUTPUT; // reported here: not again where the object is used
        seg.names?.delete(OUTPUT);
      }
    }
  }

  private closeFrame(f: Frame, parent: Frame, mark: (s: Segment, bits: number, name: string, offset: number) => void): void {
    if (f.callee === '' && f.pending.length === 0 && f.segments.every(seg => seg.bits === 0 && !seg.prompt)) return;
    const callee = f.callee.toLowerCase();
    const isCall = f.bracket === '(' && callee !== '';
    let role = f.role;
    if (isCall) {
      // `UserMessage.from(x)` says so in the class, `new UserMessage(x)` in the call.
      const name = MESSAGE_FACTORY.test(callee) ? /(\w{1,40})\s*(?:\.|::)\s*\w+\s*$/.exec(this.lead(f, 80))?.[1] ?? '' : f.callee;
      if (USER_MESSAGE_CALL.test(name)) role = 'user';
      if (SYSTEM_MESSAGE_CALL.test(name) && !this.runsCommand(f)) role = 'system';
    }
    const known = isCall && this.modelFunctions.has(f.callee) && this.ownCall(f.calleeStart);
    const asksModel = known || (isCall && MODEL_CALL_NAME.has(callee) &&
      (MODEL_CALL.test(this.lead(f, MAX_MODEL_LEAD)) || (callee === 'call' && FLUENT_MODEL_CALL.test(this.lead(f)))));

    // Flows into prompt text move outwards until something settles them.
    if (!(isCall && MESSAGE_CALL.test(f.callee)) && f.callee !== '[]') {
      for (const p of f.pending) {
        if (role === 'user' && p.type === 'input-to-prompt') continue;
        if (parent.pending.length < MAX_PENDING) parent.pending.push(role === 'system' || (asksModel && p.worded) ? { ...p, certain: true } : p);
      }
    }
    if (f.callee === '[]') return; // an index: ALLOWED[choice] is a lookup

    let bits = 0;
    const names = new Map<number, Carrier>();
    let prompt = false;
    for (const seg of f.segments) {
      bits |= seg.bits;
      prompt ||= seg.prompt;
      if (seg.names) for (const [bit, n] of seg.names) if (!names.has(bit)) names.set(bit, n);
    }
    const pass = (allowed: number): void => {
      for (const [bit, n] of names) if ((bit & allowed) !== 0) mark(parent.segment, bit, n.name, n.offset);
    };

    if (!isCall) {
      // Grouping brackets, lists and objects hand on what they hold. Text in
      // the user role is where outside input belongs.
      pass(role === 'user' ? TRACKED & ~INPUT : TRACKED);
      if (f.bracket !== '{' && role === '' && prompt) {
        parent.segment.prompt = true;
        // ["You are a teacher.", `Teach ${topic}.`].join("\n")
        if (f.bracket === '[') for (const p of f.pending) if (p.worded && parent.pending.length < MAX_PENDING) parent.pending.push({ ...p, certain: true });
      }
      return;
    }

    if (asksModel) {
      mark(parent.segment, OUTPUT, f.callee, f.calleeStart);
      return;
    }
    if ((bits & OUTPUT) !== 0 && this.report && SINK_NAME.test(f.callee)) this.callSink(f);
    if (SANITISES.test(f.callee)) return;
    if (PASSES_THROUGH.test(callee) || APPENDS.test(callee)) {
      pass(role === 'user' ? TRACKED & ~INPUT : TRACKED);
      // A list of messages is not one text: `List.of(SystemMessage.from(..), ..)`
      if (prompt && !(f.segments.length > 1 && LISTS.test(callee))) parent.segment.prompt = true;
    }
  }

  /** `system(cmd)` and `os.system(cmd)` are not system messages. */
  private runsCommand(f: Frame): boolean {
    return f.callee === 'system' && /(?:\bos\s*\.|[^.>\s]|^)\s*system\s*$/.test(this.lead(f));
  }

  /** The text that leads up to a call's bracket: `client.chat.completions.create`. */
  private lead(f: Frame, length = MAX_LEAD): string {
    return this.source.view.slice(Math.max(0, f.start - 1 - length), f.start - 1);
  }

  /** `ask(...)`, `self.ask(...)` and `s.ask(...)`, but not `http.ask(...)`. */
  private ownCall(at: number): boolean {
    const before = this.source.code.slice(Math.max(0, at - 24), at);
    if (!/(?:\.|->|::)\s*$/.test(before)) return true;
    return /(?:\bself|\bthis|\bcls|\bSelf|\b[a-z]\w?)\s*(?:\.|->|::)\s*$/.test(before);
  }

  private callSink(f: Frame): void {
    const lead = this.lead(f);
    for (const sink of SINKS[this.lang]) {
      if (!sink.call.test(lead)) continue;
      // Go: `conn.Query(ctx, sql)`
      const skip = this.lang === 'go' && sink.kind === 'sql' && sink.args?.[0] === 0 && GO_CONTEXT.test(this.source.code.slice(f.start, f.start + 80)) ? 1 : 0;
      const args = sink.args ? sink.args.map(i => f.segments[i + skip]).filter(Boolean) : f.segments;
      const hit = args.find(a => (a.bits & OUTPUT) !== 0);
      if (!hit) return;
      if (sink.program) {
        const first = f.segments[this.lang === 'go' && /Context\s*$/.test(lead) ? 1 : 0];
        const whole = this.source.view.slice(f.start, Math.min(f.end, f.start + 400));
        // Running a fixed program with a model's text as one argument is fine.
        const fixed = (first.bits & OUTPUT) === 0 || (first.bits & FIXED_PROGRAM) !== 0 ||
          this.fixedProgram(first.start, f.end, first.names?.get(OUTPUT)?.offset);
        if (!RUNS_SHELL.test(whole) && fixed) return;
      }
      this.add(`output-to-${sink.kind}`, f.calleeStart, hit.names?.get(OUTPUT)?.name ?? '');
      return;
    }
  }

  /**
   * Whether a list literal starts here whose first item, the program to run, is
   * neither a shell nor (at `outputAt`) text from a model.
   */
  private fixedProgram(from: number, end: number, outputAt?: number): boolean {
    const { code, view } = this.source;
    const open = LIST_LITERAL.exec(code.slice(from, Math.min(end, from + 80)));
    if (!open) return false;
    const first = from + open[0].length;
    const limit = Math.min(end, first + 400);
    let depth = 0;
    let to = first;
    for (; to < limit; to++) {
      const c = code[to];
      if (c === '(' || c === '[' || c === '{') depth++;
      else if (c === ')' || c === ']' || c === '}') { if (depth-- === 0) break; }
      else if (c === ',' && depth === 0) break;
    }
    if (outputAt !== undefined) return outputAt >= to;
    // Stored in a variable: only a program named in the code counts.
    return /^\s*["']/.test(code.slice(first, to)) && !/[\w+]/.test(code.slice(first, to)) && !RUNS_SHELL.test(view.slice(from, limit));
  }

  /** `` `#{cmd}` `` runs a command in Ruby and PHP. */
  private backticks(from: number, end: number): void {
    if (!this.report || (this.lang !== 'rb' && this.lang !== 'php')) return;
    const { strings, code } = this.source;
    for (let s = lowerBound(strings, from); s < strings.length && strings[s].start < end; s++) {
      if (strings[s].quote !== '`') continue;
      for (const m of code.slice(strings[s].start, strings[s].end).matchAll(/[@$]?[A-Za-z_]\w*/g)) {
        const v = this.lookup(m[0][0] === '@' ? `.${m[0].slice(1)}` : m[0]);
        if (v && (v.bits & OUTPUT) !== 0) { this.add('output-to-shell', strings[s].start + m.index, m[0]); break; }
      }
    }
  }

  private add(type: Flow['type'], offset: number, name: string): void {
    if (!this.report) return;
    const key = `${type}:${offset}`;
    if (this.seen.has(key)) return;
    this.seen.add(key);
    this.flows.push({ type, offset, name });
  }
}

/** Index of the first item that starts at or after `offset`. */
function lowerBound(items: Array<{ start: number }>, offset: number): number {
  let lo = 0;
  let hi = items.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (items[mid].start < offset) lo = mid + 1; else hi = mid;
  }
  return lo;
}

function splitTopLevel(text: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let from = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '(' || c === '[' || c === '{' || c === '<') depth++;
    else if (c === ')' || c === ']' || c === '}' || (c === '>' && text[i - 1] !== '=' && text[i - 1] !== '-')) depth--;
    else if (c === ',' && depth <= 0) { parts.push(text.slice(from, i)); from = i + 1; }
  }
  parts.push(text.slice(from));
  return parts.filter(p => p.trim() !== '');
}

export function analyzeFlows(src: string, lang: Language): Flow[] {
  return new Analysis(src, lex(src, lang), lang).run();
}
