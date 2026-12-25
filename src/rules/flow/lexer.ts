// Separates code from comments and string contents for the languages the value
// tracker reads. One pass, no backtracking: scanned files are untrusted.

export type Language = 'py' | 'js' | 'go' | 'java' | 'kt' | 'cs' | 'php' | 'rb' | 'rs' | 'swift';

const LANGUAGE_BY_EXTENSION: Record<string, Language> = {
  '.py': 'py', '.go': 'go', '.java': 'java', '.kt': 'kt', '.kts': 'kt', '.cs': 'cs', '.php': 'php',
  '.rb': 'rb', '.rs': 'rs', '.swift': 'swift', '.vue': 'js',
  '.ts': 'js', '.tsx': 'js', '.mts': 'js', '.cts': 'js', '.js': 'js', '.jsx': 'js', '.mjs': 'js', '.cjs': 'js',
};

export function languageOf(extension: string): Language | undefined {
  return LANGUAGE_BY_EXTENSION[extension.toLowerCase()];
}

export interface StringLiteral {
  /** Offset of the opening quote. */
  start: number;
  /** Offset just after the closing quote. */
  end: number;
  quote: string;
}

export interface LexedSource {
  /**
   * The source with comments and string contents blanked, at the same offsets.
   * Expressions inside interpolated strings stay, because they are code. Line
   * breaks inside strings and comments become spaces.
   */
  code: string;
  /** Like `code`, but short plain strings ("system", "-c", "DB_PASSWORD") stay readable. */
  view: string;
  /** Outermost string literals in order; strings nested in an interpolation are not listed. */
  strings: StringLiteral[];
}

type Interpolation = '${' | '#{' | '{' | '\\(' | 'php' | 'kt' | '';

interface Quote {
  open: string;
  close: string;
  interpolation: Interpolation;
  multiline: boolean;
  escapes: boolean;
}

const SHORT_PLAIN = /^[\w./:\- ]{1,40}$/;
const IDENT = /[A-Za-z_]\w*/y;
const PERCENT_LITERAL = /%([xqQwWiI])([([{|])/y;

/** Characters after which a `/` starts a regular expression rather than a division. */
const BEFORE_REGEX = new Set(['', '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', '}', ';', '+', '~', '\n']);

function quoteAt(src: string, i: number, lang: Language): Quote | null {
  const c = src[i];
  const three = src.startsWith(c.repeat(3), i);
  const plain = (close: string, interpolation: Interpolation = '', multiline = false, escapes = true): Quote =>
    ({ open: close, close, interpolation, multiline, escapes });

  if (c === '"' || c === "'") {
    switch (lang) {
      case 'py': {
        // The prefix (f, rb, ...) has already been passed as ordinary code.
        const prefix = `${src[i - 2] ?? ''}${src[i - 1] ?? ''}`.toLowerCase();
        const letters = /(?:^|[^a-z0-9_])([bfru])$/.exec(prefix)?.[1] ?? (/^[bfru]{2}$/.test(prefix) ? prefix : '');
        return plain(three ? c.repeat(3) : c, letters.includes('f') ? '{' : '', three);
      }
      case 'java': return plain(three && c === '"' ? '"""' : c, '', three && c === '"');
      case 'kt': return plain(three && c === '"' ? '"""' : c, c === '"' ? 'kt' : '', three && c === '"', !three);
      case 'swift': return c === '"' ? plain(three ? '"""' : '"', '\\(', three) : null;
      case 'go': return plain(c);
      case 'cs': {
        const before = `${src[i - 2] ?? ''}${src[i - 1] ?? ''}`;
        const interpolation: Interpolation = c === '"' && before.includes('$') && /[$@]$/.test(before) ? '{' : '';
        if (three && c === '"') return plain('"""', interpolation, true, false);
        const verbatim = c === '"' && /@\$?$/.test(before);
        return plain(c, interpolation, verbatim, !verbatim);
      }
      case 'php': return plain(c, c === '"' ? 'php' : '', true);
      case 'rb': return plain(c, c === '"' ? '#{' : '', true);
      case 'rs': {
        if (c === '"') {
          let hashes = 0;
          while (src[i - 1 - hashes] === '#' && hashes < 8) hashes++;
          if (src[i - 1 - hashes] === 'r') return plain(`"${'#'.repeat(hashes)}`, '{', true, false);
          return plain('"', '{', true);
        }
        // A character, not a lifetime such as 'a.
        return src[i + 2] === "'" || src[i + 1] === '\\' ? plain("'") : null;
      }
      default: return plain(c);
    }
  }
  if (c === '`') {
    if (lang === 'js') return plain('`', '${', true);
    if (lang === 'go') return plain('`', '', true, false);
    if (lang === 'rb') return plain('`', '#{', true);
    if (lang === 'php') return plain('`', 'php', true);
  }
  return null;
}

/** `<<<EOT` (PHP) and `<<~EOT` (Ruby): the body, or null when this is something else. */
function heredocAt(src: string, i: number, lang: Language, unclosed: Set<string>): { bodyStart: number; end: number; interpolation: Interpolation } | null {
  if (!src.startsWith('<<', i) || (lang !== 'php' && lang !== 'rb')) return null;
  const opener = (lang === 'php' ? /<<<[ \t]{0,8}(["']?)([A-Za-z_]\w{0,60})\1/y : /<<[~-](["']?)([A-Z_]\w{0,60})\1/y);
  opener.lastIndex = i;
  const m = opener.exec(src);
  // A label with no end before has none now; many of those mean this is not code.
  if (!m || unclosed.has(m[2]) || unclosed.size > 20) return null;
  const bodyStart = src.indexOf('\n', opener.lastIndex);
  if (bodyStart === -1) return null;
  const closing = new RegExp(`\\n[ \\t]{0,200}${m[2]}\\b`, 'g');
  closing.lastIndex = bodyStart;
  const end = closing.exec(src);
  if (!end) { unclosed.add(m[2]); return null; }
  return { bodyStart, end: end.index, interpolation: m[1] === "'" ? '' : lang === 'php' ? 'php' : '#{' };
}

export function lex(src: string, lang: Language): LexedSource {
  const code: string[] = [];
  const view: string[] = [];
  const strings: StringLiteral[] = [];
  const n = src.length;
  let i = 0;
  let from = 0; // start of code not yet copied
  let lastSignificant = '';
  let lastWord = '';
  const unclosed = new Set<string>();

  // Open strings, innermost last. `braces` counts brackets inside an interpolation.
  interface Open { quote: Quote; start: number; braces: number; closeInterpolation: string; hadInterpolation: boolean; end?: number; command?: boolean }
  const open: Open[] = [];

  const copy = (to: number): void => {
    if (to > from) { const s = src.slice(from, to); code.push(s); view.push(s); }
    from = to;
  };
  const blank = (to: number, plain = false): void => {
    if (to > from) {
      const s = ' '.repeat(to - from);
      code.push(s);
      const text = plain ? src.slice(from, to) : '';
      view.push(plain && to - from <= 40 && SHORT_PLAIN.test(text) ? text : s);
    }
    from = to;
  };

  const readString = (): void => {
    // Reads literal text until the string closes or an interpolation opens.
    const s = open[open.length - 1];
    const q = s.quote;
    while (i < n) {
      if (s.end !== undefined ? i >= s.end : src.startsWith(q.close, i)) {
        if (s.end === undefined && !q.escapes && q.close === '"' && lang === 'cs' && src[i + 1] === '"') { i += 2; continue; }
        blank(i, !s.hadInterpolation);
        if (s.end === undefined) i += q.close.length;
        copy(i);
        open.pop();
        if (open.length === 0) strings.push({ start: s.start, end: i, quote: s.command ? '`' : q.close[0] });
        lastSignificant = '"';
        lastWord = '';
        return;
      }
      const c = src[i];
      if (c === '\n' && !q.multiline) {
        // An unclosed quote (an apostrophe in JSX text): give up at the line end.
        blank(i);
        open.pop();
        if (open.length === 0) strings.push({ start: s.start, end: i, quote: q.close[0] });
        lastSignificant = '"';
        return;
      }
      const interpolation = q.interpolation;
      if (interpolation !== '') {
        let opener = 0;
        let close = '}';
        if (interpolation === '${' && c === '$' && src[i + 1] === '{') opener = 2;
        else if (interpolation === '#{' && c === '#' && src[i + 1] === '{') opener = 2;
        else if (interpolation === '\\(' && c === '\\' && src[i + 1] === '(') { opener = 2; close = ')'; }
        else if (interpolation === '{' && c === '{') {
          if (src[i + 1] === '{') { i += 2; continue; }
          opener = 1;
        } else if (interpolation === 'kt' && c === '$' && src[i + 1] === '{') opener = 2;
        else if (interpolation === 'php' && c === '{' && src[i + 1] === '$') opener = 1;
        else if ((interpolation === 'kt' || interpolation === 'php') && c === '$') {
          // "$name", and in PHP "$name->field" and "$name[key]".
          IDENT.lastIndex = i + 1;
          if (IDENT.test(src)) {
            // PHP names include the `$`; Kotlin names do not.
            blank(interpolation === 'kt' ? i + 1 : i);
            i = IDENT.lastIndex;
            copy(i);
            s.hadInterpolation = true;
            continue;
          }
        }
        if (opener > 0) {
          blank(i);
          i += opener;
          copy(i);
          s.braces = 1;
          s.closeInterpolation = close;
          s.hadInterpolation = true;
          return;
        }
      }
      if (c === '\\' && q.escapes) { i += 2; continue; }
      i++;
    }
    blank(n);
    open.pop();
    if (open.length === 0) strings.push({ start: s.start, end: n, quote: q.close[0] });
  };

  // PHP files start as HTML: skip to the first tag.
  const skipHtml = (): void => {
    const tag = src.indexOf('<?', i);
    i = tag === -1 ? n : tag + (src.startsWith('<?php', tag) ? 5 : 2);
    blank(i);
  };
  if (lang === 'php') skipHtml();

  while (i < n) {
    const current = open[open.length - 1];
    if (current && current.braces === 0) { readString(); continue; }

    const c = src[i];
    if (current) {
      // Inside an interpolation: find the bracket that ends it.
      const closer = current.closeInterpolation;
      const opener = closer === ')' ? '(' : '{';
      if (c === opener) current.braces++;
      else if (c === closer && --current.braces === 0) { i++; copy(i); continue; }
      else if (c === '\n' && !current.quote.multiline) { copy(i); current.braces = 0; continue; }
    }

    // Comments
    const next = src[i + 1];
    const hashComment = c === '#' && (lang === 'py' || lang === 'rb' || (lang === 'php' && next !== '['));
    const slashComment = c === '/' && next === '/' && lang !== 'py' && lang !== 'rb';
    if (hashComment || slashComment) {
      copy(i);
      const end = src.indexOf('\n', i);
      i = end === -1 ? n : end;
      blank(i);
      continue;
    }
    if (c === '/' && next === '*' && lang !== 'py' && lang !== 'rb') {
      copy(i);
      const end = src.indexOf('*/', i + 2);
      i = end === -1 ? n : end + 2;
      blank(i);
      continue;
    }
    if (lang === 'php' && c === '?' && next === '>') { copy(i); skipHtml(); continue; }

    // Regular expression literals: their quotes are not strings.
    if (c === '/' && (lang === 'js' || lang === 'rb') &&
        (BEFORE_REGEX.has(lastSignificant) || lastWord === 'return' || lastWord === 'typeof')) {
      let j = i + 1;
      let inClass = false;
      while (j < n && src[j] !== '\n') {
        if (src[j] === '\\') { j += 2; continue; }
        if (src[j] === '[') inClass = true;
        else if (src[j] === ']') inClass = false;
        else if (src[j] === '/' && !inClass) break;
        j++;
      }
      if (src[j] === '/') { copy(i + 1); i = j; blank(i); i++; copy(i); lastSignificant = '"'; lastWord = ''; continue; }
      // Unclosed on this line: nothing later on the line can close it either.
      i = Math.max(i + 1, Math.min(j, n));
      lastSignificant = '"';
      continue;
    }

    if (c === '<' && next === '<') {
      const doc = heredocAt(src, i, lang, unclosed);
      if (doc) {
        copy(doc.bodyStart);
        i = doc.bodyStart;
        open.push({ quote: { open: '', close: '"', interpolation: doc.interpolation, multiline: true, escapes: true }, start: i, braces: 0, closeInterpolation: '', hadInterpolation: false, end: doc.end });
        continue;
      }
    }

    if (c === '%' && lang === 'rb') {
      // %x(cmd), %w[a b], %Q{text}
      PERCENT_LITERAL.lastIndex = i;
      const m = PERCENT_LITERAL.exec(src);
      if (m) {
        const close = { '(': ')', '[': ']', '{': '}', '|': '|' }[m[2]]!;
        const quote: Quote = { open: m[0], close, interpolation: /[xQWI]/.test(m[1]) ? '#{' : '', multiline: true, escapes: true };
        const start = i;
        i += m[0].length;
        copy(i);
        open.push({ quote, start, braces: 0, closeInterpolation: '', hadInterpolation: false, command: m[1] === 'x' });
        continue;
      }
    }

    if (c === '"' || c === "'" || c === '`') {
      const quote = quoteAt(src, i, lang);
      if (quote) {
        const start = i;
        i += quote.open.length;
        copy(i);
        open.push({ quote, start, braces: 0, closeInterpolation: '', hadInterpolation: false });
        continue;
      }
    }

    if (/\w/.test(c)) {
      IDENT.lastIndex = i;
      if (IDENT.test(src)) { lastWord = src.slice(i, Math.min(IDENT.lastIndex, i + 12)); i = IDENT.lastIndex; } else i++;
      lastSignificant = 'a';
      continue;
    }
    if (c === '\n') { if (lang === 'rb') { lastSignificant = '\n'; lastWord = ''; } } else if (c !== ' ' && c !== '\t' && c !== '\r') { lastSignificant = c; lastWord = ''; }
    i++;
  }
  copy(n);
  return { code: code.join(''), view: view.join(''), strings };
}
