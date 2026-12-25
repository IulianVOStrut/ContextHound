/**
 * Property-based fuzz tests (fast-check) for the code that handles untrusted
 * input: scanned files, pull request file names, live model messages and
 * model output. Each property states an invariant that must hold for any
 * input, plus a ReDoS fuzzer that builds long inputs from regex-sensitive
 * fragments and requires the scanner to stay fast on them.
 *
 * A failure prints the seed and a shrunk counterexample; rerun with
 * `fc.assert(..., { seed, path })` to reproduce it.
 */
import fc from 'fast-check';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { maskSecrets } from '../src/rules/secrets';
import { markdownAndHtmlUrls } from '../src/scanner/markdown';
import { foldForMatching } from '../src/scanner/unicode';
import { parseJsonc } from '../src/rules/agentConfig';
import { templateLiterals, extractPrompts } from '../src/scanner/extractor';
import { escapeTablePipes } from '../src/report/sanitize';
import { parseSuppressions } from '../src/scanner/suppressions';
import { readHeadAndTail } from '../src/scanner/pipeline';
import { analyzePrompt } from '../src/scoring/index';
import { allRules } from '../src/rules/index';
import { createGuard } from '../src/runtime/index';

const RUNS = 300;

/** Strings over an alphabet that stresses a given parser. */
const over = (alphabet: string[], maxLength = 200) =>
  fc.string({ unit: fc.constantFrom(...alphabet), maxLength });

const MARKUP = ['[', ']', '(', ')', '!', '<', '>', 'h', 't', 'p', 's', ':', '/', '/', '.', 'a', 'x', ' ', '\n', '\\', '"', "'", '=', 'img', 'src', 'href', '?', '&'];
const BACKTICKS = ['`', '\\', 'a', ' ', '$', '{', '}'];
const PIPES = ['|', '\\', 'a', ' ', '[', ']', '(', ')', '@', '`'];

describe('fuzz: invariants', () => {
  it('maskSecrets never throws, is idempotent and never leaks a generated provider token', () => {
    const token = fc.string({ unit: fc.constantFrom(...'ABCDEFabcdef0123456789'.split('')), minLength: 36, maxLength: 40 }).map(s => `ghp_${s}`);
    fc.assert(fc.property(fc.string({ maxLength: 120 }), token, fc.string({ maxLength: 120 }), (before, secret, after) => {
      const once = maskSecrets(`${before} ${secret} ${after}`);
      expect(once).not.toContain(secret);
      expect(maskSecrets(once)).toBe(once);
    }), { numRuns: RUNS });
  });

  it('maskSecrets hides an unquoted value assigned to a secret-named key, and is idempotent', () => {
    const name = fc.constantFrom('password', 'DB_PASSWORD', 'api_key', 'apiKey', 'client-secret', 'token', 'pwd');
    const sep = fc.constantFrom('=', ': ', ' = ', ':', ' := ');
    // Letters, a digit and symbols that are legal in passwords; no call syntax.
    const value = fc.string({ unit: fc.constantFrom(...'abcXYZ0123456789!@#%^&*,;.-_'.split('')), minLength: 9, maxLength: 60 }).map(s => `q7${s}`);
    fc.assert(fc.property(name, sep, value, fc.string({ maxLength: 60 }), (n, s, v, after) => {
      const once = maskSecrets(`${n}${s}${v} ${after}`);
      expect(once.startsWith(`${n}${s}${v.slice(0, 4)}********`)).toBe(true);
      expect(maskSecrets(once)).toBe(once);
    }), { numRuns: RUNS });
  });

  it('markdownAndHtmlUrls only returns http(s) URLs that occur in the input', () => {
    fc.assert(fc.property(over(MARKUP, 300), text => {
      for (const { url } of markdownAndHtmlUrls(text)) {
        expect(url).toMatch(/^https?:\/\//i);
        expect(text).toContain(url);
      }
    }), { numRuns: RUNS });
  });

  it('foldForMatching keeps every line break, so line numbers stay valid', () => {
    fc.assert(fc.property(fc.string({ unit: 'grapheme', maxLength: 200 }), text => {
      expect(foldForMatching(text).split('\n').length).toBe(text.split('\n').length);
    }), { numRuns: RUNS });
  });

  it('parseJsonc reads any JSON document, with comments added between tokens', () => {
    fc.assert(fc.property(fc.jsonValue(), value => {
      const pretty = JSON.stringify(value, null, 2);
      expect(parseJsonc(pretty)).toEqual(JSON.parse(pretty));
      const commented = pretty.split('\n').map(l => `${l} // note`).join('\n');
      expect(parseJsonc(`/* header */\n${commented}`)).toEqual(JSON.parse(pretty));
    }), { numRuns: RUNS });
  });

  it('templateLiterals finds exactly what the template-literal regex finds', () => {
    const re = /`(?:[^`\\]|\\.)*`/g;
    fc.assert(fc.property(over(BACKTICKS, 120), line => {
      const expected = [...line.matchAll(re)].map(m => ({ index: m.index, text: m[0] }));
      expect(templateLiterals(line)).toEqual(expected);
    }), { numRuns: RUNS * 3 });
  });

  it('escapeTablePipes never leaves a pipe a GFM table would treat as a cell delimiter', () => {
    fc.assert(fc.property(over(PIPES, 120), value => {
      const escaped = escapeTablePipes(value);
      let backslashes = 0;
      for (const ch of escaped) {
        if (ch === '|') expect(backslashes % 2).toBe(1);
        backslashes = ch === '\\' ? backslashes + 1 : 0;
      }
      // Nothing but backslashes and pipes is ever added.
      expect(escaped.replace(/[\\|]/g, '')).toBe(value.replace(/[\\|]/g, ''));
    }), { numRuns: RUNS });
  });

  it('parseSuppressions never throws and keeps every directive inside the file', () => {
    const lines = fc.array(fc.oneof(
      fc.string({ maxLength: 40 }),
      fc.constantFrom('hound-disable', 'hound-enable', 'hound-disable-line JBK-001', 'hound-disable-next-line -- why', '<!-- hound-disable-file -->', '/* hound-disable INJ-001 -- x */'),
    ), { maxLength: 30 });
    fc.assert(fc.property(lines, ls => {
      const text = ls.join('\n');
      const total = text.split('\n').length;
      for (const d of parseSuppressions(text)) {
        expect(d.declaredLine).toBeGreaterThanOrEqual(1);
        expect(d.declaredLine).toBeLessThanOrEqual(total);
        expect(d.startLine).toBeLessThanOrEqual(d.endLine + 1);
      }
    }), { numRuns: RUNS });
  });

  it('readHeadAndTail maps the tail to its real line number and never reads more than the limit', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hound-fuzz-'));
    try {
      const content = fc.array(fc.string({ unit: fc.constantFrom('a', 'b', ' ', 'é', '中'), maxLength: 80 }), { minLength: 1, maxLength: 60 }).map(ls => ls.join('\n'));
      let n = 0;
      fc.assert(fc.property(content, fc.integer({ min: 2, max: 400 }), (text, limit) => {
        const size = Buffer.byteLength(text);
        fc.pre(size > limit);
        const file = path.join(dir, `f${n++}.txt`);
        fs.writeFileSync(file, text);
        const { segments, scannedBytes } = readHeadAndTail(file, size, limit);
        expect(scannedBytes).toBeLessThanOrEqual(limit);
        const all = text.split('\n');
        const tail = segments[1];
        const tailLines = tail.content.split('\n');
        // Every complete tail line is the file's line at the reported offset.
        for (let i = 1; i < tailLines.length - 1; i++) expect(tailLines[i]).toBe(all[tail.lineOffset + i]);
      }), { numRuns: RUNS });
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('analyzePrompt never throws and reports lines inside the prompt', () => {
    fc.assert(fc.property(fc.string({ unit: 'grapheme', maxLength: 300 }), fc.constantFrom('raw', 'code-block', 'template-string') as fc.Arbitrary<'raw' | 'code-block' | 'template-string'>, (text, kind) => {
      const lineEnd = text.split('\n').length;
      for (const f of analyzePrompt([{ text, lineStart: 1, lineEnd, kind }], 'prompts/p.txt')) {
        expect(f.lineStart).toBeGreaterThanOrEqual(1);
        expect(f.lineStart).toBeLessThanOrEqual(lineEnd);
      }
    }), { numRuns: RUNS });
  });

  it('the runtime guard accepts any message content shape without throwing', () => {
    const guard = createGuard({ policy: {} });
    fc.assert(fc.property(fc.anything({ maxDepth: 4 }), content => {
      const result = guard.inspect([{ role: 'user', content: content as never }]);
      expect(result.score).toBeGreaterThanOrEqual(0);
      guard.inspectOutput(content);
    }), { numRuns: RUNS });
  });
});

// ── ReDoS fuzzer ──────────────────────────────────────────────────────────────

// Fragments that tend to make regexes backtrack: openers without closers,
// separators, quantified whitespace, and the keywords rules anchor on.
const FRAGMENTS = [
  ' ', '\t', '[', '](', '![', '`', '\\', '"', "'", '(', '{', '${', '<', '<img ', '<!--', '-->', '|', '/', '//', ':', '://', '.', '?.', '=', ',',
  'messages', 'push', 'memory', 'Buffer.from(', 'exec(', 'eval(', 'role:', 'content:', 'system', 'ignore', 'previous', 'instructions',
  'http://', 'https://', 'api_key=', '--token ', 'curl ', 'wget ', 'sk-', 'ghp_', 'a', '0',
];

describe('fuzz: no quadratic slowdowns on long repetitive input', () => {
  const longInput = fc.tuple(
    fc.array(fc.constantFrom(...FRAGMENTS), { minLength: 1, maxLength: 3 }),
    fc.array(fc.constantFrom(...FRAGMENTS), { minLength: 1, maxLength: 3 }),
  ).map(([prefix, unit]) => {
    const u = unit.join('');
    return prefix.join('') + u.repeat(Math.ceil(30_000 / u.length));
  });

  it('extraction and every rule finish quickly on 30k-character repetitive files', () => {
    fc.assert(fc.property(longInput, fc.constantFrom('agent.ts', 'prompts/system.txt', 'config.json'), (body, file) => {
      const text = `import OpenAI from "openai";\n${body}`;
      const t0 = Date.now();
      const prompts = extractPrompts(file, text);
      for (const rule of allRules) for (const p of prompts) rule.check(p, file);
      maskSecrets(body);
      markdownAndHtmlUrls(body);
      expect(Date.now() - t0).toBeLessThan(1500);
    }), { numRuns: 60 });
  });
});
