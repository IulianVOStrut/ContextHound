import { allRules } from '../src/rules/index';
import { scoreMitigations } from '../src/rules/mitigation';
import { extractPrompts } from '../src/scanner/extractor';
import type { ExtractedPrompt } from '../src/scanner/extractor';
import { createGuard } from '../src/runtime/index';
import { outputUrls } from '../src/runtime/output';
import { maskSecrets } from '../src/rules/secrets';
import { buildPrComment } from '../src/report/prComment';
import type { ScanResult } from '../src/types';

// Regression guard against super-linear regexes. Scanned files are untrusted
// (a pull request can add any content), so a rule that backtracks
// quadratically or worse lets a single file stall CI.
//
// Each input is ~100k characters. A linear rule handles that in a few
// milliseconds; the quadratic patterns this suite was written against took
// 1 to 10 seconds, and the cubic INJ-006 pattern over a minute. The budget
// leaves a wide margin for slow CI runners.

const SIZE = 100_000;
const BUDGET_MS = 750;

// Tokens that triggered pathological backtracking in fuzzing, plus generic ones.
const TOKENS = [
  ' ', 'ab', '> ', 'wget ', 'http://', '${', 'f"', '<!-- ignore ', '`', '{',
  'user: ', '"content": "', 'role: "system", content: x ', '${input} ',
  // Markdown and HTML openers with no closer (link, image and delimiter scans).
  '[', '[\\', '![', '<user>', '```', '[USER]', '<img ', '<a ', '](', '][',
  // Secret masking: long words, scheme-like runs, flag, query and header names.
  'a-', 'a', '://u:', '--token ', '--api-key=', '?key=', '&token=', 'x-token:', 'eyJaaaaaaaaaaaa.',
];

type Shape = 'line' | 'lines';

function makeText(token: string, shape: Shape): string {
  const reps = Math.ceil(SIZE / token.length);
  return shape === 'line' ? token.repeat(reps) : Array(Math.min(reps, 20_000)).fill(token).join('\n');
}

const COMBOS: Array<{ kind: ExtractedPrompt['kind']; file: string }> = [
  { kind: 'raw', file: 'SKILL.md' },
  { kind: 'code-block', file: 'agent.ts' },
  { kind: 'code-block', file: 'agent.py' },
  { kind: 'object-field', file: 'package.json' },
];

describe('rules run in linear time on pathological input', () => {
  for (const token of TOKENS) {
    for (const shape of ['line', 'lines'] as Shape[]) {
      it(`token ${JSON.stringify(token)} as ${shape}`, () => {
        const text = makeText(token, shape);
        const lineEnd = text.split('\n').length;
        const slow: string[] = [];
        for (const { kind, file } of COMBOS) {
          const prompt: ExtractedPrompt = { text, lineStart: 1, lineEnd, kind };
          for (const rule of allRules) {
            const t0 = Date.now();
            rule.check(prompt, file);
            const ms = Date.now() - t0;
            if (ms > BUDGET_MS) slow.push(`${rule.id} (${kind}, ${file}): ${ms}ms`);
          }
          const t0 = Date.now();
          scoreMitigations(prompt);
          const ms = Date.now() - t0;
          if (ms > BUDGET_MS) slow.push(`mitigations (${kind}): ${ms}ms`);
        }
        expect(slow).toEqual([]);
      });
    }
  }

  it('prompt extraction is linear on long lines and many lines', () => {
    for (const token of TOKENS) {
      for (const shape of ['line', 'lines'] as Shape[]) {
        const text = makeText(token, shape);
        for (const file of ['a.ts', 'a.py', 'a.md', 'a.json', 'a.yaml', 'SKILL.md']) {
          const t0 = Date.now();
          extractPrompts(file, text);
          expect(Date.now() - t0).toBeLessThan(BUDGET_MS);
        }
      }
    }
  });
});

// Openers with no closer, each followed by a long run that a pattern used to
// rescan from every position. The generic tokens above do not reach these: the
// pattern only backtracks after its own keyword.
const OPENERS: Array<[file: string, prefix: string, unit: string, suffix?: string]> = [
  // Whitespace that two adjacent quantifiers could both consume.
  ['agent.ts', 'Buffer.from(', ' '], ['agent.ts', 'btoa(', ' '], ['agent.ts', 'JSON.parse(', ' '],
  ['agent.py', 'json.loads(', ' '], ['agent.ts', '${JSON.stringify(', ' '], ['agent.ts', '{ role: "tool", content:', ' '],
  ['agent.ts', 'const plan =', ' '], ['prompts/p.txt', 'keep this', ' '], ['agent.ts', 'rm', ' '],
  // Keywords repeated on one line.
  ['agent.ts', '', 'goal: '], ['agent.ts', '', 'rm '], ['agent.ts', '', 'nc '], ['agent.ts', '', 'npm install '],
  ['agent.ts', '', 'tool_call('], ['agent.ts', '', 'exec('], ['agent.ts', '', 'shell_exec('], ['agent.ts', '', 'catch('],
  ['agent.ts', '', 'charCodeAt('], ['agent.ts', '', 'codecs.encode('], ['agent.ts', '', 'messages.push('],
  ['agent.ts', '', '.filter('], ['agent.ts', '', 'langchain'], ['agent.ts', '', 'gemini'], ['agent.ts', '', 'image'],
  ['agent.ts', '', 'base64'], ['agent.ts', '', 'google'], ['agent.ts', '', 'hub'], ['agent.ts', '', 'index'],
  ['agent.ts', '', 'AWS'], ['agent.ts', '', '<context '], ['agent.ts', '', 'content: '],
  ['agent.py', '', 'load(', 'allowed_objects'], ['SKILL.md', '', 'SKILL.md '], ['agent.ts', '', 'globalState['],
  ['agent.ts', '', 'new StdioClientTransport({'], ['agent.ts', 'bug bounty ', 'escalat'], ['agent.ts', '![a](https://a.example/', '/{'],
  // Strings and templates that never close.
  ['agent.ts', 'exec(`', '${'], ['agent.ts', 'exec(`', '${a}'], ['agent.ts', 'server.tool(`', '${'],
  ['agent.ts', 'server.tool("', ';'], ['agent.py', 'subprocess.run(f"', '{a}'], ['agent.ts', 'Authorization: `', '${'],
  // Java and Kotlin process calls.
  ['A.java', '', 'new ProcessBuilder("sh","-c","a"+b)'], ['A.java', 'Runtime.getRuntime().exec("a"', '+b'], ['A.java', 'String c = "a"+b; ', 'Runtime.getRuntime().exec(c);'],
  ['A.java', '', 'Runtime.getRuntime().exec(c);void f('], ['A.java', 'Runtime.getRuntime().exec("a" + ', 'a.'], ['A.java', 'Runtime.getRuntime().exec("a" + ', '(a ? "b" '],
  ['A.java', '', 'Runtime.getRuntime().exec(a ? "b" : '], ['A.kt', '', 'Runtime.getRuntime().exec(if (a) "b" else '], ['A.java', 'Runtime.getRuntime().exec("a" + ', 'A'],
  ['A.kt', '', 'ProcessBuilder('], ['A.kt', '', 'ProcessBuilder("sh","-c","$a")'], ['A.kt', '', 'Runtime.getRuntime().exec("$a")'],
  ['A.kt', '', 'Runtime.getRuntime().exec("$a")\n'], ['A.kt', '', 'a = Runtime.getRuntime();a.exec(c)'], ['A.kt', 'Runtime.getRuntime().exec("', '${quote('],
  ['A.kt', 'val c = "$a"; ', 'Runtime.getRuntime().exec(c);'], ['A.kt', 'getRuntime', ' '], ['A.kt', '', 'fun '], ['A.kt', '', 'fun c = Runtime.getRuntime().exec(c);'], ['A.kt', 'Runtime.getRuntime().exec("${', 'quote'],
  // Agent and MCP configuration files.
  ['.mcp.json', '{"mcpServers":{"a":{"command":"sh","args":["-c","', 'curl ', '"]}}}'],
  ['.codex/config.toml', '[mcp_servers.a]\nenv = {', 'a'], ['.codex/config.toml', '[mcp_servers.a]\nargs = ["', '\\"'],
  ['.github/workflows/a.yml', 'run: claude -p "', '${{ '], ['.github/workflows/a.yml', 'run: claude --dangerously-skip-permissions ', '=/a '],
  ['.github/workflows/a.yml', 'run: echo ${{ github.head_ref }} # uses: a/', 'claude'],
];

describe('rules run in linear time after their own keyword', () => {
  // Rules first check what a file is about. FULL satisfies most of those checks;
  // PLAIN leaves the checks themselves to search the whole text.
  const PLAIN = 'import OpenAI from "openai";\nmessages.push({ role: "user", content: x });\n';
  const FULL = [
    'import OpenAI from "openai";',
    'import { McpServer, StdioClientTransport } from "@modelcontextprotocol/sdk";',
    'from langchain.load import loads',
    'messages.push({ role: "user", content: x });',
    'const docs = vectorStore.query(q); whisper(audio); fetch(url);',
    'try { agent.run(task) }',
    '',
  ].join('\n');
  it.each(OPENERS)('%s: %j then %j repeated', (file, prefix, unit, suffix = '') => {
    const body = `${prefix}${unit.repeat(Math.ceil(SIZE / unit.length))}${suffix}`;
    const runs: Array<[text: string, kind: ExtractedPrompt['kind']]> = /^\.(?:mcp|codex|github)/.test(file)
      ? [[body, 'config']]
      : [[PLAIN + body, 'code-block'], [FULL + body, 'code-block'], [body, 'template-string'], [body, 'raw']];
    const slow: string[] = [];
    for (const [text, kind] of runs) {
      const lineEnd = text.split('\n').length;
      for (const rule of allRules) {
        const t0 = Date.now();
        rule.check({ text, lineStart: 1, lineEnd, kind }, file);
        const ms = Date.now() - t0;
        if (ms > BUDGET_MS) slow.push(`${rule.id} (${kind}): ${ms}ms`);
      }
    }
    const t0 = Date.now();
    maskSecrets(body);
    if (Date.now() - t0 > BUDGET_MS) slow.push('maskSecrets');
    expect(slow).toEqual([]);
  });

  it('maskSecrets on unfinished JSON Web Tokens', () => {
    for (const text of ['eyJh'.repeat(SIZE / 4), `${'eyJh'.repeat(SIZE / 4)}.eyJ`]) {
      const t0 = Date.now();
      maskSecrets(text);
      expect(Date.now() - t0).toBeLessThan(BUDGET_MS);
    }
  });
});

describe('rules never throw on hostile identifiers', () => {
  // INJ-001 and INJ-007 build RegExps from variable names found in scanned
  // text; unescaped, these crashed the whole scan.
  const hostile = [
    'const p = `You are a bot.\n${foo(} ${input}\n`;',
    'const p = `Answer\n${a[} ${userInput}\n`;',
    'const q = `\n```${a[}```\n`;',
    'const q = `\n```${(a+)+$}```\n`;',
  ];
  for (const text of hostile) {
    it(JSON.stringify(text.slice(0, 40)), () => {
      const lines = text.split('\n').length;
      for (const kind of ['template-string', 'code-block', 'raw'] as const) {
        for (const rule of allRules) {
          expect(() => rule.check({ text, lineStart: 1, lineEnd: lines, kind }, 'x.ts')).not.toThrow();
        }
      }
    });
  }
});

// The runtime guard reads live, attacker-controlled messages and model output,
// so its own scans (link and image extraction, URL checks) are held to the
// same budget.
describe('maskSecrets runs in linear time on secret-named keys', () => {
  it.each([
    'password=', 'password: ', 'token', 'token ', 'pwd:=', 'api_key="', 'secret=a', 'password=a(', 'password=1,',
  ])('%j repeated', unit => {
    const text = unit.repeat(Math.ceil(200_000 / unit.length));
    const t0 = Date.now();
    maskSecrets(text);
    maskSecrets(`password${' '.repeat(200_000)}x`);
    maskSecrets(`password=${'a'.repeat(200_000)}`);
    expect(Date.now() - t0).toBeLessThan(BUDGET_MS);
  });
});

describe('runtime guard runs in linear time on pathological input', () => {
  const guard = createGuard({ policy: {}, output: { canaries: ['canary-1'] } });
  for (const token of TOKENS) {
    it(`token ${JSON.stringify(token)}`, () => {
      const text = makeText(token, 'line');
      const slow: string[] = [];
      const time = (label: string, fn: () => unknown) => {
        const t0 = Date.now();
        fn();
        const ms = Date.now() - t0;
        if (ms > BUDGET_MS) slow.push(`${label}: ${ms}ms`);
      };
      time('outputUrls', () => outputUrls(text));
      time('maskSecrets', () => maskSecrets(text));
      time('inspect', () => guard.inspect([{ role: 'user', content: text }]));
      time('inspectOutput', () => guard.inspectOutput(text, [{ role: 'system', content: text.slice(0, 2000) }]));
      expect(slow).toEqual([]);
    });
  }
});

// Prompt extraction runs on every scanned file before any rule. The rule suite
// above never reached it, which is how quadratic patterns in the extractor
// slipped through. Each case is a prefix plus a long run of filler, on a code
// file that mentions an LLM SDK so the code paths run.
describe('prompt extraction runs in linear time on pathological input', () => {
  // 300k characters: linear code takes milliseconds, the quadratic patterns
  // this guards against took several seconds (and minutes for some).
  const N = 300_000;
  const cases: Array<[string, string, string]> = [
    ['messages + spaces', 'messages', ' '.repeat(N) + 'x'],
    ['messages?. + tabs', 'messages?.', '\t'.repeat(N) + 'x'],
    ['unclosed template literals', 'const p = ', '`\\'.repeat(N / 2)],
    ['escaped backticks', 'const p = `', '\\`'.repeat(N / 2)],
    ['Buffer.from( repeated', '', 'Buffer.from('.repeat(N / 12)],
    ['throw + spaces before literals', '', ('throw ' + ' '.repeat(100) + '`you must`; ').repeat(N / 120)],
    ['memory.add( spacing', 'memory', ' '.repeat(N) + '.'],
  ];
  for (const [name, prefix, filler] of cases) {
    for (const file of ['agent.ts', 'agent.py']) {
      it(`${name} (${file})`, () => {
        const text = `import OpenAI from "openai";\n${prefix}${filler}`;
        const t0 = Date.now();
        extractPrompts(file, text);
        expect(Date.now() - t0).toBeLessThan(BUDGET_MS);
      });
    }
  }

  it('PR comment trims a blob URL with many trailing slashes in linear time', () => {
    const f = { id: 'JBK-001', title: 't', severity: 'high' as const, confidence: 'high' as const, evidence: 'e', file: 'a.ts', lineStart: 1, lineEnd: 1, remediation: 'r', riskPoints: 30 };
    const result = { repoScore: 30, scoreLabel: 'medium', files: [{ file: 'a.ts', findings: [f], fileScore: 30 }], allFindings: [f], threshold: 60, passed: true } as ScanResult;
    const t0 = Date.now();
    buildPrComment(result, { blobBaseUrl: `https://x${'/'.repeat(200_000)}a` });
    expect(Date.now() - t0).toBeLessThan(BUDGET_MS);
  });
});
