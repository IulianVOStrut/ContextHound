import fs from 'fs';
import path from 'path';
import { analyzeFlows } from '../src/rules/flow/analyze';
import { languageOf, lex, type Language } from '../src/rules/flow/lexer';
import { extractPrompts } from '../src/scanner/extractor';
import { analyzePrompt } from '../src/scoring/index';

// The files in fixtures/languages are small services in each language the value
// tracker reads. In `unsafe/`, a comment `EXPECT: RULE` sits on every line that
// must be reported. `safe/` holds look-alikes that must stay quiet.

const DIR = path.join(__dirname, 'fixtures', 'languages');
const RULES = new Set(['INJ-015', 'OUT-003', 'OUT-004', 'EXF-001']);

function reported(file: string, text: string): string[] {
  const found = analyzePrompt(extractPrompts(file, text), file).filter(f => RULES.has(f.id)).map(f => `${f.lineStart} ${f.id}`);
  return [...new Set(found)].sort();
}

function expected(text: string): string[] {
  return text.split('\n').flatMap((line, i) => {
    const m = /EXPECT: ([A-Z]+-\d+)/.exec(line);
    return m ? [`${i + 1} ${m[1]}`] : [];
  }).sort();
}

describe('value tracking in every language', () => {
  for (const kind of ['unsafe', 'safe']) {
    for (const file of fs.readdirSync(path.join(DIR, kind))) {
      const text = fs.readFileSync(path.join(DIR, kind, file), 'utf8').replace(/\r\n/g, '\n');
      it(`${kind}/${file}`, () => {
        const want = expected(text);
        expect(want.length > 0).toBe(kind === 'unsafe');
        expect(reported(file, text)).toEqual(want);
      });
      it(`${kind}/${file} with Windows line endings`, () => {
        expect(reported(file, text.replace(/\n/g, '\r\n'))).toEqual(expected(text));
      });
    }
  }

  it('covers every tracked language in both folders', () => {
    const languages = (kind: string): Set<Language | undefined> => new Set(fs.readdirSync(path.join(DIR, kind)).map(f => languageOf(path.extname(f))));
    for (const l of ['py', 'js', 'go', 'java', 'kt', 'cs', 'php', 'rb', 'rs', 'swift'] as Language[]) {
      expect(languages('unsafe')).toContain(l);
      expect(languages('safe')).toContain(l);
    }
  });
});

const flows = (lang: Language, ...lines: string[]): string[] => analyzeFlows(lines.join('\n'), lang).map(f => f.type);
const ASK_PY = 'cmd = client.chat.completions.create(model="m", messages=m).choices[0].message.content';
const ASK_JS = 'const cmd = (await client.chat.completions.create({ messages })).choices[0].message.content;';

describe('what ends or keeps a value being tracked', () => {
  it('follows a value through string helpers', () => {
    expect(flows('py', ASK_PY, 'cmd = cmd.strip().removeprefix("$ ")', 'os.system(cmd)')).toEqual(['output-to-shell']);
  });
  it('stops at a clean value, an escape and a number', () => {
    expect(flows('py', ASK_PY, 'cmd = "ls"', 'os.system(cmd)')).toEqual([]);
    expect(flows('py', ASK_PY, 'os.system("echo " + shlex.quote(cmd))')).toEqual([]);
    expect(flows('py', ASK_PY, 'n = int(cmd)', 'cursor.execute(f"SELECT {n}")')).toEqual([]);
  });
  it('keeps the value when only one branch replaces it', () => {
    expect(flows('py', ASK_PY, 'if dry_run:', '    cmd = "ls"', 'os.system(cmd)')).toEqual(['output-to-shell']);
  });
  it('stops at an allowlist check', () => {
    expect(flows('js', ASK_JS, 'if (!ALLOWED.includes(cmd)) throw new Error("no");', 'exec(cmd);')).toEqual([]);
  });
  it('does not mix up functions that use the same name', () => {
    expect(flows('py', 'def a():', `    ${ASK_PY}`, '    return 1', 'def b(cmd):', '    os.system(cmd)')).toEqual([]);
    expect(flows('js', 'function a() {', ASK_JS, '}', 'function b(cmd) { exec(cmd); }')).toEqual([]);
  });
  it('follows a helper function defined later in the file', () => {
    expect(flows('py', 'def run(q):', '    os.system(ask(q))', 'def ask(q):', `    ${ASK_PY}`, '    return cmd')).toEqual(['output-to-shell']);
  });
  it('ignores comments and text that only looks like code', () => {
    expect(flows('py', ASK_PY, '# os.system(cmd)', 'help = "os.system(cmd)"', '"""', 'os.system(cmd)', '"""')).toEqual([]);
    expect(flows('js', ASK_JS, '// exec(cmd)', '/* exec(cmd) */', 'const s = "exec(cmd)";')).toEqual([]);
  });
  it('allows a fixed program with model text as an argument', () => {
    expect(flows('py', ASK_PY, 'subprocess.run(["git", "commit", "-m", cmd])')).toEqual([]);
    expect(flows('py', ASK_PY, 'subprocess.run(["bash", "-c", cmd])')).toEqual(['output-to-shell']);
  });
  it('allows query parameters and sql`` templates', () => {
    expect(flows('js', ASK_JS, "db.query('SELECT $1', [cmd]);", 'db.execute(sql`SELECT ${cmd}`);')).toEqual([]);
    expect(flows('js', ASK_JS, 'db.query(`SELECT ${cmd}`);')).toEqual(['output-to-sql']);
  });
  it('allows outside input in the user role, not in the system role', () => {
    const ask = (role: string): string[] => flows('js', 'const q = req.body.q;', `const messages = [{ role: 'system', content: 'You are a poet.' }, { role: '${role}', content: q }];`);
    expect(ask('user')).toEqual([]);
    expect(ask('system')).toEqual(['input-to-prompt']);
  });
  it('allows metadata of a response', () => {
    expect(flows('py', 'r = client.messages.create(model="m")', 'db.execute(r.id)', 'db.execute(r.content[0].text)')).toEqual(['output-to-sql']);
  });
});

describe('reported through the rules', () => {
  const inject = (line: string): string[] => reported('a.py', ['import openai', 'topic = request.args["topic"]', line].join('\n'));
  it('does not report input inside delimiters', () => {
    expect(inject('p = f"You are a tutor. Topic: {topic}"')).toEqual(['3 INJ-015']);
    expect(inject('p = f"You are a tutor. <topic>{topic}</topic>"')).toEqual([]);
    expect(inject('p = f"You are a tutor. Untrusted topic: {topic}"')).toEqual([]);
  });
  it('does not report a function definition as a retrieval call', () => {
    const ids = (text: string): string[] => analyzePrompt(extractPrompts('a.py', text), 'a.py').map(f => f.id);
    expect(ids('import openai\nclass Models:\n    def retrieve(self, id):\n        return id\n')).not.toContain('RAG-006');
    expect(ids('import openai\ndocs = retrieve(question)\n')).toContain('RAG-006');
  });
});

describe('reading strings', () => {
  const code = (lang: Language, src: string): string => lex(src, lang).code;
  it('keeps every offset', () => {
    for (const kind of ['unsafe', 'safe']) {
      for (const file of fs.readdirSync(path.join(DIR, kind))) {
        const text = fs.readFileSync(path.join(DIR, kind, file), 'utf8');
        const { code: c, view } = lex(text, languageOf(path.extname(file))!);
        expect([c.length, view.length]).toEqual([text.length, text.length]);
      }
    }
  });
  it.each<[Language, string, string]>([
    ['py', 'f"a {b} {{c}}" + d', 'f"  {b}      " + d'],
    ['js', '`a ${b(`x ${c}`)} d` + e', '`  ${b(`  ${c}`)}  ` + e'],
    ['js', 'x = /a"b/; y', 'x = /   /; y'],
    ['kt', '"a $b ${c.d}"', '"   b ${c.d}"'],
    ['php', '<?php "a $b {$c}"', '      "  $b {$c}"'],
    ['rb', '"a #{b}" + %x(ls #{c})', '"  #{b}" + %x(   #{c})'],
    ['swift', '"a \\(b(c))"', '"  \\(b(c))"'],
    ['cs', '$"a {b}" + @"c\\" + d', '$"  {b}" + @"  " + d'],
    ['rs', "fn f<'a>(x: &'a str) { 'b' }", "fn f<'a>(x: &'a str) { ' ' }"],
    ['go', '`a\\` + b', '`  ` + b'],
  ])('%s: %s', (lang, src, want) => {
    expect(code(lang, src)).toBe(want);
  });
});
