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
  it('reports a program chosen by the model, also inside a list', () => {
    expect(flows('py', ASK_PY, 'subprocess.run([cmd])')).toEqual(['output-to-shell']);
    expect(flows('py', ASK_PY, 'subprocess.run([cmd, "--help"])')).toEqual(['output-to-shell']);
    expect(flows('py', ASK_PY, 'subprocess.run(["echo", cmd])')).toEqual([]);
    expect(flows('py', ASK_PY, 'args = [cmd, "--help"]', 'subprocess.run(args)')).toEqual(['output-to-shell']);
  });
  it('allows a fixed program whose arguments are collected first', () => {
    expect(flows('py', ASK_PY, 'args = ["git", "commit", "-m", cmd]', 'subprocess.run(args)')).toEqual([]);
    expect(flows('py', ASK_PY, 'args = ["git", "commit"]', 'args.append(cmd)', 'subprocess.run(args)')).toEqual([]);
    expect(flows('py', ASK_PY, 'args = ["bash", "-c"]', 'args.append(cmd)', 'subprocess.run(args)')).toEqual(['output-to-shell']);
    const java = (list: string): string[] => flows('java', 'void a(Model model) {', '  String cmd = model.generate("x");', `  new ProcessBuilder(List.of(${list})).start();`, '}');
    expect(java('"notify-send", cmd')).toEqual([]);
    expect(java('cmd, "-v"')).toEqual(['output-to-shell']);
    expect(java('"bash", "-c", cmd')).toEqual(['output-to-shell']);
  });
  it('tells reading a secret from naming one', () => {
    expect(flows('js', 'const systemPrompt = "process.env.API_KEY";')).toEqual([]);
    expect(flows('js', 'const name = "process.env.API_KEY";', 'const systemPrompt = "You are a bot. Set " + name;')).toEqual([]);
    expect(flows('js', 'const systemPrompt = "You are a bot. Key: " + process.env.API_KEY;')).toEqual(['secret-to-prompt']);
    expect(flows('py', 'p = "You are a bot. Key: " + os.environ["API_KEY"]')).toEqual(['secret-to-prompt']);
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
  it('reads the role from the class of a message', () => {
    const list = (last: string): string[] => flows('java', 'String a(@RequestParam String q) {', `  var m = List.of(SystemMessage.from("You are a poet."), ${last});`, '}');
    expect(list('UserMessage.from(q)')).toEqual([]);
    expect(list('SystemMessage.from(q)')).toEqual(['input-to-prompt']);
  });
  it('reports input joined to the text of a question for the model', () => {
    const ask = (arg: string): string[] => flows('java', 'String a(@RequestParam String city) {', `  return chat.prompt(${arg}).call().content();`, '}');
    expect(ask('"Check the weather in " + city')).toEqual(['input-to-prompt']);
    expect(ask('city')).toEqual([]);
  });
  it('finds the query after a Go context', () => {
    const run = (call: string): string[] => flows('go', 'func (s Chain) Call(ctx context.Context) {', '\tout, err := Predict(ctx, s.LLMChain, inputs)', '\tquery := extractSQLQuery(out)', `\ts.Database.${call}`, '}');
    expect(run('Query(ctx, query)')).toEqual(['output-to-sql']);
    expect(run('Query(ctx, "SELECT $1", query)')).toEqual([]);
    expect(run('Query("SELECT $1", query)')).toEqual([]);
  });
  it('allows metadata of a response', () => {
    expect(flows('py', 'r = client.messages.create(model="m")', 'db.execute(r.id)', 'db.execute(r.content[0].text)')).toEqual(['output-to-sql']);
  });
});

describe('functions that may return nothing', () => {
  it('reads the body after a nullable return type', () => {
    const kt = (type: string): string[] => flows('kt', `fun story(@RequestParam topic: String)${type} {`, '  return client.prompt().system("You are a writer. Write about $topic").call().content()', '}');
    expect(kt(': String?')).toEqual(['input-to-prompt']);
    expect(kt(': String')).toEqual(['input-to-prompt']);
    const swift = (type: string): string[] => flows('swift', `func run() -> ${type} {`, '  let reply = llm.generate("x")', '  let task = Process()', '  task.arguments = ["-c", reply]', '  return "done"', '}');
    expect(swift('String?')).toEqual(['output-to-shell']);
    expect(swift('String')).toEqual(['output-to-shell']);
  });
  it('keeps names apart between such functions', () => {
    expect(flows('kt', 'fun a(@RequestParam q: String): String? {', '  return q', '}', 'fun b(q: String): String? {', '  return "You are a bot for $q"', '}')).toEqual([]);
  });
  it('ends a line after a nullable type', () => {
    expect(flows('kt', 'fun a(@RequestParam q: String) {', '  var last: String?', '  val prompt = "You are a bot for $q"', '}')).toEqual(['input-to-prompt']);
  });
  it('reads a Swift choice that is split after its question mark', () => {
    const swift = (choice: string): string[] => flows('swift', 'let reply = llm.generate("x")', ...choice.split('\n'), 'let task = Process()', 'task.arguments = ["-c", cmd]');
    expect(swift('let cmd = flag ?\n  reply : "ls"')).toEqual(['output-to-shell']);
    expect(swift('let cmd = flag ? reply : "ls"')).toEqual(['output-to-shell']);
    expect(swift('var last: String?\nlet cmd = reply')).toEqual(['output-to-shell']);
  });
  it('still reads an object after a question mark in TypeScript', () => {
    expect(flows('js', 'const m = named ? { role: "system", content: "You are " + req.query.x } : null;')).toEqual(['input-to-prompt']);
    expect(flows('js', 'const m = named ? { role: "user", content: req.query.x } : null;')).toEqual([]);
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

describe('older rules on the files that are now read whole', () => {
  const ids = (file: string, ...lines: string[]): string[] => analyzePrompt(extractPrompts(file, lines.join('\n')), file).map(f => f.id);
  it('RAG-006 ignores web responses, comments and definitions', () => {
    expect(ids('A.java', 'import org.springframework.ai.chat.client.ChatClient;', 'var r = restClient.get().uri(u)', '  .retrieve()', '  .body(String.class);')).not.toContain('RAG-006');
    expect(ids('a.go', 'import "github.com/tmc/langchaingo/llms"', '// SimilaritySearch(q) finds documents', 'func (s Store) SimilaritySearch(q string) {}')).not.toContain('RAG-006');
    expect(ids('a.go', 'import "github.com/tmc/langchaingo/llms"', 'docs, err := store.SimilaritySearch(ctx, q, 2)')).toContain('RAG-006');
  });
  it('RAG-005 and RAG-006 report search calls with a longer name', () => {
    const search = (call: string): string[] => ids('a.rb', 'require "openai"', call);
    for (const call of ['rows = schema.asymmetric_similarity_search(vector, limit: 3)', 'rows = store.similarity_search(q)', 'docs = await store.asimilarity_search(q)', 'docs = store.max_similarity_search_with_score(q)']) {
      expect(search(call)).toEqual(expect.arrayContaining(['RAG-005', 'RAG-006']));
    }
    for (const name of ['asymmetric_similarity_search', 'similarity_search', 'retrieve']) {
      for (const def of [`def ${name}(vector)`, `def self.${name}(vector)`]) expect(search(def)).not.toContain('RAG-006');
      expect(search(`docs = self.${name}(vector)`)).toContain('RAG-006');
    }
    expect(search('describe "#symmetric_similarity_search" do')).not.toContain('RAG-006');
  });
  it('CMD-001 ignores a system message in Kotlin', () => {
    const kt = (line: string): string[] => ids('A.kt', 'import org.springframework.ai.chat.client.ChatClient', line);
    expect(kt('val r = client.prompt().system("Write about $topic").call()')).not.toContain('CMD-001');
    expect(kt('    .system("Write about $topic")')).not.toContain('CMD-001');
    expect(ids('a.php', '<?php', 'use OpenAI;', '$x = "a".system("ls $dir");')).toContain('CMD-001');
    expect(ids('a.php', '<?php', 'use OpenAI;', '$x = getHeader().system("ls $dir");')).toContain('CMD-001');
  });
  describe('CMD-001 in Kotlin', () => {
    const lines = (...body: string[]): number[] => {
      const text = ['import com.aallam.openai.client.OpenAI', ...body].join('\n');
      return analyzePrompt(extractPrompts('A.kt', text), 'A.kt').filter(f => f.id === 'CMD-001').map(f => f.lineStart).sort((a, b) => a - b);
    };
    it.each([
      ['a string with a variable', 'Runtime.getRuntime().exec("ls $dir")'],
      ['a string with an expression', 'val p = Runtime.getRuntime().exec("ls ${dir.path}")'],
      ['a raw string', 'Runtime.getRuntime().exec("""ls "$dir" """)'],
      ['an environment after the command', 'Runtime.getRuntime().exec("ls $dir", env)'],
      ['a shell in an array', 'Runtime.getRuntime().exec(arrayOf("/bin/sh", "-c", "ls $dir"))'],
      ['a shell in ProcessBuilder', 'ProcessBuilder("bash", "-c", "ls $dir").start()'],
      ['a shell in a list', 'ProcessBuilder(listOf("bash", "-lc", "ls $dir")).start()'],
      ['cmd.exe', 'ProcessBuilder("cmd.exe", "/c", "dir", "$dir").start()'],
      ['one escaped value and one that is not', 'Runtime.getRuntime().exec("cp ${shellQuote(a)} $b")'],
    ])('reports %s', (_name, call) => { expect(lines(call)).toEqual([2]); });
    it('reports a command built just before, a wrapped call and a stored runtime', () => {
      expect(lines('val cmd = "ls $dir"', 'Runtime.getRuntime().exec(cmd)')).toEqual([3]);
      expect(lines('val cmd: String = "ls $dir"', 'ProcessBuilder("sh", "-c", cmd).start()')).toEqual([3]);
      expect(lines('Runtime.getRuntime()', '  .exec(', '    "ls $dir"', '  )')).toEqual([2]);
      expect(lines('val rt = Runtime.getRuntime()', 'rt.exec("ls $dir")')).toEqual([3]);
      expect(lines('Runtime.getRuntime().exec("ls $a")', 'log("x")', 'Runtime.getRuntime().exec("ls $b")')).toEqual([2, 4]);
    });
    it.each([
      ['a fixed command', 'Runtime.getRuntime().exec("ls -la")'],
      ['an escaped dollar', 'Runtime.getRuntime().exec("echo \\$HOME")'],
      ['a literal dollar in a raw string', 'Runtime.getRuntime().exec("""echo ${\'$\'}HOME""")'],
      ['a comment', '// Runtime.getRuntime().exec("ls $dir")'],
      ['a call shown in a string', 'log("""Runtime.getRuntime().exec("ls")""" + "$dir")'],
      ['an argument list without a shell', 'ProcessBuilder("git", "clone", "$url").start()'],
      ['an argument array without a shell', 'Runtime.getRuntime().exec(arrayOf("git", "clone", "$url"))'],
      ['a value passed next to a fixed shell command', 'ProcessBuilder("sh", "-c", "ls \\"\\$1\\"", "sh", "$dir").start()'],
      ['a variable only in the environment', 'Runtime.getRuntime().exec("ls", arrayOf("HOME=$home"))'],
      ['an escaped value', 'Runtime.getRuntime().exec("ls ${shellQuote(dir)}")'],
      ['exec on something else', 'db.exec("DELETE FROM $table")'],
      ['a command of unknown origin', 'Runtime.getRuntime().exec(command)'],
    ])('ignores %s', (_name, call) => { expect(lines(call)).toEqual([]); });
    it('reads the last assignment of the variable in the same function', () => {
      const run = 'Runtime.getRuntime().exec(cmd)';
      expect(lines('var cmd = "ls $dir"', 'cmd = clean(cmd)', run)).toEqual([]);
      expect(lines('fun a() {', '  val cmd = "ls $x"', '}', 'fun b(cmd: String) {', run, '}')).toEqual([]);
      expect(lines('log(cmd = "ls $x")', run)).toEqual([]);
      expect(lines('log(1, cmd = "ls $x")', run)).toEqual([]);
      expect(lines('other.cmd = "ls $x"', run)).toEqual([]);
      expect(lines('if (cmd == "ls $x") return', run)).toEqual([]);
      expect(lines('fun b(dir: String) {', 'val cmd: String? = "ls $dir"', run, '}')).toEqual([4]);
    });
    it('reads fully qualified names', () => {
      expect(lines('val rt = java.lang.Runtime.getRuntime()', 'rt.exec("ls $dir")')).toEqual([3]);
      expect(lines('java.lang.ProcessBuilder("sh", "-c", "ls $dir").start()')).toEqual([2]);
    });
    it('ignores a variable that got a fixed command last', () => {
      expect(lines('var cmd = "ls $dir"', 'cmd = "ls"', 'Runtime.getRuntime().exec(cmd)')).toEqual([]);
    });
  });
  describe('CMD-001: commands joined in Java and Kotlin', () => {
    const found = (file: string, code: string): number => {
      const text = `import com.openai.client.OpenAIClient;\n${code}`;
      return analyzePrompt(extractPrompts(file, text), file).filter(f => f.id === 'CMD-001').length;
    };
    it.each([
      ["joined", 'Runtime.getRuntime().exec("ls " + dir);'],
      ["middle", 'Runtime.getRuntime().exec("cp " + src + " /tmp");'],
      ["variable first", 'Runtime.getRuntime().exec(bin + " -v");'],
      ["method call", 'Runtime.getRuntime().exec("ls " + req.getDir());'],
      ["variable before", 'String cmd = "ls " + dir;\nRuntime.getRuntime().exec(cmd);'],
      ["plain assign", 'cmd = "ls " + dir;\nRuntime.getRuntime().exec(cmd);'],
      ["over lines", 'Runtime.getRuntime().exec(\n    "ls "\n    + dir);'],
      ["value over lines", 'String cmd = "ls "\n    + dir;\nRuntime.getRuntime().exec(cmd);'],
      ["array", 'Process p = Runtime.getRuntime().exec(new String[]{"sh", "-c", "ls " + dir});'],
      ["spaced array", 'Runtime.getRuntime().exec(new String[] { "/bin/bash", "-c", "ls " + dir });'],
      ["array variable", 'String[] cmd = {"sh", "-c", "ls " + dir};\nRuntime.getRuntime().exec(cmd);'],
      ["array variable new", 'String cmd[] = new String[]{"sh", "-c", "ls " + dir};\nRuntime.getRuntime().exec(cmd);'],
      ["builder", 'new ProcessBuilder("bash", "-c", "ls " + dir).start();'],
      ["builder list", 'new ProcessBuilder(List.of("bash", "-c", "ls " + dir)).start();'],
      ["builder asList", 'new ProcessBuilder(Arrays.asList("cmd.exe", "/c", "dir " + dir)).start();'],
      ["builder with variable", 'String c = "ls " + dir;\nnew ProcessBuilder("sh", "-c", c).start();'],
      ["stored runtime", 'Runtime rt = Runtime.getRuntime();\nrt.exec("ls " + dir);'],
      ["env after", 'Runtime.getRuntime().exec("ls " + dir, env, new File("/"));'],
      ["in a block", 'if (all) { cmd = "ls " + dir; }\nRuntime.getRuntime().exec(cmd);'],
      ["one escaped, one not", 'Runtime.getRuntime().exec("cp " + quote(a) + " " + b);'],
      ["ternary branch", 'Runtime.getRuntime().exec(win ? "dir" : "ls " + dir);'],
      ["constant and variable", 'Runtime.getRuntime().exec(BIN + " " + dir + " -l");'],
      ["method above", 'void a(String x) {\n  log(x);\n}\nvoid b(String dir) {\n  String cmd = "ls " + dir;\n  Runtime.getRuntime().exec(cmd);\n}'],
      ["final variable", 'final String cmd = "ls " + dir;\nRuntime.getRuntime().exec(cmd);'],
      ["var", 'var cmd = "ls " + dir;\nRuntime.getRuntime().exec(cmd);'],
      ["field", 'this.cmd = "ls " + dir;\nRuntime.getRuntime().exec(this.cmd);'],
      ["try with resources", 'try (var p = Runtime.getRuntime().exec("ls " + dir)) {}'],
      ["chained", 'Runtime.getRuntime().exec("ls " + dir).waitFor();'],
      ["array access", 'Runtime.getRuntime().exec("ls " + args[0]);'],
      ["quotes in text", 'Runtime.getRuntime().exec("sh -c \\"ls " + dir + "\\"");'],
      ["cast", 'Runtime.getRuntime().exec("ls " + (String) dir);'],
      ["in parentheses", 'Runtime.getRuntime().exec(("ls " + dir));'],
      ["trimmed", 'Runtime.getRuntime().exec(("ls " + dir).trim());'],
      ["text block", 'Runtime.getRuntime().exec("""\n  ls """ + dir);'],
      ["short capital variable", 'Runtime.getRuntime().exec("ls " + D.get(x));'],
      ["getter on constant", 'Runtime.getRuntime().exec("ls " + CONFIG.getDir());'],
      ["constant map", 'Runtime.getRuntime().exec("ls " + PATHS[i]);'],
      ["quoted name but variable", 'Runtime.getRuntime().exec("ls " + quoted);'],
    ])('reports Java: %s', (_name, code) => { expect(found('A.java', code)).toBe(1); });
    it.each([
      ["fixed", 'Runtime.getRuntime().exec("ls -la");'],
      ["joined literals", 'Runtime.getRuntime().exec("ls " + "-la");'],
      ["constant", 'Runtime.getRuntime().exec("ls " + DIR);'],
      ["qualified constant", 'Runtime.getRuntime().exec(Config.BIN + " -v");'],
      ["separator", 'Runtime.getRuntime().exec("ls" + File.separator + "x");'],
      ["number", 'Runtime.getRuntime().exec("sleep " + 5);'],
      ["parsed number", 'Runtime.getRuntime().exec("kill " + Integer.parseInt(pid));'],
      ["fixed choice", 'Runtime.getRuntime().exec("ls " + (all ? "-a" : "-l"));'],
      ["ternary fixed", 'Runtime.getRuntime().exec(win ? "cmd /c " + "dir" : "ls");'],
      ["escaped", 'Runtime.getRuntime().exec("ls " + shellQuote(dir));'],
      ["qualified escape", 'Runtime.getRuntime().exec("ls " + Shell.escape(dir));'],
      ["comment", '// Runtime.getRuntime().exec("ls " + dir);'],
      ["text block", 'String s = """\nRuntime.getRuntime().exec("ls " + dir);\n""";'],
      ["dollar text", 'Runtime.getRuntime().exec("echo $dir");'],
      ["no shell array", 'Runtime.getRuntime().exec(new String[]{"git", "clone", "https://" + url});'],
      ["no shell builder", 'new ProcessBuilder("git", "clone", "https://" + url).start();'],
      ["no shell list", 'new ProcessBuilder(List.of("java", "-jar", dir + "/a.jar")).start();'],
      ["after fixed shell", 'new ProcessBuilder("sh", "-c", "ls \\"$1\\"", "sh", "/x/" + dir).start();'],
      ["env only", 'Runtime.getRuntime().exec("ls", new String[]{"HOME=" + home});'],
      ["other method", 'void a(String x) {\n  String cmd = "ls " + x;\n  log(cmd);\n}\nvoid b(String cmd) {\n  Runtime.getRuntime().exec(cmd);\n}'],
      ["other method annotated", 'String a(@Param("x") String x) throws IOException {\n  String cmd = "ls " + x;\n  return cmd;\n}\nvoid b(@Param("c") String cmd) throws IOException {\n  Runtime.getRuntime().exec(cmd);\n}'],
      ["fixed last", 'cmd = "ls " + dir;\ncmd = "ls";\nRuntime.getRuntime().exec(cmd);'],
      ["cleaned", 'cmd = "ls " + dir;\ncmd = clean(cmd);\nRuntime.getRuntime().exec(cmd);'],
      ["unknown", 'Runtime.getRuntime().exec(command);'],
      ["db", 'db.exec("DELETE FROM " + table);'],
      ["numbers added", 'Runtime.getRuntime().exec(a + b);'],
      ["length", 'Runtime.getRuntime().exec("head -n " + "5");'],
      ["char", 'Runtime.getRuntime().exec("ls " + \'x\');'],
      ["array index arg", 'Runtime.getRuntime().exec(cmds[0]);'],
      ["method result", 'Runtime.getRuntime().exec(build("ls", dir));'],
      ["string split", 'Runtime.getRuntime().exec("ls -la".split(" "));'],
      ["print next to it", 'Runtime.getRuntime().exec("ls"); log("ran " + dir);'],
      ["catch text", 'try { Runtime.getRuntime().exec("ls"); } catch (Exception e) { log("failed " + e); }'],
      ["lambda after", 'Runtime.getRuntime().exec("ls").onExit().thenAccept(p -> log("x " + p));'],
      ["nested quoting", 'Runtime.getRuntime().exec("ls " + escape(dir.trim()));'],
      ["boxed number", 'Runtime.getRuntime().exec("kill " + Integer.valueOf(pid));'],
      ["for loop", 'for (String c : list) Runtime.getRuntime().exec(c);'],
      ["log of command", 'String msg = "run " + dir;\nRuntime.getRuntime().exec(cmd);'],
      ["overload", 'String x = "ls " + dir, cmd = "ls";\nRuntime.getRuntime().exec(cmd);'],
    ])('ignores Java: %s', (_name, code) => { expect(found('A.java', code)).toBe(0); });
    it.each([
      ["joined", 'Runtime.getRuntime().exec("ls " + dir)'],
      ["variable before", 'val cmd = "ls " + dir\nRuntime.getRuntime().exec(cmd)'],
      ["value over lines", 'val cmd = "ls " +\n  dir\nRuntime.getRuntime().exec(cmd)'],
      ["array", 'Runtime.getRuntime().exec(arrayOf("sh", "-c", "ls " + dir))'],
      ["array variable", 'val cmd = arrayOf("sh", "-c", "ls $dir")\nRuntime.getRuntime().exec(cmd)'],
      ["typed array", 'val cmd: Array<String> = arrayOf("sh", "-c", "ls $dir")\nRuntime.getRuntime().exec(cmd)'],
      ["second part interpolated", 'Runtime.getRuntime().exec("ls " + "-l $dir")'],
      ["builder", 'ProcessBuilder("sh", "-c", "ls " + dir).start()'],
      ["if else", 'Runtime.getRuntime().exec(if (win) "dir" else "ls " + dir)'],
      ["also", 'Runtime.getRuntime().exec("ls " + dir).also { log(it) }'],
      ["template and plus", 'Runtime.getRuntime().exec("ls ${dir} " + "-l")'],
      ["list plus", 'ProcessBuilder(listOf("sh", "-c", "ls $dir") + extra).start()'],
      ["mutable", 'var cmd = "ls "+dir\nRuntime.getRuntime().exec(cmd)'],
      ["expression function", 'fun run(dir: String) = Runtime.getRuntime().exec("ls " + dir)'],
      ["split", 'Runtime.getRuntime().exec("ls $dir".split(" ").toTypedArray())'],
      ["escaped twice", 'Runtime.getRuntime().exec("ls \\"$dir\\"")'],
    ])('reports Kotlin: %s', (_name, code) => { expect(found('A.kt', code)).toBe(1); });
    it.each([
      ["joined literals", 'val cmd = "ls " + "-la"\nval dir = x\nRuntime.getRuntime().exec(cmd)'],
      ["next line not part", 'val cmd = "ls"\nlog("a" + dir)\nRuntime.getRuntime().exec(cmd)'],
      ["constant", 'Runtime.getRuntime().exec("ls $DIR")'],
      ["if else fixed", 'Runtime.getRuntime().exec(if (win) "cmd " + "/c dir" else "ls")'],
      ["number", 'Runtime.getRuntime().exec("kill ${pid.toInt()}")'],
      ["no shell", 'ProcessBuilder("git", "clone", "https://" + url).start()'],
      ["array no shell", 'val c = arrayOf("git", "clone", "$url")\nRuntime.getRuntime().exec(c)'],
      ["size", 'Runtime.getRuntime().exec("ls").inputStream.use { println("$it " + dir) }'],
      ["when", 'val cmd = when (x) { 1 -> "a"; else -> "b" }\nRuntime.getRuntime().exec(cmd)'],
      ["quoted nested", 'Runtime.getRuntime().exec("ls ${escape(dir.trim())}")'],
      ["default argument", 'fun run(cmd: String = "ls $x") {\nRuntime.getRuntime().exec(cmd)\n}'],
      ["lambda parameter", 'val cmd = "ls"\nlist.forEach { cmd -> Runtime.getRuntime().exec(cmd) }'],
    ])('ignores Kotlin: %s', (_name, code) => { expect(found('A.kt', code)).toBe(0); });
  });
  it('CMD-005 ignores PHP methods that share a name with a shell function', () => {
    expect(ids('a.php', '<?php', 'use OpenAI;', '$this->m = Message::system($message);', '$data = curl_exec($curl);', '$db->exec("DELETE FROM $t");')).not.toContain('CMD-005');
    expect(ids('a.php', '<?php', 'use OpenAI;', 'system("ls $dir");')).toContain('CMD-005');
  });
  it('EXF-004 ignores the own machine in code, not internal hosts', () => {
    expect(ids('a.go', 'import "github.com/ollama/ollama/api"', 'url := "http://localhost:11434"')).not.toContain('EXF-004');
    expect(ids('a.go', 'import "github.com/ollama/ollama/api"', 'url := "http://10.0.0.5:11434"')).toContain('EXF-004');
  });
  it('TOOL-004 ignores an empty value', () => {
    const tool = (value: string): string[] => ids('a.rb', 'require "openai"', `{ name: "x", description: ${value}, type: "a" }`);
    expect(tool('nil')).not.toContain('TOOL-004');
    expect(tool('user_text')).toContain('TOOL-004');
  });
});

describe('reading strings', () => {
  it('sees a one-letter name at the end of a string', () => {
    expect(flows('kt', 'fun a(@RequestParam q: String) {', '  val prompt = "You are a bot for $q"', '}')).toEqual(['input-to-prompt']);
    expect(flows('php', '<?php', '$q = $_GET["q"];', '$prompt = "You are a bot for $q";')).toEqual(['input-to-prompt']);
    expect(flows('py', 'f = request.args["q"]', 'prompt = f"You are a bot"')).toEqual([]);
  });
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
