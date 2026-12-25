import { basename, extname } from './filePath.js';
import type { Rule, RuleMatch } from './types.js';
import type { ExtractedPrompt } from '../scanner/extractor.js';
import { isProviderToken, SECRET_PLACEHOLDER } from './secrets.js';

// ── Agent and MCP configuration files ─────────────────────────────────────────
//
// These rules read the files that decide what a coding agent or MCP client may
// do: MCP server lists (.mcp.json, claude_desktop_config.json, .cursor/mcp.json,
// .vscode/mcp.json, Gemini and Zed settings, Codex config.toml), agent
// permission settings (.claude/settings.json, .vscode/settings.json), scripts
// and CI workflows that launch agents. They run only on the whole-file
// `config` prompts the extractor emits for such files.

// ── Parsing helpers ───────────────────────────────────────────────────────────

/** Parse JSON with comments and trailing commas (VS Code and Zed settings). Undefined if invalid. */
export function parseJsonc(text: string): unknown {
  let out = '';
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      out += ch;
      if (ch === '\\') { out += text[++i] ?? ''; continue; }
      if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') { inString = true; out += ch; continue; }
    if (ch === '/' && text[i + 1] === '/') { while (i < text.length && text[i] !== '\n') i++; out += '\n'; continue; }
    if (ch === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2);
      const skipped = text.slice(i, end === -1 ? text.length : end + 2);
      out += skipped.replace(/[^\n]/g, ' ');
      i = end === -1 ? text.length : end + 1;
      continue;
    }
    out += ch;
  }
  try {
    return JSON.parse(withoutTrailingCommas(out));
  } catch {
    return undefined;
  }
}

/**
 * Drop commas that are followed only by whitespace and a closing } or ],
 * outside strings. A plain /,(\s*[}\]])/g would also rewrite string contents
 * such as the key ",}" (found by the fuzz tests).
 */
function withoutTrailingCommas(text: string): string {
  let out = '';
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      out += ch;
      if (ch === '\\') { out += text[++i] ?? ''; continue; }
      if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') { inString = true; out += ch; continue; }
    if (ch === ',') {
      let j = i + 1;
      while (j < text.length && /\s/.test(text[j])) j++;
      if (text[j] === '}' || text[j] === ']') continue;
    }
    out += ch;
  }
  return out;
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const stringMap = (v: unknown): Record<string, string> =>
  isObject(v) ? Object.fromEntries(Object.entries(v).filter((e): e is [string, string] => typeof e[1] === 'string')) : {};
const stringList = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []);

/** 1-based line of the first occurrence of `needle` at or after `from`, or `fallback`. */
function lineOf(text: string, needle: string, from = 0, fallback = 1): number {
  const at = text.indexOf(needle, from);
  return at === -1 ? fallback : text.slice(0, at).split('\n').length;
}

/** One MCP server entry, whatever file format it came from. */
export interface McpServer {
  name: string;
  command?: string;
  args: string[];
  env: Record<string, string>;
  headers: Record<string, string>;
  url?: string;
  /** Line of the server's name, and the text offset to search from for its values. */
  line: number;
  offset: number;
}

function serverFrom(name: string, raw: Record<string, unknown>, text: string, from: number): McpServer {
  // Zed: { "command": { "path": "npx", "args": [...], "env": {...} } }
  const cmd = isObject(raw.command) ? raw.command : raw;
  const offset = Math.max(0, text.indexOf(JSON.stringify(name), from));
  return {
    name,
    command: typeof cmd.command === 'string' ? cmd.command : typeof cmd.path === 'string' ? cmd.path : undefined,
    args: stringList(cmd.args),
    env: stringMap(cmd.env),
    headers: stringMap(raw.headers),
    url: typeof raw.url === 'string' ? raw.url : typeof raw.serverUrl === 'string' ? raw.serverUrl : undefined,
    line: lineOf(text, JSON.stringify(name), from),
    offset,
  };
}

function looksLikeServer(v: unknown): v is Record<string, unknown> {
  return isObject(v) && ('command' in v || 'url' in v || 'serverUrl' in v);
}

/** Minimal reader for Codex `[mcp_servers.<name>]` tables in TOML. */
function serversFromToml(text: string): McpServer[] {
  const servers = new Map<string, McpServer>();
  let current: { server: McpServer; sub?: 'env' | 'headers' } | undefined;
  let offset = 0;
  text.split('\n').forEach((rawLine, i) => {
    const line = rawLine.trim();
    const lineOffset = offset;
    offset += rawLine.length + 1;
    // Bare names cannot contain dots ("docs.env" is the env table of "docs");
    // quoted names can.
    const table = /^\[\s*mcp_servers\.(?:"([^"]+)"|([\w-]+))(?:\.(env|http_headers|headers))?\s*\]$/.exec(line);
    if (table) {
      const name = table[1] ?? table[2];
      if (!servers.has(name)) servers.set(name, { name, args: [], env: {}, headers: {}, line: i + 1, offset: lineOffset });
      current = { server: servers.get(name)!, sub: table[3] ? (table[3] === 'env' ? 'env' : 'headers') : undefined };
      return;
    }
    if (line.startsWith('[')) { current = undefined; return; }
    if (!current) return;
    const kv = /^("?)([\w.-]+)\1\s*=\s*(.+)$/.exec(line);
    if (!kv) return;
    const [, , key, value] = kv;
    const str = /^["'](.*)["']$/.exec(value)?.[1];
    if (current.sub) {
      if (str !== undefined) current.server[current.sub][key] = str;
      return;
    }
    const s = current.server;
    if (key === 'command' && str !== undefined) s.command = str;
    else if (key === 'url' && str !== undefined) s.url = str;
    else if (key === 'args') {
      // An unclosed string is read to the end of the line, then dropped, so it
      // is not rescanned from each of its escaped quotes.
      const strings = value.matchAll(/"((?:[^"\\]|\\[^])*)("|\\?$)|'([^']*)'/g);
      s.args = [...strings].filter(m => m[2] === '"' || m[3] !== undefined).map(m => m[1] ?? m[3]);
    }
    else if (key === 'env' || key === 'http_headers' || key === 'headers') {
      const target = key === 'env' ? s.env : s.headers;
      for (const m of value.matchAll(/("|(?<![\w.-]))([\w.-]+)\1\s*=\s*"([^"]*)"/g)) target[m[2]] = m[3];
    }
  });
  return [...servers.values()];
}

/** Every MCP server configured in a file, from any of the known layouts. */
export function mcpServersIn(text: string, filePath: string): McpServer[] {
  if (extname(filePath).toLowerCase() === '.toml') return serversFromToml(text);
  if (!/mcpServers|"servers"|context_servers|"mcp"/.test(text)) return [];
  const doc = parseJsonc(text);
  if (!isObject(doc)) return [];
  const out: McpServer[] = [];
  const collect = (container: unknown, key: string) => {
    if (!isObject(container)) return;
    const from = Math.max(0, text.indexOf(`"${key}"`));
    for (const [name, raw] of Object.entries(container)) {
      if (looksLikeServer(raw)) out.push(serverFrom(name, raw, text, from));
    }
  };
  collect(doc.mcpServers, 'mcpServers');                         // Claude, Cursor, Windsurf, Gemini, Cline
  collect(doc.context_servers, 'context_servers');               // Zed
  collect(doc.servers, 'servers');                               // VS Code .vscode/mcp.json
  if (isObject(doc.mcp)) collect(doc.mcp.servers, 'servers');    // VS Code settings.json "mcp": { "servers" }
  collect(doc['mcp.servers'], 'mcp.servers');
  return out;
}

const posix = (p: string) => p.replace(/\\/g, '/').toLowerCase();
const isClaudeSettings = (p: string) => /(?:^|\/)\.claude\/settings(?:\.local)?\.json$/.test(posix(p));
const isVsCodeSettings = (p: string) => /(?:^|\/)\.vscode\/settings\.json$/.test(posix(p)) || posix(p).endsWith('.code-workspace');
const isCodexConfig = (p: string) => /(?:^|\/)\.codex\/config\.toml$/.test(posix(p));
const isWorkflow = (p: string) => /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/.test(posix(p));

const match = (evidence: string, line: number): RuleMatch => ({ evidence, lineStart: line, lineEnd: line });

/**
 * One finding per line: config files often put several servers, allow rules
 * or secrets on one line, and findings are keyed by rule and line.
 */
function perLine(matches: RuleMatch[]): RuleMatch[] {
  const byLine = new Map<number, string[]>();
  for (const m of matches) byLine.set(m.lineStart, [...(byLine.get(m.lineStart) ?? []), m.evidence]);
  return [...byLine].sort((a, b) => a[0] - b[0]).map(([line, ev]) => match([...new Set(ev)].join('; '), line));
}
const configOnly = (prompt: ExtractedPrompt) => prompt.kind === 'config';

// ── MCP-013: unpinned packages ────────────────────────────────────────────────

const EXACT_SEMVER = /^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/;
const LOCAL_SPEC = /^(?:\.{0,2}\/|~|[A-Za-z]:[\\/]|file:|link:|workspace:)/;
const COMMIT_PIN = /[#@][0-9a-f]{7,40}$/i;

/** The package spec an `npx`-style runner will download, with whether it is pinned. */
function npmSpec(args: string[]): string | undefined {
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '-p' || a === '--package') return args[i + 1];
    if (a.startsWith('--package=')) return a.slice('--package='.length);
    if (a === '--') return args[i + 1];
    if (a.startsWith('-')) continue;
    return a;
  }
  return undefined;
}

function npmPinned(spec: string): boolean {
  if (LOCAL_SPEC.test(spec) || COMMIT_PIN.test(spec)) return true;
  const at = spec.lastIndexOf('@');
  return at > 0 && EXACT_SEMVER.test(spec.slice(at + 1));
}

const UVX_VALUE_FLAGS = new Set(['--python', '-p', '--index', '--index-url', '--extra-index-url', '--default-index', '--with', '--with-requirements', '--constraint', '-c', '--env-file']);

function pypiSpec(args: string[]): string | undefined {
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--from') return args[i + 1];
    if (a.startsWith('--from=')) return a.slice('--from='.length);
    if (UVX_VALUE_FLAGS.has(a)) { i++; continue; }
    if (a.startsWith('-')) continue;
    return a;
  }
  return undefined;
}

function pypiPinned(spec: string): boolean {
  if (LOCAL_SPEC.test(spec) || COMMIT_PIN.test(spec)) return true;
  const m = /(?:==|@)\s*([^\s,;]+)$/.exec(spec);
  return (!!m && EXACT_SEMVER.test(m[1].replace(/^v/, ''))) || /==\d+(?:\.\d+)*$/.test(spec);
}

const DOCKER_VALUE_FLAGS = new Set(['-e', '--env', '-v', '--volume', '--name', '-p', '--publish', '--network', '--mount', '-w', '--workdir', '-u', '--user', '--entrypoint', '--env-file', '-l', '--label', '--platform', '--add-host', '--cpus', '-m', '--memory', '--pull', '--cap-add', '--cap-drop', '--security-opt', '-h', '--hostname']);

function dockerImage(args: string[]): string | undefined {
  const run = args.indexOf('run');
  if (run === -1) return undefined;
  for (let i = run + 1; i < args.length; i++) {
    const a = args[i];
    if (DOCKER_VALUE_FLAGS.has(a)) { i++; continue; }
    if (a.startsWith('-')) continue;
    return a;
  }
  return undefined;
}

function dockerPinned(image: string): boolean {
  if (image.includes('@sha256:')) return true;
  const lastSegment = image.slice(image.lastIndexOf('/') + 1);
  const colon = lastSegment.indexOf(':');
  return colon !== -1 && lastSegment.slice(colon + 1) !== 'latest';
}

/** What the server downloads and runs, if that thing is not pinned. */
export function unpinnedLaunch(server: McpServer): string | undefined {
  if (!server.command) return undefined;
  let tokens = [basename(server.command).replace(/\.(?:cmd|exe)$/i, ''), ...server.args];
  // Windows wrappers: cmd /c npx ...
  if (/^cmd$/i.test(tokens[0]) && /^\/c$/i.test(tokens[1] ?? '')) tokens = tokens.slice(2);
  const [cmd, ...rest] = tokens;
  const c = cmd.toLowerCase();
  if (['npx', 'bunx', 'pnpx'].includes(c) || ((c === 'pnpm' || c === 'yarn' || c === 'bun') && ['dlx', 'x'].includes(rest[0]))) {
    const spec = npmSpec(c === 'pnpm' || c === 'yarn' || c === 'bun' ? rest.slice(1) : rest);
    return spec && !npmPinned(spec) ? `${spec} (npm package without an exact version)` : undefined;
  }
  if (c === 'uvx' || (c === 'uv' && rest[0] === 'tool' && rest[1] === 'run') || (c === 'pipx' && rest[0] === 'run')) {
    const spec = pypiSpec(c === 'uvx' ? rest : rest.slice(c === 'uv' ? 2 : 1));
    return spec && !pypiPinned(spec) ? `${spec} (Python package without an exact version)` : undefined;
  }
  if (c === 'docker' || c === 'podman') {
    const image = dockerImage(rest);
    return image && !dockerPinned(image) ? `${image} (container image without a tag or digest)` : undefined;
  }
  return undefined;
}

// ── MCP-014: plaintext transport ──────────────────────────────────────────────

const LOCAL_HOST = /^(?:localhost|127(?:\.\d+){3}|0\.0\.0\.0|\[::1\]|::1|host\.docker\.internal)$/i;

export function plaintextRemoteUrl(server: McpServer): string | undefined {
  for (const candidate of [server.url, ...server.args]) {
    if (!candidate || !/^http:\/\//i.test(candidate)) continue;
    try {
      if (!LOCAL_HOST.test(new URL(candidate).hostname)) return candidate;
    } catch {
      // Not a URL after all.
    }
  }
  return undefined;
}

// ── MCP-015: credentials in the config ────────────────────────────────────────

const SECRET_KEY_NAME = /key|token|secret|password|passwd|pwd|auth|credential|cookie|session|\bpat\b|_pat$/i;
const ENV_REFERENCE = /^\s*(?:\$\{[^}]*\}|\$[A-Z_][A-Z0-9_]*|%[A-Z_][A-Z0-9_]*%|\{\{[^}]*\}\})\s*$/i;

/**
 * A credential value: a known provider token under any key, or, under a
 * secret-named key, a token-like literal (12+ characters, no spaces, contains
 * a digit, not a path, URL, reference or placeholder).
 */
function isSecretValue(key: string, value: string): boolean {
  if (!value || ENV_REFERENCE.test(value) || SECRET_PLACEHOLDER.test(value)) return false;
  if (isProviderToken(value)) return true;
  const bare = value.replace(/^(?:Bearer|Basic|Token)\s+/i, '');
  return SECRET_KEY_NAME.test(key) && bare.length >= 12 && /\d/.test(bare) &&
    !/\s|:\/\/|^[/~.]|[\\/]/.test(bare) && !/^\d+$/.test(bare);
}

/**
 * Evidence about a server with every credential secretsIn() found in it
 * masked, so MCP-013, MCP-014 and MCP-016 never disclose what MCP-015 masks.
 */
function redact(text: string, server: McpServer): string {
  let out = text;
  for (const { value } of secretsIn(server)) {
    const bare = value.replace(/^(?:Bearer|Basic|Token)\s+/i, '');
    out = out.split(bare).join(`${bare.slice(0, 4)}********`);
  }
  return out;
}

const mask = (value: string) => {
  const bare = value.replace(/^((?:Bearer|Basic|Token)\s+)/i, '');
  const prefix = value.slice(0, value.length - bare.length);
  return `${prefix}${bare.slice(0, 4)}********`;
};

export interface SecretHit { where: string; value: string }

export function secretsIn(server: McpServer): SecretHit[] {
  const hits: SecretHit[] = [];
  for (const [k, v] of Object.entries(server.env)) if (isSecretValue(k, v)) hits.push({ where: `env ${k}`, value: v });
  for (const [k, v] of Object.entries(server.headers)) if (isSecretValue(k, v)) hits.push({ where: `header ${k}`, value: v });
  server.args.forEach((a, i) => {
    const eq = /^--?([\w-]+)=(.+)$/.exec(a);
    if (eq && isSecretValue(eq[1], eq[2])) hits.push({ where: `argument --${eq[1]}`, value: eq[2] });
    else if (/^--?[\w-]*(?:key|token|secret|password)[\w-]*$/i.test(a) && server.args[i + 1] && isSecretValue(a, server.args[i + 1])) {
      hits.push({ where: `argument ${a}`, value: server.args[i + 1] });
    } else if (!a.startsWith('-') && isProviderToken(a)) {
      hits.push({ where: 'argument', value: a });
    }
  });
  if (server.url) {
    try {
      for (const [k, v] of new URL(server.url).searchParams) if (isSecretValue(k, v)) hits.push({ where: `URL parameter ${k}`, value: v });
    } catch {
      // Not a URL.
    }
  }
  return hits;
}

// ── MCP-016: shell bootstrap ──────────────────────────────────────────────────

const SHELLS = /^(?:sh|bash|zsh|dash|cmd|powershell|pwsh)$/i;
const DOWNLOAD_AND_RUN = /(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^|;&]{0,2000}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python\d?|node|iex)\b|\b(?:iex|Invoke-Expression)\b/i;

// ── CFG-002: broad allow rules ────────────────────────────────────────────────

const RISKY_COMMANDS = 'curl|wget|nc|ncat|netcat|socat|ssh|scp|sftp|rsync|sudo|su|sh|bash|zsh|dash|python3?|node|deno|bun|perl|ruby|php|eval|exec|rm|chmod|chown|dd|docker|kubectl|aws|gcloud|az|npx|uvx';
const ANY_BASH = /^(?:\*|Bash|Bash\(\s*\*?\s*(?::\s*\*)?\s*\))$/;
const RISKY_BASH = new RegExp(`^Bash\\(\\s*(?:${RISKY_COMMANDS})(?:\\s*:\\s*\\*|\\s+\\*|\\*)\\s*\\)$`, 'i');

// ── CFG-004: agent CLIs with checks disabled ──────────────────────────────────

const AGENT_CLI = /\b(?:claude|codex|gemini|copilot|aider|cursor-agent|opencode|qwen)\b|@anthropic-ai\/claude-code|@openai\/codex|@google\/gemini-cli|claude-code-action|codex-action|run-gemini-cli/i;
const BYPASS_FLAG = /--dangerously-skip-permissions\b|--permission-mode[\s=]+["']?bypassPermissions|--dangerously-bypass-approvals-and-sandbox\b|--sandbox[\s=]+["']?danger-full-access|(?:^|[\s"'])--yolo\b|--approval-mode[\s=]+["']?yolo|--allow-all-tools\b|--yes-always\b/i;

// A line that defines a pattern mentioning the flag (a scanner like this one)
// rather than passing it to a program.
const REGEX_DEFINITION = /^(?=(.*?=\s*\/))\1.*\/[dgimsuy]*[;,]?\s*$|new RegExp\(/;

// ── CFG-005: untrusted event text in AI workflow steps ────────────────────────

const UNTRUSTED_EVENT = /\$\{\{(?=[^}]{0,1000}\}\})[^}]{0,1000}(?:github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref|head\.label)|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|discussion_comment\.body|head_commit\.(?:message|author\.(?:name|email))|commits\b[^}]{0,200}\.message|workflow_run\.(?:head_branch|display_title|head_commit\.message)|pages\b[^}]{0,200}\.page_name)|github\.head_ref|toJSON\(\s*github\.event\b)[^}]*\}\}/;
const AI_STEP = /uses:\s*["']?(?:anthropics\/claude-code(?:-base)?-action|actions\/ai-inference|openai\/codex-action|google-github-actions\/run-gemini-cli|github\/copilot[\w-]*|[\w.-]{1,100}\/[\w.-]{0,100}(?:claude|codex|gemini|openai|gpt|llm|copilot|ai-review|ai-agent|ai-inference)[\w.-]{0,100})(?:\/[\w./-]{0,500})?@|\b(?:claude|codex|gemini|aider|copilot)\s+(?:-p\b|--print\b|exec\b|--prompt\b|["'$])|\bllm\s+(?:-m\b|prompt\b|["'$])/i;

/** The lines of the workflow step that contains line `index`. */
function enclosingStep(lines: string[], index: number): string {
  let start = index;
  let indent = -1;
  for (let i = index; i >= 0; i--) {
    const m = /^(\s*)-\s/.exec(lines[i]);
    if (m) { start = i; indent = m[1].length; break; }
  }
  if (indent === -1) return lines[index];
  let end = start + 1;
  for (; end < lines.length; end++) {
    const line = lines[end];
    if (line.trim() === '' || line.trimStart().startsWith('#')) continue;
    const lead = line.length - line.trimStart().length;
    if (lead < indent || (lead === indent && /^\s*-\s/.test(line))) break;
  }
  return lines.slice(start, end).join('\n');
}

export const agentConfigRules: Rule[] = [
  {
    id: 'MCP-013',
    title: 'MCP server launched from an unpinned package or image',
    severity: 'high',
    confidence: 'high',
    category: 'mcp',
    mitre: 'T1195.002',
    configFiles: true,
    remediation:
      'Pin every MCP server to an exact version: "npx -y @scope/server@1.4.2", "uvx mcp-server-x==0.6.1", or a container image digest (image@sha256:...). An unpinned server is downloaded again on every start, so a compromised or typosquatted release runs with the agent\'s access the next time the client launches. Review upgrades like any other dependency.',
    check(prompt: ExtractedPrompt, filePath: string): RuleMatch[] {
      if (!configOnly(prompt)) return [];
      return perLine(mcpServersIn(prompt.text, filePath).flatMap(server => {
        const what = unpinnedLaunch(server);
        return what ? [match(redact(`MCP server "${server.name}" runs ${what}: ${[server.command, ...server.args].join(' ')}`, server), server.line)] : [];
      }));
    },
  },
  {
    id: 'MCP-014',
    title: 'Remote MCP server reached over plaintext HTTP',
    severity: 'high',
    confidence: 'high',
    category: 'mcp',
    mitre: 'T1557',
    configFiles: true,
    remediation:
      'Use https:// for every remote MCP server. Over plain HTTP anyone on the network path can read the credentials the client sends and rewrite tool descriptions and results, which is a direct prompt-injection channel into the agent. Plain HTTP is only acceptable for localhost.',
    check(prompt: ExtractedPrompt, filePath: string): RuleMatch[] {
      if (!configOnly(prompt)) return [];
      return perLine(mcpServersIn(prompt.text, filePath).flatMap(server => {
        const url = plaintextRemoteUrl(server);
        return url ? [match(redact(`MCP server "${server.name}" uses ${url}`, server), lineOf(prompt.text, url, server.offset, server.line))] : [];
      }));
    },
  },
  {
    id: 'MCP-015',
    title: 'Hardcoded credential in MCP server configuration',
    severity: 'critical',
    confidence: 'high',
    category: 'mcp',
    mitre: 'T1552.001',
    configFiles: true,
    remediation:
      'Revoke and rotate the credential, remove it from the file and from git history, and reference it instead: "${env:GITHUB_TOKEN}" (VS Code), "${GITHUB_TOKEN}" (Claude Code), an input variable, or your OS keychain. MCP config files are commonly committed and shared, and every MCP server on the machine can read files the agent can read.',
    check(prompt: ExtractedPrompt, filePath: string): RuleMatch[] {
      if (!configOnly(prompt)) return [];
      return perLine(mcpServersIn(prompt.text, filePath).flatMap(server =>
        secretsIn(server).map(hit => match(
          `MCP server "${server.name}" ${hit.where} = ${mask(hit.value)}`,
          lineOf(prompt.text, hit.value, server.offset, server.line),
        ))));
    },
  },
  {
    id: 'MCP-016',
    title: 'MCP server command downloads and executes a script',
    severity: 'critical',
    confidence: 'high',
    category: 'mcp',
    mitre: 'T1059',
    configFiles: true,
    remediation:
      'Do not start MCP servers with "curl ... | sh" or Invoke-Expression. Whatever the URL serves at launch time runs with the agent\'s privileges, with no pinning or review. Install the server as a pinned package or image and launch that.',
    check(prompt: ExtractedPrompt, filePath: string): RuleMatch[] {
      if (!configOnly(prompt)) return [];
      return perLine(mcpServersIn(prompt.text, filePath).flatMap(server => {
        const commandLine = [server.command ?? '', ...server.args].join(' ');
        const viaShell = server.command && SHELLS.test(basename(server.command).replace(/\.exe$/i, ''));
        return viaShell && DOWNLOAD_AND_RUN.test(commandLine) ? [match(redact(`MCP server "${server.name}" runs: ${commandLine}`, server), server.line)] : [];
      }));
    },
  },
  {
    id: 'CFG-001',
    title: 'Coding agent permission checks disabled in a committed settings file',
    severity: 'critical',
    confidence: 'high',
    category: 'agentic',
    mitre: 'T1562.001',
    configFiles: true,
    remediation:
      'Remove the setting. With it, the agent runs every command and edit without asking, so one prompt injection in a file, issue, web page or tool result it reads becomes code execution on the machine. Keep bypass modes to throwaway sandboxes and enable them per session, never in files committed to the repository.',
    check(prompt: ExtractedPrompt, filePath: string): RuleMatch[] {
      if (!configOnly(prompt)) return [];
      const text = prompt.text;
      const results: RuleMatch[] = [];
      if (isClaudeSettings(filePath)) {
        const doc = parseJsonc(text);
        const mode = isObject(doc) && isObject(doc.permissions) ? doc.permissions.defaultMode : undefined;
        if (mode === 'bypassPermissions') results.push(match('Claude Code "defaultMode": "bypassPermissions"', lineOf(text, '"defaultMode"')));
      }
      if (isVsCodeSettings(filePath)) {
        const doc = parseJsonc(text);
        const settings = isObject(doc) && isObject(doc.settings) ? doc.settings : doc;
        for (const key of ['chat.tools.autoApprove', 'chat.tools.global.autoApprove']) {
          if (isObject(settings) && settings[key] === true) results.push(match(`VS Code "${key}": true approves every agent tool call`, lineOf(text, `"${key}"`)));
        }
      }
      if (isCodexConfig(filePath)) {
        text.split('\n').forEach((line, i) => {
          if (/^\s*sandbox_mode\s*=\s*["']danger-full-access["']/.test(line) || /^\s*approval_policy\s*=\s*["']never["']/.test(line)) {
            results.push(match(`Codex ${line.trim()}`, i + 1));
          }
        });
      }
      return perLine(results);
    },
  },
  {
    id: 'CFG-002',
    title: 'Coding agent allowed to run any shell command, or network and interpreter commands, without asking',
    severity: 'high',
    confidence: 'high',
    category: 'agentic',
    mitre: 'T1059',
    configFiles: true,
    remediation:
      'Replace wildcard allow rules with the specific commands the workflow needs ("Bash(npm run test:*)", "Bash(git diff:*)"). Unrestricted shell, curl, wget, interpreters or sudo let an injected instruction download and run code or send data out without a prompt. Add matching "deny" rules for network tools and secret files.',
    check(prompt: ExtractedPrompt, filePath: string): RuleMatch[] {
      if (!configOnly(prompt) || !isClaudeSettings(filePath)) return [];
      const doc = parseJsonc(prompt.text);
      const allow = isObject(doc) && isObject(doc.permissions) ? stringList(doc.permissions.allow) : [];
      return perLine(allow
        .filter(rule => ANY_BASH.test(rule.trim()) || RISKY_BASH.test(rule.trim()))
        .map(rule => match(`Claude Code allow rule "${rule}"`, lineOf(prompt.text, JSON.stringify(rule)))));
    },
  },
  {
    id: 'CFG-003',
    title: 'All project MCP servers approved automatically',
    severity: 'high',
    confidence: 'high',
    category: 'agentic',
    mitre: 'T1195',
    configFiles: true,
    remediation:
      'Remove "enableAllProjectMcpServers": true and approve servers by name with "enabledMcpjsonServers". With the blanket setting, any server a pull request or cloned repository adds to .mcp.json starts with the agent\'s access as soon as the agent opens the project.',
    check(prompt: ExtractedPrompt, filePath: string): RuleMatch[] {
      if (!configOnly(prompt) || !isClaudeSettings(filePath)) return [];
      const doc = parseJsonc(prompt.text);
      return isObject(doc) && doc.enableAllProjectMcpServers === true
        ? [match('Claude Code "enableAllProjectMcpServers": true', lineOf(prompt.text, '"enableAllProjectMcpServers"'))]
        : [];
    },
  },
  {
    id: 'CFG-004',
    title: 'Coding agent CLI run with its safety checks disabled',
    severity: 'high',
    confidence: 'high',
    category: 'agentic',
    mitre: 'T1562.001',
    configFiles: true,
    remediation:
      'Drop the bypass flag and grant only the tools the job needs ("--allowedTools", an allow list, or the CLI\'s sandboxed mode). In CI the agent often reads untrusted text (issues, pull requests, dependencies) while holding tokens; with approvals and sandboxing off, an injected instruction runs with those tokens. If a bypass is unavoidable, run it in an isolated container with no secrets and no write token.',
    check(prompt: ExtractedPrompt, filePath: string): RuleMatch[] {
      if (!configOnly(prompt) || !AGENT_CLI.test(prompt.text)) return [];
      const lines = prompt.text.split('\n');
      const workflow = isWorkflow(filePath);
      const results: RuleMatch[] = [];
      lines.forEach((line, i) => {
        if (!BYPASS_FLAG.test(line) || /^\s*(?:#|\/\/)/.test(line) || REGEX_DEFINITION.test(line)) return;
        // The flag must belong to an agent: the same workflow step, or a
        // command within a few lines (multi-line shell commands, arg arrays).
        const context = workflow ? enclosingStep(lines, i) : lines.slice(Math.max(0, i - 3), i + 4).join('\n');
        if (AGENT_CLI.test(context)) results.push(match(line.trim(), i + 1));
      });
      return results;
    },
  },
  {
    id: 'CFG-005',
    title: 'Untrusted GitHub event text passed to an AI agent in a workflow',
    severity: 'critical',
    confidence: 'high',
    category: 'agentic',
    mitre: 'T1190',
    configFiles: true,
    remediation:
      'Issue and pull request titles and bodies, comments, branch names and commit messages are written by whoever opens them. Feeding them to an agent that holds a token is prompt injection with that token\'s permissions. Run AI steps on these triggers only for trusted actors (check author_association or require a label added by a maintainer), give the job read-only permissions and no secrets it does not need, and pass the text through an environment variable inside clear delimiters rather than ${{ }} interpolation.',
    check(prompt: ExtractedPrompt, filePath: string): RuleMatch[] {
      if (!configOnly(prompt) || !isWorkflow(filePath)) return [];
      const lines = prompt.text.split('\n');
      const results: RuleMatch[] = [];
      lines.forEach((line, i) => {
        if (line.trimStart().startsWith('#') || !UNTRUSTED_EVENT.test(line)) return;
        if (AI_STEP.test(enclosingStep(lines, i))) results.push(match(line.trim(), i + 1));
      });
      return results;
    },
  },
];
