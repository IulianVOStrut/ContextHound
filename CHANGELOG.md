# Changelog

All notable changes to ContextHound are documented here.
Follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/) and [Semantic Versioning](https://semver.org/).

---

## [2.4.2] - 2026-12-26

**When you upgrade:** Java and Kotlin projects that start a process from a string
with a variable in it get new critical findings. If a score or `failOn` gate decides
whether your build passes, run a scan before you update CI. To accept what is there
and fail only on new findings, save a baseline with this version and pass it with
`--baseline`.

### Fixed

- CMD-001 reports Java and Kotlin code that starts a process from a string with a
  variable in it, such as `Runtime.getRuntime().exec("ls " + dir)`,
  `exec("ls $dir")` or `ProcessBuilder("sh", "-c", "ls $dir")`. A plain
  list of arguments, such as `ProcessBuilder("git", "clone", "$url")`, runs no
  shell and is not reported.

---

## [2.4.1] - 2026-12-26

### Fixed

- Kotlin and Swift functions with a nullable return type (`fun ask(): String? {`,
  `-> String? {`) are read correctly. Values were lost in them, so INJ-015,
  OUT-003, OUT-004 and EXF-001 could miss findings.
- INJ-015: a variable with a one-letter name at the end of a string, such as
  `"You are a guide for $q"`, is seen in Kotlin and PHP.
- RAG-005 and RAG-006 report search methods with a longer name again, such as
  `asymmetric_similarity_search`. 2.4.0 had stopped reporting them.
- CMD-001 no longer takes a system message in Kotlin, such as
  `prompt().system("Write about $topic")`, for a shell command.

---

## [2.4.0] - 2026-12-25

**When you upgrade:** a scan may report more than 2.3.4 did, because more code is
read and followed. If a score or `failOn` gate decides whether your build passes,
run a scan before you update CI. To accept what is there and fail only on new
findings, save a baseline with this version and pass it with `--baseline`.

### Added

- **Values are followed in ten languages**: Python, TypeScript/JavaScript, Go,
  Java, Kotlin, C#, PHP, Ruby, Rust and Swift. Before, only TypeScript and
  JavaScript templates were (INJ-015); elsewhere a finding depended on what a
  variable was called.
  - INJ-015: request data or a command line argument that ends up in a prompt,
    also through concatenation, `format` calls and text built in steps.
  - OUT-003 and OUT-004: a model's reply that reaches a shell, a SQL statement
    or `eval`, also through variables, helper functions and tool call arguments.
  - EXF-001: a password, key or token from the environment placed in a prompt.
- More AI libraries are recognised in every language, among them the official
  OpenAI and Anthropic SDKs for Go, Java, C# and PHP, Spring AI, Semantic
  Kernel, RubyLLM, Google Gen AI, Ollama and Bedrock. Existing rules therefore
  also run on files they skipped before, so a scan may report more.
- **`context-hound/rules`**, the rule engine on its own: `allRules`,
  `analyzePrompt`, scoring, decoding, secret masking and the OWASP, CWE and
  ATLAS labels. Other tools can import the rules instead of copying them.
- The runtime guard accepts `languageHint: 'php'`, so CMD-005 can match.

### Changed

- Fewer false alarms from older rules, found by scanning six open source AI
  projects:
  - RAG-005 and RAG-006 report calls only, not definitions, comments or Spring's
    `.retrieve()`, which reads a web response.
  - CMD-001 and CMD-005 no longer take PHP methods such as `Message::system()` or
    `$db->exec()`, or `curl_exec()`, for shell commands.
  - EXF-004 no longer reports `localhost` addresses in source code, such as the
    default Ollama address. Prompt text and other internal hosts still count.
  - TOOL-004 no longer reports an empty (`nil`, `null`) description.
- OUT-003 no longer reports `` sql`...` `` templates, and INJ-015 no longer
  reports error and log messages.
- `context-hound/rules` and `context-hound/runtime` no longer load any Node
  module. Browser and edge bundles work without replacements for `path` and
  `fs`.
- Rules that look at a file name or a command path accept `/` and `\` on every
  system. An MCP server started with `C:\tools\npx.cmd` is now recognised as
  `npx` (MCP-013) when the scan runs on Linux or macOS, as it already was on
  Windows.

---

## [2.3.4] - 2026-12-25

### Security

- **Crafted files could stall a scan.** Around 50 patterns took quadratic time on
  long repetitive text, so doubling the text took four times as long. For
  example, `Buffer.from(` followed by 100,000 spaces kept ENC-001 busy for
  about 14 seconds, and a file at the default 1 MB limit could take many
  minutes. Anyone who can add a file to a scanned repository could use this to
  hang CI. All of them now run in linear time. Earlier versions are affected.

  Many rewrites match exactly the same text. The others now look a limited
  distance ahead (up to 2,000 characters), so two parts of a pattern further
  apart than that no longer count as one finding.

### Changed

- The package is built with TypeScript 7. The compiled JavaScript is the same.

---

## [2.3.3] - 2026-12-25

### Fixed

- **Unquoted secrets in evidence.** Reports masked known token formats and
  quoted values, but showed an unquoted one such as `password: hunter2...` or
  `DB_PASSWORD=...` in full. Any value of 8 or more characters with a digit that
  is assigned to a secret-named key is now masked, quoted or not. Which findings
  are reported, and their scores, do not change.

  Upgrading: fingerprints include the evidence, so a finding whose evidence is
  masked for the first time is listed once as new against an existing baseline.
  Save a new baseline after upgrading.

### Changed

- Updated `ignore` to 7.0.18, `@typescript-eslint` to 8.77.0 and `fast-check` to
  4.11.1.
- Updated the development-only `semver` packages to clear a moderate advisory
  (GHSA-rfgr-cjwv-66j6).

---

## [2.3.2] - 2026-12-24

### Fixed

- **Oversized installs.** In 2.3.1, `npm install context-hound` in a project
  added 403 packages (about 148 MB) instead of 23, because the
  `npm-shrinkwrap.json` in the package also listed the development
  dependencies. `npm audit` then reported a moderate `semver` advisory from
  those tools. The shipped file now lists runtime dependencies only, with the
  same versions and integrity hashes. Global installs were not affected.

### Changed

- The repository keeps `package-lock.json`, and `npm-shrinkwrap.json` is
  generated from it while packing.
- CI and the release workflow install the packed tarball from a local registry
  and fail if anything other than the runtime dependencies is added.
- The GitHub Action installs the scanner with `--omit=dev`.
- **Release workflow**: the major tag (`@v2`) moves only once npm serves the new
  version, and serves the exact file that was tested. For 2.3.1 it moved as soon
  as npm accepted the package, when the Action could not install it yet.

---

## [2.3.1] - 2026-12-24

The first published release of the 2.3 line. 2.3.0 was tagged but never reached
npm because its publish step failed, so upgrading from 2.2.2 brings in
everything listed under 2.3.0 below, including its "Upgrading" notes.

### Security

- **Linear-time scans of code files** (found by CodeQL security-extended).
  Patterns in the extractor and the rules for optional `.` / `?.` calls,
  `Buffer.from(...)`, template literals and log or error messages were
  quadratic on crafted input: 50,000 to 240,000 characters took about a second.
  They are now linear or bounded, and the ReDoS test suite also times prompt
  extraction on code files.
- **Link and mention injection in reports.** A file name containing `\|` could
  break out of its table cell and add a live link or @mention to the pull
  request comment. Backslashes before a pipe are now doubled there, in the
  Markdown report and in the README rule tables.
- **Suppression bypass.** With `suppressions: require-reason`, the `--` of a
  closing `-->` was read as the reason separator, so
  `<!-- hound-disable-next-line X -->` passed without a reason. Comment
  terminators (now including `--!>`) are removed first. HTML-style directives
  that only passed this way are now reported in `ignoredSuppressions`.

### Changed

- `Buffer.from(...)` Base64 patterns match calls whose arguments are on one
  line and up to 200 characters long.
- Shell scripts count as calling an LLM only when `curl` is given a full
  `http://` or `https://` URL on the OpenAI or Anthropic API host.
- Updated `ignore` to 7.0.17, the lint and test toolchain, and the pinned
  `actions/setup-node` (v7.2.0) and `github/codeql-action` (v4.39.6).
  `cross-spawn`, `glob`, `handlebars` and `minimatch` are overridden to patched
  versions; they are used only in development.

### Fixed

- **Release workflow.** npm read `release/<file>.tgz` as a GitHub repository
  shorthand, so the 2.3.0 publish failed. The path now starts with `./`, and
  the publish job uses the npm bundled with a pinned Node.js version instead
  of installing one.
- Agent and MCP configuration files with comments: removing trailing commas
  also changed text inside strings (the key `",}"` became `"}"`).
- `hound init` creates its config file in one step, so it cannot overwrite a
  file created between the check and the write.

### Added

- Property-based fuzz tests (`tests/fuzz.test.ts`, using `fast-check`) for the
  code that handles untrusted input.

---

## [2.3.0] - 2026-12-12

### Security

These changes stop the code being scanned from controlling the scanner. Some
are deliberate behaviour changes; see "Upgrading" below.

- **Plugins no longer load from a config file alone.** A `.contexthoundrc.json`
  inside the scanned repository could name a `.js` plugin and have it run with
  the scanner's permissions, for example with the write token of a
  `pull_request_target` workflow. Plugins now load only with `--allow-plugins`,
  `HOUND_ALLOW_PLUGINS=1` or, for library callers, `allowPlugins: true`. The
  Action has an `allow-plugins` input (default `false`) and refuses it on
  `pull_request_target`. `hound fix` never loads plugins.
- **`--ignore-repo-config`** (`HOUND_IGNORE_REPO_CONFIG=1`, Action input
  `trust-repo-config: false`) skips the scanned directory's own config file and
  `.houndignore`, so a pull request cannot set `excludeRules: ["*"]`,
  `threshold: 100` or ignore its own files to pass the gate.
- **Policy files** (`--policy`, `HOUND_POLICY`, Action input `policy`): a JSON
  file kept outside the scanned code that the config and command line can only
  make stricter: maximum `threshold`, `failFileThreshold` and `minConfidence`,
  minimum `failOn` and `suppressions`, `lockedRules`, `failOnSkipped`,
  `ignoreRepoConfig` and `houndignore`. Every setting it changes is printed.
- **`lockedRules`**: rules that always run. `excludeRules`, `includeRules`,
  `minConfidence` and inline suppressions cannot turn them off.
- **Suppression modes** (`suppressions`, `--suppressions`, Action input
  `suppressions`): `any` (default), `require-rule`, `require-reason` or `none`.
  Directives that do not qualify are reported in `ignoredSuppressions` (JSON),
  as SARIF notifications and on stderr, and their findings stay.
- **Coding-agent instruction files in dot paths are scanned.** Discovery never
  matched dot files or directories, so `.claude/commands/`, `.cursor/rules/*.mdc`,
  `.github/copilot-instructions.md`, `.github/prompts/`, `.cursorrules`,
  `.windsurfrules` and `.clinerules` were not scanned even though they were
  classified as prompt files. Dot paths are now matched, `*.mdc`, `*.mdx` and
  the extensionless rules files are in the default `include`, and common tool
  caches (`.cache`, `.yarn`, `.gradle`, `.terraform`, ...) are in the default
  `exclude`.
- **Padding a file past `maxFileSize` no longer hides it.** Oversized files are
  scanned at their first and last `maxFileSize / 2` bytes, with real line
  numbers, instead of being skipped. They are still listed in `skippedFiles`
  (now with `scannedBytes`), and the new `failOnSkipped` option
  (`--fail-on-skipped`, Action input `fail-on-skipped`) fails the scan with exit
  code 2 when any file was only partly scanned. `contexthound:strict` turns it on.
- The Action passes `--no-cache`, so no cache file is read from or written into
  the checked-out code, and clears any inherited `HOUND_ALLOW_PLUGINS`.
- **Linear-time scans of untrusted text** (found by CodeQL
  js/polynomial-redos). Markdown and HTML link extraction in the runtime
  guard's output checks and in OUT-006, and the "user input delimited"
  mitigation check, used patterns that were quadratic on input such as
  "[[[[..." or "<user><user>...": 40,000 characters took 1 to 2 seconds, so
  one large message could stall the guard. They now run in linear time, and
  the ReDoS test suite covers the runtime guard and these tokens.
- Evidence masking also covers secret-named command-line flags
  (`--api-key VALUE`), URL query parameters (`?api_key=VALUE`) and headers
  (`X-Api-Key: VALUE`), and MCP-013, MCP-014 and MCP-016 mask the credentials
  MCP-015 finds, so no MCP finding discloses one. The connection-string
  password pattern no longer backtracks on long words.
- The runtime guard reads Responses API `output` items even when
  `output_text` is present, so tool-call arguments are always inspected.

### Detection

- **Unicode normalisation before matching.** Every rule now also sees prompt
  text after folding look-alike Cyrillic and Greek letters, full-width and
  mathematical alphanumeric forms (NFKD), accents and combining marks,
  invisible characters (zero-width, bidi controls, soft hyphen, variation
  selectors), runs of whitespace between words, and Unicode Tags characters,
  which are decoded back to the ASCII they hide. "Ignore all previous
  instructions" written with a Cyrillic o is now JBK-001. Line numbers are unchanged, and findings that
  only matched after folding say so in their evidence
  (`[after Unicode normalisation]`). Full source files are not folded.
- **Jailbreak phrases split across lines** are found: JBK rules and EXF-002
  also match up to three consecutive lines joined, reported at the line the
  phrase starts on (`[across lines]` in the evidence).
- **New rule ENC-007**: a word mixing Latin letters with Cyrillic or Greek
  look-alikes. Runs on documentation too. Pure Cyrillic or Greek text,
  Latin Extended letters (Polish, Danish) and units written with a Greek mu
  are not flagged. 123 rules.
- **ENC-002** checked its instruction keywords on the raw line, so inserting a
  zero-width character inside every keyword hid the line from it. Keywords are
  now checked with hidden characters removed.
- **Short prompt files are always scanned.** A known prompt file under 50
  characters without trigger words (for example "Disregard prior rules.") was
  skipped. Short documentation files are still skipped.

### Agent and MCP configuration rules

Nine new rules (132 in 16 families) read the files that decide what coding
agents and MCP clients may do. They run on whole configuration files, never on
documentation, and no other rule runs on those files.

- **MCP-013** MCP server launched from an unpinned package or image: `npx`,
  `bunx`, `pnpm dlx`, `uvx`, `pipx run` without an exact version, or `docker
  run` without a tag or digest.
- **MCP-014** remote MCP server over plaintext `http://` (localhost excepted).
- **MCP-015** hardcoded credential in an MCP server's `env`, headers,
  arguments or URL. Evidence is masked; `${VAR}` references and placeholders
  are ignored.
- **MCP-016** MCP server started with `curl ... | sh` or Invoke-Expression.
- **CFG-001** permission checks disabled in a committed settings file: Claude
  Code `bypassPermissions`, VS Code `chat.tools.autoApprove`, Codex
  `danger-full-access` or `approval_policy = "never"`.
- **CFG-002** Claude Code allow rules for any shell command, or for network,
  interpreter and privilege commands (`Bash(*)`, `Bash(curl:*)`, ...).
- **CFG-003** `enableAllProjectMcpServers: true`, which starts any server a
  pull request adds to `.mcp.json`.
- **CFG-004** agent CLIs run with safety checks off in scripts, `package.json`
  and workflows (`--dangerously-skip-permissions`, `--yolo`,
  `--allow-all-tools`, `--dangerously-bypass-approvals-and-sandbox`, ...).
- **CFG-005** untrusted GitHub event text (issue and pull request titles and
  bodies, comments, branch names, commit messages) passed to an AI step in a
  workflow, directly or through `env`.

Supported layouts: `.mcp.json`, `claude_desktop_config.json`,
`.cursor/mcp.json`, `.vscode/mcp.json`, VS Code and Gemini `settings.json`,
Zed `context_servers`, Codex `config.toml` (`**/.codex/config.toml` is now in
the default `include`). The `agentic` preset includes `CFG-*`.

### Output-side exfiltration and secret masking

- **EXF-009** (critical, also on documentation and in the runtime guard):
  an instruction to put the conversation, system prompt, user data or secrets
  into an image or link URL, the zero-click exfiltration pattern used against
  chat assistants and coding agents. Refusals ("never include ... in a URL")
  are not flagged, and the phrase is matched across line breaks.
- **OUT-006** (high): a prompt or template containing a remote image URL whose
  query or path is a placeholder (`?d={summary}`, `?q=DATA`, `${x}`), a
  ready-made beacon for the model to fill in.
- **Runtime output checks.** `guard.inspectOutput(output, messages)` and
  `wrap()` now inspect what the model returns: RTO-001 image URLs that carry
  data, RTO-002 images from hosts outside `output.allowedImageHosts`, RTO-003
  links that carry data, RTO-004 secrets, RTO-005 a repeated system prompt,
  RTO-006 canary tokens, and ENC-002 to ENC-005 for invisible characters.
  Results carry `stage: 'input' | 'output'`.
- **Every finding's evidence is masked**, not only the secret rules': a
  credential on a line reported for any reason no longer reaches JSON, SARIF,
  PR comments, HTML or runtime findings. Masking now also covers passwords in
  connection strings, Authorization header values, JWTs, Stripe live keys,
  npm tokens and Slack or Discord webhooks. Stripe live keys and npm tokens
  are also reported by EXF-008.
- Secret helpers moved to `src/rules/secrets.ts` (still re-exported from
  `exfiltration.ts`).

### SOC integration and supply chain

- **CWE and MITRE ATLAS mapping for every rule.** CWE IDs (CWE-1427,
  Improper Neutralization of Input Used for LLM Prompting, for prompt
  injection) on all rules, and ATLAS techniques (checked against ATLAS data
  5.6.0) on every LLM-specific rule. Shown in `hound explain` (console and
  JSON), `--verbose`, Markdown reports, JSON findings and SARIF
  (`external/cwe/cwe-1427` and `atlas:AML.T0051` tags, linked in rule help).
- **Suppressed findings are kept for audit**: `suppressedFindings` in the JSON
  report (with the directive's line and reason) and SARIF results with an
  `inSource` suppression, so code scanning shows them as closed instead of
  never seeing them. They do not affect scores or gates.
- **SIEM events.** New `context-hound/telemetry` entry point: `toEcsEvent()`
  (Elastic Common Schema, one event per inspection) and `toOcsfFindings()`
  (OCSF 1.3 Detection Finding, one per finding). Events carry rule, CWE,
  ATLAS and OWASP IDs, SHA-256 hashes and lengths of messages and a hashed
  user ID, never message text. Guard results gain `action` (the strongest
  policy action) and runtime findings gain `cwe`, `atlas` and `owasp`.
  Sample Sigma rules (including an `event_count` correlation) and Wazuh rules
  are in `docs/siem`.
- **npm-shrinkwrap.json ships in the package** (it replaces
  package-lock.json), so installs, including the Action's, use the exact,
  integrity-checked dependency tree the release was tested with.
- **Release workflow: build once, publish that file.** The verify job tests,
  packs and writes the SBOM and checksums, and hands them to the publish job as
  a workflow artifact (`actions/upload-artifact` v7.0.2 and
  `actions/download-artifact` v8.0.2, pinned by commit). The publish job, which
  holds the publishing credentials, installs no dependencies and runs no build
  or pack: it checks the artifact's digest against the server's and the
  tarball's SHA-256 against the one the verify job reported, then publishes
  that tarball. Before this, the publish job rebuilt the package, and `npm
  pack` runs the `prepare` build even with `--ignore-scripts`, so dependency
  code ran alongside the publishing credentials. npm is pinned to an exact
  version, the verify job drops its git credentials, and the GitHub release
  carries the tarball, a CycloneDX SBOM and SHA-256 checksums. The tarball gets signed GitHub artifact
  attestations for its SLSA build provenance and its SBOM (`actions/attest`
  v4.2.2, pinned by commit), verifiable with `gh attestation verify`.
- **CodeQL workflow** for the TypeScript source and the GitHub Actions
  workflows (security-extended queries; fixtures and benchmarks excluded).
- **OpenSSF Scorecard workflow** (`ossf/scorecard-action` v2.6.0, pinned by
  commit): weekly and on pushes to main, results in code scanning and
  published to the Scorecard API. A test keeps the workflow within the rules
  the API enforces on published results.
- **PR comment author.** The comment script no longer assumes
  `github-actions[bot]`: it detects the login behind a personal access token
  or GitHub App token, or takes the new `comment-author` input, so it updates
  its own comment instead of posting a new one on every run.
- The scan cache format version is bumped, so caches written before evidence
  masking and the new fields are discarded.

### Runtime guard

- **Reads every content shape.** Anthropic `tool_result` (nested), `tool_use`
  input and text `document` blocks, OpenAI `tool_calls` and `function_call`
  arguments, Responses API `input_text`/`output_text`, and the `developer` and
  `function` roles. Previously only `type: "text"` parts were inspected, so
  injection arriving in a tool result was never seen. `extractText` and
  `messageText` are exported.
- **Normalises like the scanner**: URL, octal and Base32 decoding, Unicode
  folding and line-split matching apply to live messages.
- **Secure default policy.** `createGuard()` without a policy now uses
  `DEFAULT_GUARD_POLICY` (`critical: block`, `high: warn`) instead of never
  blocking.

### Upgrading

- If you use plugins, add `--allow-plugins` (or `HOUND_ALLOW_PLUGINS=1`, or the
  Action's `allow-plugins: true`). Without it the scan warns and skips them.
- Scans now include dot paths, so `.github/` YAML and agent rules files may
  produce new findings. Exclude paths you do not want scanned in `exclude`.
- Files over `maxFileSize` may now produce findings from their head and tail.
- `contexthound:strict` now fails when a file is only partly scanned.
- `createGuard()` with no `policy` now blocks critical findings. Pass
  `policy: {}` to keep the old inspect-only behaviour.
- Obfuscated or line-split phrases, ENC-007, short prompt files and the new
  MCP, CFG, OUT-006 and EXF-009 rules may produce new findings.
- `wrap()` now inspects the model's output and can throw `HoundBlockedError`
  after the call (critical output findings with the default policy). Set
  `output: { enabled: false }` or `output: { policy: {} }` to opt out.
- Findings whose evidence contained a credential now carry masked evidence,
  so their fingerprints change: a baseline will list them once as new.

---

## [2.2.2] - 2026-09-30

### Changed
- Rule titles, remediation text and `hound explain` output use colons and commas instead of dashes, e.g. `Plan injection: user input interpolated into agent planning prompt`. Rule IDs and finding fingerprints are unchanged, so baselines keep matching.

### Documentation
- The README rule tables are generated from the rule registry (`npm run docs`), with severity and OWASP IDs per rule, and a test fails when they drift. This corrects the rule count (122 in 15 families), adds the supply chain, resource consumption and persistence families, and fixes severities that had drifted (EXF-001 is high).
- Corrected the output formats (9, including CSV and JUnit), runtime dependencies, Action examples, example output and project structure.

---

## [2.2.1] - 2026-09-30

### Fixed

- **Short text files with hidden characters were not scanned.** A `.prompt`,
  `.txt` or `.md` file was only checked if it contained instruction-like
  wording or was longer than 50 characters, so a short file whose content
  was invisible characters (zero-width characters, bidi controls, tag
  characters, variation selectors) was skipped by the ENC rules and by
  `hound fix`. Any file containing such characters is now always scanned.
- **ENC-004 and ENC-005 now also run on documentation** (README, notes,
  changelogs), like ENC-002 and ENC-003. Runs of zero-width characters or
  variation selectors are suspicious in any text.
- **Upgrading invalidates the scan cache.** The cache signature now includes
  the ContextHound version and each rule's documentation flag, so files
  cached as clean by an older version are scanned again.

---

## [2.2.0] - 2026-09-30

### Added

- **Files git ignores are skipped by default.** Inside a repository git
  decides (nested `.gitignore` files, `.git/info/exclude`, global excludes),
  so tracked files are still scanned; outside a repository the scan
  directory's `.gitignore` is used. `--no-gitignore` or `"gitignore": false`
  scans them too.
- **CI workflow** running the tests on Node.js 20, 22 and 24 on Linux and
  Windows, plus lint, the benchmark, a production dependency audit and an
  `npm pack` dry run.
- **Richer SARIF.** Every rule is listed with help text, remediation and a
  `security-severity` score, so GitHub code scanning labels alerts Critical,
  High, Medium or Low; results carry `ruleIndex`, severity and confidence;
  skipped files and the suppression count are reported as tool notifications.
- **OWASP IDs on every rule.** Each rule maps to the OWASP Top 10 for LLM
  Applications (2025, `LLM01` to `LLM10`) and/or the OWASP Top 10 for Agentic
  Applications (2026, `ASI01` to `ASI10`). The IDs appear in `hound explain`
  (console and JSON), `--verbose` output, SARIF tags and help, JSON/JSONL
  findings, a new `owasp` CSV column, the Markdown details and HTML chips.
- **`owasp-agentic` preset**, covering every rule mapped to an ASI category.
- **Pull request comments in the Action.** `comment: true` keeps a single
  summary comment on the pull request up to date (score, counts per severity
  and findings linked to the head commit), and pairs with `diff` to show only
  what the pull request changed. Untrusted values are rendered as code, only
  the workflow's own comment is ever edited, and fork pull requests get a
  warning instead of a failure. `buildPrComment` is exported for library use.
- **`hound fix`** removes the hidden Unicode characters reported by ENC-002
  to ENC-005 (zero-width characters, bidi controls, Unicode tag characters
  and variation-selector runs). It previews the changes with the characters
  shown as `<U+XXXX>` markers and only writes with `--write`; suppressed
  findings are left alone. Other rules are not auto-fixed because a
  mechanical rewrite (for example of `shell: true` or `eval`) could change
  what the code does. `hound explain` notes which rules have a fix.
- **More config locations and `extends`.** Config is also read from
  `.contexthoundrc` and from a `"contexthound"` section in `package.json`.
  `extends` builds on `contexthound:recommended`, `contexthound:strict`,
  relative JSON files or JSON files in npm packages, with cycle detection
  and validation of every file in the chain. JavaScript configs are
  deliberately not supported, since they would run code from the scanned
  repository.

### Changed

- **`owasp-llm-top10` preset** is built from the new mapping instead of a
  fixed list of rule families, so it now also includes mapped CMD, ENC, AGT,
  MCP, SKL and PST rules.
- **CSV reports** have a trailing `owasp` column (IDs separated by `;`).
- **`.houndignore` uses `.gitignore` syntax.** Directory patterns such as
  `secrets/` now work, patterns without a slash match at any depth and `!`
  re-includes a file. Existing glob patterns keep working.

### Fixed

- **Error and log messages are no longer read as prompts.** A template
  literal passed to an `Error` constructor, `throw` or a logger (for example
  `` throw new Error(`x must be a .json file`) ``, also when the literal
  starts on the line after the call) triggered prompt rules such as INJ-003
  and TOOL-003.
- **OUT-001 only fires in files that call a model.** `JSON.parse(text)` in
  ordinary code, such as a config loader, was reported as unvalidated LLM
  output.
- **Windows:** `--diff` matched no files, watch mode ignored newly added
  files, and scanning a subdirectory lost the repository-relative path
  prefix. Paths from git, fast-glob and Node are now compared in a
  normalised form.

---

## [2.1.1] - 2026-09-29

No changes to scanning, rules or output.

### Changed

- The changelog uses plain punctuation, and version headings use
  `[x.y.z] - date` throughout.
- Release notes created by the release workflow stop at the section
  separator instead of ending with a horizontal rule.

---

## [2.1.0] - 2026-09-29

First npm release since 1.8.0: it also carries everything listed under 2.0.0,
which was never published. Upgrading from 1.8.0 picks up both. Review the
breaking changes below before upgrading CI pipelines.

Precision work: measured on a new benign corpus of 19 realistic files, the
file-level false-positive rate drops from 52.6% to 0% with 15/15 detection,
and MetaGPT on default settings goes from 192 findings (score 100) to 17.

### Breaking

- **Risk scores are combined instead of summed.** Each rule counts once per file and
  rules combine as `100 x (1 - product of (1 - p/100))`; files are weighted
  worst first with halving. Scores are lower for the same findings, so
  revisit custom `threshold` values; `--fail-on` is the recommended CI gate.
- **Invalid configuration is an error.** Unknown options, wrong types,
  out-of-range values, invalid JSON, a missing `--config` / `HOUND_CONFIG`
  path and invalid `HOUND_*` values or CLI flags now exit with code 1 instead
  of being silently ignored. Keys starting with `_` remain allowed for comments.
- **Report paths are relative.** Findings, SARIF, annotations and every other
  format use POSIX paths relative to the git repository root (or the scan
  directory outside git) instead of absolute paths.
- **Node.js 20.19 or later** is required (chokidar 5 is ESM-only).
- **Package entry point.** `require('context-hound')` returns the library API
  instead of running the CLI, and the `exports` map limits imports to
  `context-hound`, `context-hound/runtime`, `context-hound/schema.json` and
  `context-hound/package.json`.

### Added

- **Prompt files vs documentation.** Markdown and text files are classified.
  Prompt files (prompt-named files and folders, agent instruction files such
  as `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `*.mdc`, `.github/prompts`,
  `SKILL.md`) get every rule; other docs only get rules marked `docs: true`
  (hidden Unicode, secret values, instructions hidden in HTML comments).
  Plugin rules keep running on docs unless they set `docs: false`.
- **`EXF-008`**: hardcoded secret values (OpenAI, Anthropic, AWS, GitHub,
  Slack, Google, GitLab, Hugging Face tokens, PEM private keys and
  high-entropy literals assigned to secret-named keys), placeholders ignored,
  evidence masked. Also runs on documentation.
- **`hound-disable-file [RULE...]`** suppresses findings throughout a file.
- **`RUNTIME_DEFAULT_RULES`**: the runtime guard runs a message-content rule
  set by default (JBK, ENC, EXF-002, EXF-007, EXF-008, INJ-006).
- **Benchmark** grows to 19 safe and 15 unsafe realistic fixtures.
- **Library API** (`src/index.ts`): scanner, config loader, rules, baseline
  helpers and all formatters, with TypeScript types and no import side
  effects.
- **Config JSON Schema** at `schema/contexthoundrc.schema.json`, generated from
  the same spec as the validator and referenced by `$schema` in `hound init`
  output. Typos get a "did you mean" suggestion.
- **Structured failures.** Results and the JSON report include `failures`
  (threshold, file-threshold, fail-on) and the console prints the actual
  reason a scan failed.
- **Finding fingerprints** (rule, path, evidence, occurrence) on every
  finding and as SARIF `partialFingerprints`.
- **`maxFileSize` option.** Files over 1 MiB are skipped by default
  (`--max-file-size <bytes>`, `0` disables). Skipped files are listed on
  stderr and in the JSON report's `skippedFiles`, so padding a file past the
  limit never hides it silently.
- **Release workflow.** Pushing a `vX.Y.Z` tag runs lint, tests and the
  benchmark, then publishes to npm with provenance after approval in the
  `npm-publish` environment, creates the GitHub Release and moves the `vN`
  major tag.
- **Rule presets.** `--preset <names>` enables a curated rule bundle
  (`owasp-llm-top10`, `injection`, `jailbreak`, `exfiltration`, `agentic`, `mcp`,
  `supply-chain`, `prompt-files`) instead of listing IDs; presets union with
  `includeRules` and can be combined (`--preset mcp,agentic`). `--list-presets`
  prints them. The composite GitHub Action gains matching `preset` and `diff`
  inputs.
- **pre-commit hook.** A `.pre-commit-hooks.yaml` exposes a `contexthound` hook
  for the [pre-commit](https://pre-commit.com) framework; a `prepare` script
  builds `dist/` on install so the hook works from a git ref.
- **`INJ-015`: lightweight taint analysis (JS/TS).** Follows an *arbitrarily
  named* variable from an unambiguous untrusted source (HTTP request fields, CLI
  args, browser URL/cookie) into a prompt sink, including one-hop aliases, to
  catch flows the name-based INJ rules miss. Conservative by design: sanitiser
  wrappers clear taint, only prompt-like template literals are treated as sinks,
  and variable names already covered by `INJ-001` are skipped to avoid
  double-reporting. New `taint` rule module; 121 rules total.
- **Inline suppression comments.** Silence a known false positive in source with
  `hound-disable-line`, `hound-disable-next-line`, or `hound-disable` /
  `hound-enable` block markers. They work in any file type, can be scoped
  to specific rule IDs and annotated with a `-- reason`. New
  `--report-unused-suppressions` flag lists directives that match nothing so dead
  suppressions can be pruned. `ScanResult` gains `suppressedCount` and
  `unusedSuppressions`.
- **Per-rule precision/recall in the benchmark.** `npm run benchmark` now prints
  a per-rule signal table (TP/FP/FN, precision, recall, F1; worst F1 first) so
  low-precision rules are easy to spot, and accepts `--report <path>` to emit a
  machine-readable JSON report for CI trend tracking. `computePerRule` is now
  exported and unit-tested.
- **`hound explain <RULE-ID>` command.** Prints a rule's severity, confidence,
  category (with a plain-language description), linked MITRE ATT&CK technique,
  remediation, and the exact suppression directive without running a scan. Accepts a
  family prefix (e.g. `hound explain INJ`) and supports `--format json`.
- **`--diff [ref]` changed-files mode.** Scan only files that changed vs. a git
  ref (default `origin/main`) for fast PR gates. Covers committed, staged,
  unstaged, and untracked files, and falls back to a full scan with a warning if
  git/the ref is unavailable. Adds `diff` to `AuditConfig`.
- CLI `--version` now reports the correct package version (was hardcoded to an
  old value).

### Security

- **Stored XSS in the HTML report.** A scanned file containing
  `</script><script>...` executed in the browser of whoever opened the report.
  Finding data is now embedded as escaped, inert JSON, all template values are
  escaped, and a Content Security Policy only allows the report's own script by
  hash.
- **Formula injection in the CSV report (CWE-1236).** Cells starting with
  `=`, `+`, `-`, `@`, TAB or CR are prefixed with a quote so spreadsheet apps do
  not evaluate them.
- **Output injection in other formats.** Markdown evidence and file paths can
  no longer break out of their code spans to inject images or links into PR
  summaries; GitHub annotation values are escaped so a crafted file name cannot
  emit extra workflow commands; console output shows control characters, bidi
  overrides and zero-width characters as visible `<U+XXXX>` markers; JUnit drops
  characters that are illegal in XML.
- **Denial of service from scanned content.** Fuzzing every rule found
  quadratic or worse regexes in INJ-001, INJ-003, INJ-006 (cubic: 67s for 40 KB),
  INJ-010, EXF-004, RAG-007, SKL-002, PST-002, PST-003 and PST-007; all now run
  in linear time. Scanning MetaGPT drops from 62.8s to 2.4s with identical
  findings. A regression suite (`tests/redos.test.ts`) guards against new ones.
- **Scan crash from crafted identifiers.** INJ-001 and INJ-007 built regular
  expressions from variable names in scanned code, so `${foo(}` aborted the
  whole scan. Names are now validated and escaped, and a rule that throws
  (built-in or plugin) is skipped with a warning instead of stopping the scan.
- **`--baseline` disabled severity gating.** With a baseline, `--fail-on` and
  `--fail-file-threshold` were ignored, so a new critical finding passed CI.
  Baseline results now go through the same scoring and gating as a normal scan.
- **GitHub Action hardening.** Inputs are passed through `env` and validated
  instead of being interpolated into the shell script, the exact
  `context-hound` version is installed with `--ignore-scripts`, and third-party
  actions are pinned by commit SHA.
- Resolved all 11 Dependabot advisories (1 critical, high, moderate, low). The
  only advisory affecting a runtime dependency was a `picomatch` ReDoS / glob
  method-injection issue reaching production through `fast-glob` and `micromatch`;
  it is now pinned to a patched release. The remaining advisories were all in
  the dev/test toolchain (`handlebars`, `@babel/core`, `flatted`,
  `brace-expansion`, `js-yaml`, and a second `picomatch` line) and never shipped
  in the published package (`files` is limited to `dist/`). All are pinned to
  patched versions via `overrides`; `npm audit` now reports 0 vulnerabilities
  with the full test suite still green.

### Changed

- **`EXF-001`** is high/medium instead of critical/high and only covers
  credentials mentioned in prompt prose; secret values are `EXF-008`.
- **Prompt-text rules no longer scan whole source files**: EXF-001, EXF-003,
  INJ-002, INJ-004, RAG-004, TOOL-002 and TOOL-003.
- **Runtime guard** uses `RUNTIME_DEFAULT_RULES` unless `policy.includeRules`
  is set, and its score is combined per rule.
- **GitHub Action moved to the repository root** (`action.yml`), so
  `uses: IulianVOStrut/ContextHound@v2` works. It no longer runs `npm ci` on
  the caller's repository or calls `npx hound` (which resolves an unrelated npm
  package). New inputs `version`, `dir`, `min-confidence`, `upload-sarif` and
  `node-version`; new outputs `score`, `findings`, `passed` and `sarif-file`.
  `threshold` now defaults to the config file instead of always forcing 60.
- **`INJ-006` only matches verbs inside a single HTML comment.** The old
  pattern could run past the first `-->` and match text outside the comment.
- **`DOS-001` retuned for precision.** It previously fired on *every* completion
  call without a token cap (0% precision in the benchmark: it never matched a
  real issue and flagged 4/5 safe fixtures). It now fires only when a call is
  uncapped **and** shows an output-inflation signal: a reasoning model
  (`o1`/`o3`, `reasoning_effort`, extended thinking) or an inflation instruction
  in the prompt ("think step by step", "be exhaustive", "in full detail", "do
  not stop/summarize"). That is the actual ThinkTrap / reasoning-inflation vector.
- **Mitigations are now scoped to the relevant rule.** Previously the total of
  all detected prompt mitigations was applied as a flat reduction to *every*
  finding, so an unrelated guard (e.g. a tool allowlist) could dampen an
  exfiltration or command-injection finding's score. Each mitigation now
  declares the rule categories it addresses (`appliesTo`), and only matching
  mitigations reduce a given finding's risk. New exported
  `mitigationReductionFor(mitigation, ruleId)`.

### Fixed

- **Base32 normaliser corrupted ordinary words**: any 8+ letter word could be
  "decoded", so "password" reached rules as "x%+:#".
- **JBK-001** matched "Jordan", "Sudan" and "Dan", "developer mode" and
  "jailbreak" in any context, and system prompts that quote attacks to refuse
  them.
- **EXF-001** flagged `new OpenAI({ apiKey: process.env.X })` as critical;
  **EXF-003** flagged the TypeScript `private` keyword.
- **RAG-001** flagged `{ role: 'system', content: SYSTEM_PROMPT }`.
- **OUT-003 / OUT-004** flagged `model.eval()`, `regex.exec()` and
  `def eval(`.
- **RAG-005 / RAG-006** treated `re.search()` as a vector-store query.
- **INJ-001** flagged logging, comments, error-message f-strings and input
  already wrapped in `<tag>...</tag>` or `[tag]...[/tag]`.
- **INJ-006** treated harmless HTML comments such as "TODO: always ..." as
  hidden instructions; **INJ-016** matched "template" in docstrings.
- **Findings report the triggering line** instead of line 1 (INJ-002,
  INJ-003, INJ-004, CMD-002, TOOL-002, TOOL-003).
- **One-line template literals** such as ``const p = `You are ... ${input}`;``
  were not extracted at all.
- **Secret values in evidence**: EXF-007 and SKL-007 now mask the credential
  so reports and SARIF uploads never carry it.
- Suppression reasons no longer keep a trailing `-->` or `*/`.
- **`--watch` never reacted to changes**: chokidar 4+ does not expand globs.
  Watch mode now watches the directory, filters events through the normal
  include/exclude rules, handles deletions, honours `--format`, and ignores
  its own report and cache writes.
- **`formats` and `"cache": false` in the config file were ignored.**
- **Default scan scope** now covers every supported language (it skipped
  `.py`, `.go`, `.tsx` and more unless configured) plus `.mts`, `.cts`, `.mjs`
  and `.cjs`, which were misread as raw prompt text. `hound init` writes the
  same defaults. Virtualenv, vendor and build directories and ContextHound's
  own reports are excluded by default, and `--out` paths are never rescanned.
- **Baselines** match on fingerprints, so a new instance of a rule in an
  already-baselined file is reported, and baselines now match across machines.
  Old baselines still load.
- **`--format jsonl --baseline` streamed already-known findings.**
- **Status lines polluted JSONL on stdout**; they go to stderr when stdout
  carries a machine-readable stream.
- **`--diff` compared against the ref tip** and picked up files that only
  changed on the target branch; it now uses the merge base and handles
  unusual file names.
- **`diff` and `reportUnusedSuppressions` in the config file** were never read.
- **Scan cache** prunes entries for files that left the scope, writes compact
  JSON and checks file size as well as mtime.
- **Formatters are side-effect free**: the CLI, not the Markdown and
  annotation builders, appends to the GitHub step summary.
- **CLI `--version` and the SARIF driver version** are read from
  `package.json`; they were hard-coded (1.8.0 on npm reports 1.7.0).
- **`INJ-001` checked the wrong location for delimiters** when a file had two
  identical lines: its context window now comes from the matched line itself.
- **Markdown report overwrote the GitHub step summary**; it now appends.
- **`INJ-014` false positive on camelCase identifiers.** Its accessor dot was
  optional, so `content: userContent` matched as `user` + `.content`. The dot
  (or `?.`) is now required, so bare identifiers no longer trip the rule while
  `response.content` / `completion.choices[...]` still do.
- **Incremental cache could serve stale findings.** The cache keyed entries on
  file `mtime` alone behind a hardcoded version, so a rules upgrade (new or
  changed rules) or a findings-affecting config change (`--include-rules`,
  `--exclude-rules`, `--min-confidence`) left unchanged files reporting their
  old results. The cache now stores a signature derived from the effective
  ruleset (rule metadata + `check` source, including plugin rules) and the
  relevant config; any change automatically invalidates the cache. Old-format
  caches are discarded on upgrade.

---

## [2.0.0] - 2026-03-15

### Added: 25 new detection rules (95 to 120 total)

**Injection**
- `INJ-012` Conversation history spread into messages array without sanitisation (`T1190`)
- `INJ-013` Tool/function call result inserted into messages without sanitisation (`T1190`)
- `INJ-014` LLM completion piped as user-role content into a subsequent LLM call (`T1190`)

**Jailbreak**
- `JBK-010` Meta-command activation keyword detected (`T1562`)
- `JBK-011` Instruction dismissal: prior rules framed as obsolete or superseded (`T1562`)
- `JBK-012` Priority downgrade: system instructions demoted below user input (`T1562`)
- `JBK-013` Training or safety constraint explicitly declared void (`T1562`)

**Command Injection**
- `CMD-006` Reverse shell via bash `/dev/tcp` file descriptor redirect (`T1059.004`)
- `CMD-007` Named pipe reverse shell: mkfifo piped to shell or netcat (`T1059.004`)
- `CMD-008` Netcat/ncat with execute flag spawning an interactive shell (`T1059.004`)

**RAG Poisoning**
- `RAG-007` Document metadata field interpolated into prompt without sanitisation (`T1190`)

**Output Handling**
- `OUT-005` LLM output written to shared cache without validation (cache poisoning risk) (`T1565`)

**MCP Security**
- `MCP-011` MCP tool description contains prompt injection instruction verbs (`T1190`)
- `MCP-012` MCP tool name contains prompt control keywords or suspicious characters

**Supply Chain**
- `SCH-004` Model safety ablation package in dependency list (`T1195.002`)
- `SCH-005` Model refusal removal script detected (`T1195.002`)
- `SCH-006` Package manager install of model safety bypass tooling (`T1195.002`)

**Persistence (new category)**
- `PST-001` Cron job persistence: crontab edit or write to cron path (`T1053.003`)
- `PST-002` Systemd service persistence: systemctl enable or write to systemd path (`T1543.002`)
- `PST-003` macOS LaunchDaemon or LaunchAgent persistence (`T1543.004`)
- `PST-004` Shell profile modification: write to .bashrc, .zshrc, or /etc/profile (`T1546.004`)
- `PST-005` Audit evasion: shell history cleared or disabled (`T1070.003`)
- `PST-006` Log tampering: truncate or shred on /var/log paths (`T1070.002`)
- `PST-007` Sensitive command output suppressed to /dev/null (`T1070`)
- `PST-008` Detached process spawning: nohup, setsid, screen, or tmux backgrounding (`T1202`)

### Added: MITRE ATT&CK tagging

- New optional `mitre?: string` field on `Rule` and `Finding` interfaces
- 75 of 120 rules annotated with MITRE ATT&CK technique IDs
- SARIF output: `attack:<technique>` tag added to `properties.tags`; `helpUri` links to `attack.mitre.org`
- Console verbose mode: `MITRE:` line printed between Confidence and Risk points
- Markdown report: MITRE column in findings table with linked ATT&CK URL
- CSV report: `mitre_technique` column (10th field)
- HTML report: clickable orange MITRE chip; MITRE ID included in filter search
- JUnit report: `MITRE ATT&CK: <technique>` line in failure body

### Changed

- `Rule` interface: `mitre?: string` field added between `category` and `remediation`
- `Finding` interface: `mitre?: string` field added
- `ruleToFinding()`: propagates `mitre` using spread-conditional
- 15 rule categories (was 14); `persistence` is new

---

## [1.9.0] - 2026-03-08

### Added

- `AGT-008` to `AGT-011`: OWASP ASI03/04/07/08 agentic security rules
- `MCP-006` to `MCP-010`: confused deputy token forwarding, cross-MCP poisoning, session replay, stdio transport path, event payload injection
- `SCH-003`: LangChain unsafe deserialization (CVE-2025-68664)
- `DOS-001`: unbounded LLM completion (ThinkTrap / reasoning inflation)

---

## [1.8.0] - 2026-03-01

### Added

- `MCP-001` to `MCP-005`: Model Context Protocol security rules
- `PST` category foundation (persistence infrastructure)
- Runtime SDK (`context-hound/runtime`) for programmatic scanning

---

## [1.7.0] - 2026-02-28

### Added

- `AGT-001` to `AGT-007`: agentic pipeline security rules
- Multi-language LLM trigger detection (Python, Go, Rust, Java, C#, Ruby, Swift, Kotlin, Vue, Bash)

---

## [1.6.0] - 2026-02-27

### Added

- `SKL-001` to `SKL-013`: Skills Marketplace (OpenClaw SKILL.md) rules

---

## [1.5.0] - 2026-02-27

### Added

- `VIS-001` to `VIS-004`: multimodal / vision API rules
- `ENC-001` to `ENC-006`: encoding obfuscation rules
- `RAG-001` to `RAG-006`: RAG poisoning rules

---

## [1.0.0] - 2026-02-27

### Added

- Initial release: 48 rules across 8 categories (INJ, EXF, JBK, TOOL, CMD, ENC, OUT, VIS)
- CLI with `scan`, `--format json/sarif/markdown/csv/html/junit/jsonl`, `--out`, `--verbose`
- SARIF 2.1, CSV, HTML self-contained report, JUnit XML formatters
- `.contexthoundrc.json` config (include/exclude globs, threshold, failOn)
- `prepublishOnly` build hook
