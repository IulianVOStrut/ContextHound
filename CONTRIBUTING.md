# Contributing to ContextHound

Thank you for your interest in contributing. This guide covers everything you need to get started.

## Code of Conduct

This project follows the [Contributor Covenant Code of Conduct](CODE_OF_CONDUCT.md). By participating you agree to uphold these standards. Report unacceptable behaviour to [abuse@ivos.pro](mailto:abuse@ivos.pro).

---

## Prerequisites

- Node.js 20.19 or higher
- npm 10 or higher

---

## Local Setup

```bash
git clone https://github.com/IulianVOStrut/ContextHound.git
cd ContextHound
npm install
npm run build
```

Run the scanner against a local directory to verify the build works:

```bash
node dist/cli.js scan --dir .
```

---

## Running Tests

```bash
# Run all tests once
npm test

# Watch mode
npm run test:watch
```

All tests must pass before you submit a pull request.

Before you push, run the other checks CI runs too:

```bash
npm run lint        # ESLint, no warnings allowed
npm run benchmark   # false positives and detection on labelled files
```

---

## Requirements for Changes

- **Tests are required.** Every major new feature must come with automated tests in the same pull request, and bug fixes should come with a test that fails without the fix. This applies to all code, not only rules.
- **Code style.** The source is TypeScript in strict mode. `npm run lint` must report no errors or warnings.
- **No network calls.** The scanner works offline and must stay that way. Open an issue before adding a runtime dependency.
- **Scanned files are untrusted.** Code that reads them must not run anything from them, and must escape file names and evidence in reports.
- **Regular expressions must run in linear time.** Avoid patterns that rescan the same text, such as two unbounded repeats in a row. `tests/redos.test.ts` runs every rule on hostile input.
- **The rules must run in a browser.** Nothing that `src/rules/`, `src/scoring/` or `src/runtime/index.ts` imports may load a Node module. Use `src/rules/filePath.ts` for file names. `tests/browser.test.ts` checks this.
- **Documentation.** Update the README when behaviour, options or output change.

---

## Project Structure

```
src/
├── cli.ts              # CLI entry point
├── index.ts            # Library entry point
├── config/             # Config loading, validation, policies and presets
├── scanner/            # File discovery, prompt extraction, cache and suppressions
├── rules/              # Security rules (one file per family) and their mappings
├── runtime/            # Runtime guard and SIEM events
├── scoring/            # Risk score and gates
└── report/             # Output formatters
tests/                  # Jest suites, with sample files in fixtures/
benchmarks/             # Labelled safe and unsafe files
```

The [README](README.md#project-structure) describes the individual files.

---

## Adding a New Rule

### 1. Choose the right file

Rules are grouped by family in `src/rules/`:

| File | Family | ID prefix |
|------|--------|-----------|
| `injection.ts`, `taint.ts` | Prompt injection | INJ |
| `exfiltration.ts` | Data and secret leakage | EXF |
| `jailbreak.ts` | Jailbreak phrases | JBK |
| `unsafeTools.ts` | Unsafe tool use | TOOL |
| `commandInjection.ts` | Command injection | CMD |
| `rag.ts` | RAG poisoning | RAG |
| `encoding.ts` | Encoding and hidden content | ENC |
| `outputHandling.ts` | Output handling | OUT |
| `multimodal.ts` | Multimodal | VIS |
| `skills.ts` | Agent skills | SKL |
| `agentic.ts` | Agentic | AGT |
| `mcp.ts`, `agentConfig.ts` | Model Context Protocol | MCP |
| `agentConfig.ts` | Agent configuration | CFG |
| `supplyChain.ts` | Supply chain | SCH |
| `dos.ts` | Resource consumption | DOS |
| `persistence.ts` | Persistence and concealment | PST |

To teach the scanner about another SDK, web framework, database library or shell call, add it to the tables in `src/rules/flow/catalog.ts`. INJ-015, OUT-003, OUT-004 and EXF-001 all use them. Put an example in `tests/fixtures/languages/unsafe/`, with a comment `EXPECT: OUT-003` on the line to report, and a careful version of the same code in `safe/`.

For a new family, create a new file, register it in `src/rules/index.ts` and add its prefix to `FAMILIES` in `scripts/readme-rules.js`.

### 2. Implement the Rule interface

```typescript
import type { Rule, RuleMatch } from './types.js';
import type { ExtractedPrompt } from '../scanner/extractor.js';

export const myNewRule: Rule = {
  id: 'INJ-NNN',                   // next free ID in the family
  title: 'Short description',
  severity: 'high',                // low | medium | high | critical
  confidence: 'medium',            // low | medium | high
  category: 'injection',
  remediation: 'Actionable fix description shown to the user.',
  check(prompt: ExtractedPrompt, _filePath: string): RuleMatch[] {
    const results: RuleMatch[] = [];
    const lines = prompt.text.split('\n');
    lines.forEach((line, i) => {
      if (/your-pattern/i.test(line)) {
        results.push({
          evidence: line.trim(),
          lineStart: prompt.lineStart + i,
          lineEnd: prompt.lineStart + i,
        });
      }
    });
    return results;
  },
};
```

Risk points are calculated automatically from `severity` and `confidence` using fixed weights; you do not need to set them manually.

### 3. Register and map the rule

Add the rule to the array its file exports:

```typescript
export const injectionRules: Rule[] = [
  // ... existing rules ...
  myNewRule,
];
```

Then map its ID to:

- OWASP categories, in `src/rules/owasp.ts`
- CWE IDs and, for rules about LLMs, MITRE ATLAS techniques, in `src/rules/taxonomy.ts`

Tests fail for a rule without these mappings.

### 4. Write tests

Add at least one positive case (should trigger) and one negative case (should not trigger) to `tests/rules.test.ts`:

```typescript
describe('INJ-NNN', () => {
  const rule = injectionRules.find(r => r.id === 'INJ-NNN')!;

  it('flags the vulnerable pattern', () => {
    const prompt = makePrompt('your vulnerable example here');
    expect(rule.check(prompt, 'test.ts')).toHaveLength(1);
  });

  it('does not flag safe usage', () => {
    const prompt = makePrompt('safe equivalent here');
    expect(rule.check(prompt, 'test.ts')).toHaveLength(0);
  });
});
```

Also add a file to `benchmarks/unsafe/` that the rule must flag, and list it in `benchmarks/labels.json`.

### 5. Update the README tables

```bash
npm run docs
```

This rebuilds the rule tables from the code. A test fails if they are out of date.

Finish with `npm run lint`, `npm test` and `npm run benchmark`.

---

## Commit Message Format

Use the [Conventional Commits](https://www.conventionalcommits.org/) style:

```
<type>: <short summary>
```

Common types:

| Type | When to use |
|------|-------------|
| `feat` | New rule or feature |
| `fix` | Bug fix |
| `docs` | Documentation only |
| `chore` | Tooling, CI, dependencies |
| `test` | Tests only |
| `refactor` | Code change with no behaviour change |

Examples:

```
feat: add INJ-NNN rule for multipart boundary bypass
fix: CMD-003 false negative when path is derived via map()
docs: add remediation guidance for EXF-002
chore: upgrade fast-glob to 3.3.3
```

---

## Pull Request Process

1. Fork the repository and create a branch from `main`.
2. Make your changes; keep commits focused and atomic.
3. Add tests for what you changed (see [Requirements for Changes](#requirements-for-changes)).
4. Run `npm run build`, `npm run lint`, `npm test` and `npm run benchmark`, and confirm they all pass.
5. Open a pull request against `main` with a clear description of what changed and why.
6. CI runs the tests, lint, benchmark, CodeQL and the ContextHound scan automatically; fix any failures before requesting review.

For significant changes (new rule categories, changes to scoring, CLI behaviour), open an issue first to discuss the approach.

---

## Reporting Security Issues

Do not open a public issue for security vulnerabilities. Use the private advisory process described in [SECURITY.md](SECURITY.md).
