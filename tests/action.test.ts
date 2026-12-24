import fs from 'fs';
import path from 'path';

// Guards for the composite GitHub Action in action.yml.

const ROOT = path.resolve(__dirname, '..');
const action = fs.readFileSync(path.join(ROOT, 'action.yml'), 'utf8');
const lines = action.split('\n');
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')) as { version: string };

describe('action.yml', () => {
  it('lives at the repository root so `uses: IulianVOStrut/ContextHound@v2` resolves', () => {
    expect(fs.existsSync(path.join(ROOT, '.github', 'action.yml'))).toBe(false);
  });

  it('defaults to the tool version released alongside it', () => {
    const m = action.match(/\n  version:\n(?:    .*\n)*?    default: '([^']+)'/);
    expect(m?.[1]).toBe(pkg.version);
  });

  it('never interpolates inputs or expressions into run scripts', () => {
    // Expressions are only allowed as env/with values, if: conditions and
    // output values; inside run: they would be template-injected into bash.
    let inRun = false;
    let runIndent = 0;
    const offenders: string[] = [];
    lines.forEach((line, i) => {
      const indent = line.length - line.trimStart().length;
      if (/^\s+run: \|/.test(line)) { inRun = true; runIndent = indent; return; }
      if (inRun && line.trim() !== '' && indent <= runIndent) inRun = false;
      if (inRun && line.includes('${{')) offenders.push(`${i + 1}: ${line.trim()}`);
    });
    expect(offenders).toEqual([]);
  });

  it('pins every third-party action to a full commit SHA', () => {
    const uses = lines.filter(l => /^\s+uses: /.test(l)).map(l => l.trim());
    expect(uses.length).toBeGreaterThan(0);
    for (const u of uses) expect(u).toMatch(/^uses: [\w.-]+\/[\w./-]+@[0-9a-f]{40} # v\d/);
  });

  it('installs the pinned package by exact name, not a bare `npx hound`', () => {
    expect(action).toContain('"context-hound@$VERSION"');
    expect(action).not.toMatch(/npx\s+hound/);
    expect(action).not.toMatch(/npm ci/);
  });
});

// Runs the real "Run ContextHound scan" script from action.yml with a stub
// hound binary that records its arguments, so input handling is tested as
// the runner would execute it.
describe('action.yml scan step', () => {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const { spawnSync } = require('child_process') as typeof import('child_process');
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const os = require('os') as typeof import('os');

  function scanScript(): string {
    const start = lines.findIndex(l => l.includes('- name: Run ContextHound scan'));
    const runAt = lines.findIndex((l, i) => i > start && /^\s+run: \|/.test(l));
    const indent = lines[runAt].length - lines[runAt].trimStart().length;
    const body: string[] = [];
    for (let i = runAt + 1; i < lines.length; i++) {
      const l = lines[i];
      if (l.trim() !== '' && l.length - l.trimStart().length <= indent) break;
      body.push(l.slice(indent + 2));
    }
    return body.join('\n');
  }

  const inputs = {
    SCAN_DIR: '.', CONFIG: '', THRESHOLD: '', FAIL_ON: '', MIN_CONFIDENCE: '', DIFF_REF: '', PRESET: '',
    SARIF_OUT: 'results.sarif', COMMENT: 'false', TRUST_REPO_CONFIG: 'true', POLICY: '', SUPPRESSIONS: '',
    FAIL_ON_SKIPPED: 'false', ALLOW_PLUGINS: 'false',
  };

  function run(env: Record<string, string>): { status: number | null; args: string[]; out: string } {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hound-action-'));
    try {
      const stub = path.join(tmp, 'hound');
      const argsFile = path.join(tmp, 'args');
      fs.writeFileSync(stub, `#!/usr/bin/env bash\nprintf '%s\\n' "$@" > "${argsFile}"\necho "ENV_ALLOW=\${HOUND_ALLOW_PLUGINS:-unset}"\n`, { mode: 0o755 });
      const r = spawnSync('bash', ['-c', scanScript()], {
        encoding: 'utf8',
        env: {
          PATH: process.env.PATH ?? '', HOUND: stub, RUNNER_TEMP: tmp, GITHUB_OUTPUT: path.join(tmp, 'out'),
          GITHUB_EVENT_NAME: 'pull_request', ...inputs, ...env,
        },
      });
      const args = fs.existsSync(argsFile) ? fs.readFileSync(argsFile, 'utf8').trim().split('\n') : [];
      return { status: r.status, args, out: (r.stdout ?? '') + (r.stderr ?? '') };
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }

  const bash = spawnSync('bash', ['--version']).status === 0;
  const maybe = bash && process.platform !== 'win32' ? it : it.skip;

  maybe('passes safe defaults: no plugins, cache off', () => {
    const r = run({});
    expect(r.status).toBe(0);
    expect(r.args).toContain('--no-cache');
    expect(r.args).not.toContain('--allow-plugins');
    expect(r.args).not.toContain('--ignore-repo-config');
  });

  maybe('maps the hardening inputs to CLI flags', () => {
    const r = run({ TRUST_REPO_CONFIG: 'false', POLICY: '/p.json', SUPPRESSIONS: 'require-reason', FAIL_ON_SKIPPED: 'true', ALLOW_PLUGINS: 'true' });
    expect(r.status).toBe(0);
    expect(r.args).toEqual(expect.arrayContaining(['--ignore-repo-config', '--policy', '/p.json', '--suppressions', 'require-reason', '--fail-on-skipped', '--allow-plugins']));
  });

  maybe('refuses allow-plugins on pull_request_target', () => {
    const r = run({ GITHUB_EVENT_NAME: 'pull_request_target', ALLOW_PLUGINS: 'true' });
    expect(r.status).toBe(1);
    expect(r.out).toContain('allow-plugins is refused on pull_request_target');
    expect(r.args).toEqual([]);
  });

  maybe('warns on pull_request_target while the repository config is trusted', () => {
    expect(run({ GITHUB_EVENT_NAME: 'pull_request_target' }).out).toContain('trust-repo-config: false');
    expect(run({ GITHUB_EVENT_NAME: 'pull_request_target', TRUST_REPO_CONFIG: 'false' }).out).not.toContain('::warning::');
  });

  maybe('does not let an inherited HOUND_ALLOW_PLUGINS through', () => {
    const r = run({ GITHUB_EVENT_NAME: 'pull_request_target', HOUND_ALLOW_PLUGINS: '1' });
    expect(r.status).toBe(0);
    expect(r.out).toContain('ENV_ALLOW=unset');
    expect(r.args).not.toContain('--allow-plugins');
  });

  maybe('validates the new inputs', () => {
    expect(run({ SUPPRESSIONS: 'off' }).status).toBe(1);
    expect(run({ TRUST_REPO_CONFIG: 'yes' }).status).toBe(1);
    expect(run({ FAIL_ON_SKIPPED: '1' }).status).toBe(1);
    expect(run({ ALLOW_PLUGINS: 'maybe' }).status).toBe(1);
  });
});

interface LockEntry { dev?: boolean; devOptional?: boolean; dependencies?: Record<string, string>; devDependencies?: Record<string, string> }
interface Lock { packages: Record<string, LockEntry> }

describe('workflows', () => {
  const dir = path.join(ROOT, '.github', 'workflows');
  const files = fs.readdirSync(dir).filter(f => /\.ya?ml$/.test(f));
  const read = (f: string) => fs.readFileSync(path.join(dir, f), 'utf8');

  it.each(files)('%s pins every action to a full commit SHA', f => {
    for (const line of read(f).split('\n').filter(l => /^\s+(?:-\s+)?uses: /.test(l))) {
      expect(line.trim()).toMatch(/uses: [\w.-]+\/[\w./-]+@[0-9a-f]{40} # v\d/);
    }
  });

  it('release: the publishing job installs and builds nothing, and publishes the tested tarball', () => {
    const release = read('release.yml');
    const verify = release.slice(release.indexOf('\n  verify:'), release.indexOf('\n  publish:'));
    const publish = release.slice(release.indexOf('\n  publish:'), release.indexOf('\n  major-tag:'));
    // The verify job tests, packs and hands the files over.
    expect(verify).toMatch(/persist-credentials: false/);
    expect(verify).toMatch(/npm pack --ignore-scripts/);
    expect(verify).toMatch(/npm sbom/);
    expect(verify).toMatch(/uses: actions\/upload-artifact@[0-9a-f]{40} # v\d/);
    expect(verify).toMatch(/tarball-sha256: \$\{\{ steps\.pack\.outputs\.sha256 \}\}/);
    // The publish job runs no dependency or repository code: no install, no
    // build, no pack (npm pack runs the prepare script even with --ignore-scripts).
    for (const forbidden of [/npm ci\b/, /npm install\b/, /npm i\b/, /npm run /, /npm pack/, /npx /]) {
      expect(publish).not.toMatch(forbidden);
    }
    expect(publish).toMatch(/uses: actions\/download-artifact@[0-9a-f]{40} # v\d/);
    expect(publish).toMatch(/digest-mismatch: error/);
    expect(publish).toMatch(/sha256sum -c/);
    // npm is pinned through an exact Node.js version (no registry install),
    // and the job checks it is new enough for trusted publishing.
    expect(publish).toMatch(/node-version: '\d+\.\d+\.\d+'/);
    expect(publish).toMatch(/npm --version/);
    expect(publish).toMatch(/npm publish "\.\/release\/\$TARBALL" --provenance/);
    // Check the digest before attesting or publishing.
    expect(publish.indexOf('sha256sum -c')).toBeLessThan(publish.indexOf('actions/attest@'));
    expect(publish.indexOf('sha256sum -c')).toBeLessThan(publish.indexOf('npm publish'));
  });

  it('release: attests the published tarball (build provenance and SBOM) with the permissions attest needs', () => {
    const release = read('release.yml');
    const publish = release.slice(release.indexOf('\n  publish:'), release.indexOf('\n  major-tag:'));
    const attest = publish.match(/uses: actions\/attest@[0-9a-f]{40} # v\d/g) ?? [];
    expect(attest).toHaveLength(2);
    expect(publish).toMatch(/subject-path: release\/\$\{\{ needs\.verify\.outputs\.tarball \}\}/);
    expect(publish).toMatch(/sbom-path: release\/context-hound\.cdx\.json/);
    for (const perm of ['id-token: write', 'attestations: write', 'artifact-metadata: write']) expect(publish).toContain(perm);
    // Attest before publishing, so a failed attestation stops the release.
    expect(publish.indexOf('actions/attest@')).toBeLessThan(publish.indexOf('npm publish'));
  });

  it('release: moves the major tag only after npm serves the tested tarball', () => {
    const release = read('release.yml');
    const job = release.slice(release.indexOf('\n  major-tag:'));
    expect(job).toContain('needs: [verify, publish]');
    const wait = job.indexOf('npm pack "context-hound@$version"');
    const check = job.indexOf('sha256sum -c');
    const move = job.indexOf('git push --force origin "refs/tags/$major"');
    expect(wait).toBeGreaterThan(-1);
    expect(check).toBeGreaterThan(wait);
    expect(move).toBeGreaterThan(check);
    // Nothing else moves the tag, and this job gets no publishing credentials.
    expect(release.split('refs/tags/$major')).toHaveLength(2);
    expect(job).not.toMatch(/id-token|NPM_TOKEN|environment:/);
  });

  it('scorecard: stays within the rules the Scorecard API enforces on published results', () => {
    const wf = read('scorecard.yml');
    const code = wf.split('\n').filter(l => !l.trimStart().startsWith('#')).join('\n');
    // No workflow-level write permissions, env or defaults.
    expect(code).toMatch(/^permissions: read-all$/m);
    expect(code).not.toMatch(/^(env|defaults):/m);
    // The job uses only approved actions, and no run steps.
    const allowed = ['actions/checkout', 'actions/upload-artifact', 'github/codeql-action/upload-sarif', 'ossf/scorecard-action', 'step-security/harden-runner'];
    const used = [...code.matchAll(/uses: ([\w.-]+\/[\w./-]+)@/g)].map(m => m[1]);
    expect(used).toContain('ossf/scorecard-action');
    for (const u of used) expect(allowed).toContain(u);
    expect(code).not.toMatch(/^\s+(?:-\s+)?run:/m);
    expect(code).not.toMatch(/^\s+(env|defaults|container|services):/m);
    expect(code).toMatch(/runs-on: ubuntu-latest/);
    expect(code).toMatch(/id-token: write/);
    expect(code).toMatch(/publish_results: true/);
  });

  it('scorecard: the README badge is there exactly when results are published (the badge reads the published results)', () => {
    const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
    const badge = '[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/IulianVOStrut/ContextHound/badge)](https://scorecard.dev/viewer/?uri=github.com/IulianVOStrut/ContextHound)';
    const publishes = /publish_results: true/.test(read('scorecard.yml'));
    expect(readme.includes(badge)).toBe(publishes);
  });

  it('every npm publish of a file uses an explicit relative or absolute path', () => {
    // npm reads "dir/file.tgz" as the GitHub shorthand user/repo and tries to
    // git-clone it; this broke the 2.3.0 release.
    for (const f of files) {
      for (const m of read(f).matchAll(/npm publish\s+("?)([^\s"]+)\1/g)) {
        if (m[2].startsWith('-')) continue;
        expect(`${f}: ${m[2]}`).toMatch(/: (?:\.\.?\/|\/)/);
      }
    }
  });

  it('the package ships a generated npm-shrinkwrap.json, and the repository keeps package-lock.json', () => {
    const pkgJson = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')) as { files: string[]; scripts: Record<string, string> };
    expect(pkgJson.files).toContain('npm-shrinkwrap.json');
    expect(pkgJson.scripts.prepack).toBe('node scripts/release-shrinkwrap.js write');
    expect(pkgJson.scripts.postpack).toBe('node scripts/release-shrinkwrap.js clean');
    expect(fs.existsSync(path.join(ROOT, 'package-lock.json'))).toBe(true);
    // A committed npm-shrinkwrap.json would take precedence over package-lock.json.
    expect(fs.readFileSync(path.join(ROOT, '.gitignore'), 'utf8').split(/\r?\n/)).toContain('npm-shrinkwrap.json');
  });

  it('the shipped shrinkwrap lists runtime dependencies only', () => {
    // npm installs everything a dependency's shrinkwrap lists, development
    // packages included; 2.3.1 added 403 packages instead of 23.
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { runtimeLock } = require('../scripts/release-shrinkwrap.js') as { runtimeLock: (lock: Lock) => Lock };
    const lock = JSON.parse(fs.readFileSync(path.join(ROOT, 'package-lock.json'), 'utf8')) as Lock;
    const shipped = runtimeLock(lock).packages;
    const names = Object.keys(shipped);
    for (const dep of Object.keys(lock.packages[''].dependencies ?? {})) expect(names).toContain(`node_modules/${dep}`);
    for (const dep of Object.keys(lock.packages[''].devDependencies ?? {})) expect(names).not.toContain(`node_modules/${dep}`);
    expect(shipped['']).not.toHaveProperty('devDependencies');
    expect(Object.values(shipped).some(p => p.dev || p.devOptional)).toBe(false);
    // Versions and integrity hashes are unchanged.
    for (const name of names.filter(n => n !== '')) expect(shipped[name]).toEqual(lock.packages[name]);
  });

  it('CI and the release check a registry install of the tarball', () => {
    expect(read('ci.yml')).toMatch(/node scripts\/check-install\.js/);
    const release = read('release.yml');
    const write = release.indexOf('release-shrinkwrap.js write');
    const pack = release.indexOf('npm pack --ignore-scripts');
    const check = release.indexOf('check-install.js "release/$tarball"');
    expect(write).toBeGreaterThan(-1);
    expect(pack).toBeGreaterThan(write);
    expect(check).toBeGreaterThan(pack);
    expect(release.indexOf('actions/upload-artifact@')).toBeGreaterThan(check);
  });
});
