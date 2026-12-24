#!/usr/bin/env node
// Installs a packed tarball the way users do and checks what npm adds.
//
//   node scripts/check-install.js <context-hound-x.y.z.tgz>
//
// `npm install ./file.tgz` skips a dependency's development packages, but an
// install by name from a registry does not, so the tarball is served from a
// local registry. Packages in package-lock.json are redirected to npmjs.org.

const { execFileSync, spawn } = require('child_process');
const { createHash } = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

const root = path.resolve(__dirname, '..');
const { runtimeLock } = require('./release-shrinkwrap.js');

function packageName(location) {
  return location.slice(location.lastIndexOf('node_modules/') + 'node_modules/'.length);
}

function nameAndVersion(packages) {
  return Object.entries(packages)
    .filter(([location]) => location !== '')
    .map(([location, entry]) => `${packageName(location)}@${entry.version}`)
    .sort();
}

/** Request path -> npmjs.org URL for every package in the lockfile, development packages included. */
function upstreamUrls(packages) {
  const urls = new Map();
  for (const [location, entry] of Object.entries(packages)) {
    if (location === '') continue;
    const metadata = `/${packageName(location).replaceAll('/', '%2f')}`;
    urls.set(metadata, `https://registry.npmjs.org${metadata}`);
    urls.set(new URL(entry.resolved).pathname, entry.resolved);
  }
  return urls;
}

/** Run npm without blocking the event loop: this process is also the registry. */
function npm(args, cwd) {
  return new Promise((resolve, reject) => {
    const child = spawn('npm', args, { cwd, stdio: 'inherit', shell: process.platform === 'win32' });
    child.on('error', reject);
    child.on('exit', code => (code === 0 ? resolve() : reject(new Error(`npm ${args[0]} exited with ${code}`))));
  });
}

async function main() {
  const file = process.argv[2];
  if (!file) throw new Error('Usage: node scripts/check-install.js <tarball>');
  const tarball = fs.readFileSync(file);
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  const lock = JSON.parse(fs.readFileSync(path.join(root, 'package-lock.json'), 'utf8'));
  const tarballPath = `/${pkg.name}/-/${pkg.name}-${pkg.version}.tgz`;

  const upstream = upstreamUrls(lock.packages);

  const server = http.createServer((req, res) => {
    if (req.url === tarballPath) {
      res.end(tarball);
    } else if (req.url === `/${pkg.name}`) {
      const { name, version, dependencies, bin, engines } = pkg;
      const dist = {
        tarball: `http://127.0.0.1:${server.address().port}${tarballPath}`,
        integrity: `sha512-${createHash('sha512').update(tarball).digest('base64')}`,
      };
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({
        name,
        'dist-tags': { latest: version },
        versions: { [version]: { name, version, dependencies, bin, engines, _hasShrinkwrap: true, dist } },
      }));
    } else if (upstream.has(req.url)) {
      // The target comes from the lockfile, never from the request.
      res.writeHead(302, { location: upstream.get(req.url) });
      res.end();
    } else {
      res.writeHead(404);
      res.end();
    }
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hound-install-'));
  try {
    fs.writeFileSync(path.join(dir, 'package.json'), '{"name":"install-check","version":"1.0.0","private":true}\n');
    await npm(['install', `${pkg.name}@${pkg.version}`, '--ignore-scripts', '--no-audit', '--no-fund',
      `--registry=http://127.0.0.1:${server.address().port}/`], dir);

    const installed = nameAndVersion(JSON.parse(fs.readFileSync(path.join(dir, 'package-lock.json'), 'utf8')).packages);
    const expected = [...nameAndVersion(runtimeLock(lock).packages), `${pkg.name}@${pkg.version}`].sort();
    const extra = installed.filter(p => !expected.includes(p));
    const missing = expected.filter(p => !installed.includes(p));
    if (extra.length > 0 || missing.length > 0) {
      const list = items => `${items.slice(0, 10).join(', ')}${items.length > 10 ? ', ...' : ''}`;
      throw new Error(`the install does not match the runtime dependencies in package-lock.json\n` +
        `  extra (${extra.length}): ${list(extra)}\n  missing (${missing.length}): ${list(missing)}`);
    }

    const cli = path.join(dir, 'node_modules', pkg.name, pkg.bin.hound);
    const version = execFileSync(process.execPath, [cli, '--version'], { encoding: 'utf8' }).trim();
    if (version !== pkg.version) throw new Error(`hound --version printed ${version}, expected ${pkg.version}`);
    console.log(`OK: ${pkg.name}@${pkg.version} installs ${installed.length} packages, runtime dependencies only`);
  } finally {
    server.close();
    server.closeAllConnections();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

main().catch(err => {
  console.error(`Install check failed: ${err.message}`);
  process.exit(1);
});
