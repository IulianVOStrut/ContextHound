#!/usr/bin/env node
// Writes the npm-shrinkwrap.json that ships in the package: package-lock.json
// without the development dependencies.
//
//   node scripts/release-shrinkwrap.js write    before packing (prepack)
//   node scripts/release-shrinkwrap.js clean    after packing (postpack)
//
// npm installs everything a dependency's shrinkwrap lists, development
// packages included, so shipping the full lockfile made `npm install
// context-hound` add 403 packages instead of 23 (2.3.1). The file must not
// stay in the repository: npm prefers it over package-lock.json, and `npm ci`
// would then miss the development tools.

const fs = require('fs');
const path = require('path');

/** A copy of a v3 lockfile with only what `npm install context-hound` needs. */
function runtimeLock(lock) {
  if (lock.lockfileVersion !== 3) throw new Error(`expected lockfileVersion 3, got ${lock.lockfileVersion}`);
  const { devDependencies: _dev, ...root } = lock.packages[''];
  const packages = { '': root };
  for (const [location, entry] of Object.entries(lock.packages)) {
    if (location === '' || entry.dev) continue;
    // devOptional: needed by a development and by an optional dependency.
    const { devOptional, ...rest } = entry;
    packages[location] = devOptional ? { ...rest, optional: true } : rest;
  }
  return { ...lock, packages };
}

module.exports = { runtimeLock };

if (require.main === module) {
  const root = path.resolve(__dirname, '..');
  const target = path.join(root, 'npm-shrinkwrap.json');
  const command = process.argv[2];
  if (command === 'write') {
    const lock = JSON.parse(fs.readFileSync(path.join(root, 'package-lock.json'), 'utf8'));
    fs.writeFileSync(target, `${JSON.stringify(runtimeLock(lock), null, 2)}\n`);
  } else if (command === 'clean') {
    fs.rmSync(target, { force: true });
  } else {
    console.error('Usage: node scripts/release-shrinkwrap.js write|clean');
    process.exit(1);
  }
}
