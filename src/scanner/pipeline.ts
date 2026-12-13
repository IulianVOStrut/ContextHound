import fs from 'fs';
import path from 'path';
import type { AuditConfig, FileResult, Finding, ScanResult } from '../types.js';
import type { Rule } from '../rules/index.js';
import { discoverFiles } from './discover.js';
import { extractPrompts } from './extractor.js';
import { analyzePrompt, scoreFile, buildScanResult, isLockedRule } from '../scoring/index.js';
import { allRules } from '../rules/index.js';
import { loadCache, saveCache, getCachedFindings, setCacheEntry, computeCacheSignature } from './cache.js';
import type { HoundCache } from './cache.js';
import { parseSuppressions, applySuppressions, filterSuppressions } from './suppressions.js';
import type { SuppressionDirective } from './suppressions.js';
import { getChangedFiles } from './gitDiff.js';
import { createPathMapper, pathKey } from './paths.js';
import { assignFingerprints } from './fingerprint.js';
import type { UnusedSuppression, SkippedFile, IgnoredSuppression, SuppressedFinding } from '../types.js';
import { DEFAULT_MAX_FILE_SIZE } from '../config/defaults.js';

// Inline concurrency limiter: avoids p-limit (ESM-only, incompatible with CommonJS)
function createLimiter(concurrency: number) {
  let active = 0;
  const queue: Array<() => void> = [];

  function next() {
    while (queue.length > 0 && active < concurrency) {
      active++;
      queue.shift()!();
    }
  }

  return function limit<T>(fn: () => Promise<T>): Promise<T> {
    return new Promise((resolve, reject) => {
      queue.push(() => {
        fn().then(resolve, reject).finally(() => {
          active--;
          next();
        });
      });
      next();
    });
  };
}

async function loadPluginRules(plugins: string[], cwd: string): Promise<Rule[]> {
  const rules: Rule[] = [];
  for (const pluginPath of plugins) {
    const resolved = path.isAbsolute(pluginPath)
      ? pluginPath
      : path.join(cwd, pluginPath);
    try {
      const mod = require(resolved) as Rule | Rule[] | { default: Rule | Rule[] };
      const exported = 'default' in mod ? (mod as { default: Rule | Rule[] }).default : mod;
      if (Array.isArray(exported)) {
        rules.push(...(exported as Rule[]));
      } else if (exported && typeof exported === 'object' && 'check' in exported) {
        rules.push(exported as Rule);
      } else {
        console.warn(`Warning: plugin ${pluginPath} did not export a Rule or Rule[]`);
      }
    } catch (err) {
      console.warn(`Warning: failed to load plugin ${pluginPath}: ${(err as Error).message}`);
    }
  }
  return rules;
}

/** Part of a file's text, with the number of lines that come before it. */
interface Segment {
  content: string;
  lineOffset: number;
}

const NEWLINE = 0x0a;

/** Count newline bytes in [start, end) of an open file, reading in chunks. */
function countNewlines(fd: number, start: number, end: number): number {
  const chunk = Buffer.alloc(Math.min(1024 * 1024, Math.max(1, end - start)));
  let count = 0;
  for (let pos = start; pos < end;) {
    const read = fs.readSync(fd, chunk, 0, Math.min(chunk.length, end - pos), pos);
    if (read <= 0) break;
    for (let i = 0; i < read; i++) if (chunk[i] === NEWLINE) count++;
    pos += read;
  }
  return count;
}

/**
 * Read the first and last `maxFileSize / 2` bytes of an oversized file,
 * cut at line boundaries, with the line number each part starts after.
 *
 * Skipping large files outright would let an attacker hide a payload by
 * padding the file past the limit. Payloads placed before or after the
 * padding are now found, and the file is still reported as only partly
 * scanned so `failOnSkipped` can fail the gate on what remains unread.
 */
export function readHeadAndTail(file: string, size: number, maxFileSize: number): { segments: Segment[]; scannedBytes: number } {
  const window = Math.max(1, Math.floor(maxFileSize / 2));
  const fd = fs.openSync(file, 'r');
  try {
    const head = Buffer.alloc(window);
    const headRead = fs.readSync(fd, head, 0, window, 0);
    // End the head after its last complete line; one huge line is cut at the window.
    let headEnd = head.lastIndexOf(NEWLINE, headRead - 1) + 1;
    if (headEnd === 0) headEnd = headRead;

    const tailPos = Math.max(headEnd, size - window);
    const tail = Buffer.alloc(size - tailPos);
    const tailRead = fs.readSync(fd, tail, 0, tail.length, tailPos);
    // Start the tail at its first complete line, unless it has no line break at all.
    const firstBreak = tail.indexOf(NEWLINE);
    const tailSkip = firstBreak === -1 || firstBreak + 1 >= tailRead ? 0 : firstBreak + 1;
    const tailStart = tailPos + tailSkip;

    return {
      segments: [
        { content: head.toString('utf8', 0, headEnd), lineOffset: 0 },
        { content: tail.toString('utf8', tailSkip, tailRead), lineOffset: countNewlines(fd, 0, tailStart) },
      ],
      scannedBytes: headEnd + (tailRead - tailSkip),
    };
  } finally {
    fs.closeSync(fd);
  }
}

/** Shift a segment's suppression directives to whole-file line numbers. */
function offsetDirectives(directives: SuppressionDirective[], offset: number): SuppressionDirective[] {
  return directives.map(d => d.type === 'file'
    // A file-level directive covers every segment, not just the one it is in.
    ? { ...d, declaredLine: d.declaredLine + offset, startLine: 1, endLine: Number.MAX_SAFE_INTEGER }
    : { ...d, declaredLine: d.declaredLine + offset, startLine: d.startLine + offset, endLine: d.endLine + offset });
}

export async function runScan(
  cwd: string,
  config: AuditConfig,
  onFinding?: (finding: Finding) => void
): Promise<ScanResult> {
  const discovered = await discoverFiles(cwd, config);
  let files = discovered;
  const paths = createPathMapper(cwd);

  // --diff mode: restrict to files changed vs. a git ref (fast PR gate).
  if (config.diff) {
    const changed = getChangedFiles(cwd, config.diff);
    if (changed) {
      files = files.filter(f => changed.has(pathKey(f)));
    } else {
      console.warn(`Warning: could not compute git diff against '${config.diff}'; scanning all files`);
    }
  }

  // Plugins are JavaScript and run with the scanner's privileges. A config
  // file can name them, but only the person running the scan can allow them:
  // otherwise a pull request could add a config and a plugin and run code in CI.
  let pluginRules: Rule[] | undefined;
  if (config.plugins?.length) {
    if (config.allowPlugins) {
      pluginRules = await loadPluginRules(config.plugins, cwd);
    } else {
      console.warn(
        `Warning: not loading ${config.plugins.length} plugin(s) named in the config (${config.plugins.join(', ')}). ` +
        'Plugins run code, so they load only with --allow-plugins or HOUND_ALLOW_PLUGINS=1.',
      );
    }
  }

  // Load cache (enabled by default; disabled with cache: false). The signature
  // ties the cache to the effective ruleset + findings-affecting config, so a
  // rules upgrade or filter change discards stale entries instead of serving them.
  const useCache = config.cache !== false;
  const cacheSignature = computeCacheSignature(
    pluginRules ? [...allRules, ...pluginRules] : allRules,
    config,
  );
  const cache: HoundCache = useCache
    ? loadCache(cwd, cacheSignature)
    : { version: cacheSignature, entries: {} };

  const concurrency = config.concurrency ?? 8;
  const limit = createLimiter(concurrency);

  const fileResults: FileResult[] = [];
  let totalFindings = 0;
  let totalSuppressed = 0;
  const unusedSuppressions: UnusedSuppression[] = [];
  const ignoredSuppressions: IgnoredSuppression[] = [];
  const suppressedFindings: SuppressedFinding[] = [];
  const skippedFiles: SkippedFile[] = [];
  const isLocked = (ruleId: string) => isLockedRule(ruleId, config.lockedRules);
  const maxFileSize = config.maxFileSize ?? DEFAULT_MAX_FILE_SIZE;
  let aborted = false;

  const tasks = files.map(file =>
    limit(async () => {
      if (aborted) return;

      // One read serves both suppression parsing (always) and, on a cache
      // miss, prompt extraction. Rule execution (the expensive part) stays
      // cached; only the file read is repeated.
      let segments: Segment[];
      try {
        const size = maxFileSize > 0 ? fs.statSync(file).size : 0;
        if (maxFileSize > 0 && size > maxFileSize) {
          const partial = readHeadAndTail(file, size, maxFileSize);
          segments = partial.segments;
          skippedFiles.push({ file: paths.toReport(file), size, reason: 'max-file-size', scannedBytes: partial.scannedBytes });
        } else {
          segments = [{ content: fs.readFileSync(file, 'utf8'), lineOffset: 0 }];
        }
      } catch {
        return;
      }

      // Raw (pre-suppression) findings, from cache when the file is unchanged.
      let rawFindings: Finding[] | null = useCache ? getCachedFindings(cache, file) : null;
      if (rawFindings === null) {
        rawFindings = [];
        for (const seg of segments) {
          const prompts = extractPrompts(file, seg.content);
          if (prompts.length === 0) continue;
          const found = analyzePrompt(prompts, file, config, pluginRules);
          rawFindings.push(...(seg.lineOffset === 0 ? found : found.map(f => ({
            ...f, lineStart: f.lineStart + seg.lineOffset, lineEnd: f.lineEnd + seg.lineOffset,
          }))));
        }
        if (useCache) setCacheEntry(cache, file, rawFindings);
      }

      // Apply inline suppression directives (hound-disable-*) that the
      // suppression mode honours. Locked rules are never suppressed.
      const directives = segments.flatMap(seg => offsetDirectives(parseSuppressions(seg.content), seg.lineOffset));
      const { honoured, ignored } = filterSuppressions(directives, config.suppressions);
      for (const { directive: d, why } of ignored) {
        ignoredSuppressions.push({ file: paths.toReport(file), line: d.declaredLine, ruleIds: d.ruleIds, reason: d.reason, why });
      }
      const { kept, suppressedCount, suppressed } = applySuppressions(rawFindings, honoured, isLocked);
      totalSuppressed += suppressedCount;
      if (suppressed.length > 0) {
        const reportFile = paths.toReport(file);
        const printed = assignFingerprints(suppressed.map(s => ({ ...s.finding, file: reportFile })));
        printed.forEach((f, i) => suppressedFindings.push({
          ...f,
          suppression: {
            line: suppressed[i].directive.declaredLine,
            ...(suppressed[i].directive.reason && { justification: suppressed[i].directive.reason }),
          },
        }));
      }
      if (config.reportUnusedSuppressions) {
        for (const d of honoured) {
          if (!d.used) {
            unusedSuppressions.push({ file: paths.toReport(file), line: d.declaredLine, ruleIds: d.ruleIds, reason: d.reason });
          }
        }
      }

      if (kept.length === 0) return;
      if (aborted) return; // recheck after CPU work

      // Report copies with portable paths and fingerprints. Cached findings are
      // left untouched (they stay keyed to absolute paths).
      const reportFile = paths.toReport(file);
      const reported = assignFingerprints(kept.map(f => ({ ...f, file: reportFile })));

      if (onFinding) {
        for (const f of reported) onFinding(f);
      }

      const fileScore = scoreFile(reported);
      fileResults.push({ file: reportFile, findings: reported, fileScore });

      totalFindings += reported.length;
      if (config.maxFindings && totalFindings >= config.maxFindings) {
        aborted = true;
      }
    })
  );

  await Promise.all(tasks);

  // Persist updated cache
  // Prune against every in-scope file, not just the --diff subset scanned now.
  if (useCache) saveCache(cwd, cache, discovered);

  // Sort by file path for deterministic, diffable output
  fileResults.sort((a, b) => a.file.localeCompare(b.file));

  skippedFiles.sort((a, b) => a.file.localeCompare(b.file));
  const result = buildScanResult(fileResults, config, skippedFiles);
  if (totalSuppressed > 0) result.suppressedCount = totalSuppressed;
  if (skippedFiles.length > 0) result.skippedFiles = skippedFiles;
  if (suppressedFindings.length > 0) {
    suppressedFindings.sort((a, b) => a.file.localeCompare(b.file) || a.lineStart - b.lineStart || a.id.localeCompare(b.id));
    result.suppressedFindings = suppressedFindings;
  }
  if (ignoredSuppressions.length > 0) {
    ignoredSuppressions.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line);
    result.ignoredSuppressions = ignoredSuppressions;
  }
  if (config.reportUnusedSuppressions) {
    unusedSuppressions.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line);
    result.unusedSuppressions = unusedSuppressions;
  }
  return result;
}
