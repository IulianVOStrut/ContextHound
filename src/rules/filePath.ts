// The two Node `path` functions the rules need, so the rules also run where
// Node's modules do not exist (browsers, edge workers). Both separators count
// on every system: a config file can name a Windows path and be scanned on Linux.

const isSeparator = (c: string): boolean => c === '/' || c === '\\';

/** The last segment of a path: `basename('a/b.ts')` is `b.ts`. */
export function basename(filePath: string): string {
  let end = filePath.length;
  while (end > 0 && isSeparator(filePath[end - 1])) end--;
  let start = end;
  while (start > 0 && !isSeparator(filePath[start - 1])) start--;
  return filePath.slice(start, end);
}

/** The extension with its dot, or '' when there is none: `.env` and `..` have none. */
export function extname(filePath: string): string {
  const base = basename(filePath);
  const dot = base.lastIndexOf('.');
  return dot > 0 && base !== '..' ? base.slice(dot) : '';
}
