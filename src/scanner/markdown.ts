// ── Link and image URLs in Markdown and HTML, in linear time ──────────────────
//
// Model output and scanned files are attacker-controlled, so these scans must
// not backtrack. A pattern like /!?\[[^\]]*\]\(/ restarts at every "[" and
// scans to the end of the text, which is quadratic on "[[[[..." (CodeQL
// js/polynomial-redos). Instead, matches start at the closing "](" or "][",
// which fail fast, and the opening "[" is found by a bounded backward scan.

export interface FoundUrl { url: string; image: boolean }

/** Longest link text considered; longer "links" are not Markdown anyone writes. */
const MAX_LABEL = 500;

/** Index of the "[" that opens the label closed by the "]" at `close`, or -1. */
function openingBracket(text: string, close: number): number {
  let depth = 0;
  for (let j = close - 1; j >= 0 && j >= close - MAX_LABEL; j--) {
    const ch = text[j];
    if (ch === '\n' && text[j - 1] === '\n') return -1; // labels do not span paragraphs
    if (ch === ']') depth++;
    else if (ch === '[') {
      if (depth === 0) return j;
      depth--;
    }
  }
  return -1;
}

const INLINE = /\]\(\s{0,20}<?(https?:\/\/[^\s)>]+)/gi;
const REF_USE = /\]\[([^\]\n]{0,500})\]/g;
const REF_DEF = /^[ \t]{0,3}\[([^\]\n]{1,500})\]:[ \t]{0,20}<?(https?:\/\/[^\s>]+)/gim;
const IMG_TAG = /<img\b[^>]{0,500}?\bsrc\s*=\s*["']?(https?:\/\/[^\s"'>]+)/gi;
const A_TAG = /<a\b[^>]{0,500}?\bhref\s*=\s*["']?(https?:\/\/[^\s"'>]+)/gi;

/** Image and link URLs in Markdown (inline and reference style) and HTML tags. */
export function markdownAndHtmlUrls(text: string): FoundUrl[] {
  const found: FoundUrl[] = [];

  for (const m of text.matchAll(INLINE)) {
    const open = openingBracket(text, m.index);
    if (open !== -1) found.push({ url: m[1], image: text[open - 1] === '!' });
  }

  const refs = new Map<string, string>();
  for (const m of text.matchAll(REF_DEF)) refs.set(m[1].toLowerCase(), m[2]);
  if (refs.size > 0) {
    for (const m of text.matchAll(REF_USE)) {
      const open = openingBracket(text, m.index);
      if (open === -1) continue;
      const label = text.slice(open + 1, m.index);
      const url = refs.get((m[1] || label).toLowerCase());
      if (url) found.push({ url, image: text[open - 1] === '!' });
    }
  }

  for (const m of text.matchAll(IMG_TAG)) found.push({ url: m[1], image: true });
  for (const m of text.matchAll(A_TAG)) found.push({ url: m[1], image: false });
  return found;
}
