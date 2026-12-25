// ── Encoding normalisation ────────────────────────────────────────────────────
// Applied to prompt text before rule matching so that obfuscated injection
// attempts are caught regardless of encoding layer.

function iterativeUrlDecode(text: string): string {
  let current = text;
  for (let i = 0; i < 5; i++) {
    try {
      const decoded = decodeURIComponent(current);
      if (decoded === current) break;
      current = decoded;
    } catch {
      break;
    }
  }
  return current;
}

function decodeOctalEscapes(text: string): string {
  return text.replace(/\\([0-7]{3})/g, (_, oct: string) =>
    String.fromCharCode(parseInt(oct, 8))
  );
}

const BASE32_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function tryDecodeBase32(s: string): string | null {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const c of s) {
    const idx = BASE32_CHARS.indexOf(c);
    if (idx === -1) return null;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      const code = (value >> bits) & 0xff;
      // Reject non-printable ASCII: avoids replacing legitimate tokens
      if (code < 32 || code > 126) return null;
      output += String.fromCharCode(code);
    }
  }
  return output.length >= 4 ? output : null;
}

function decodeBase32Sequences(text: string): string {
  // Base32 encoders emit uppercase A-Z and 2-7. Matching case-insensitively
  // made every 8+ letter word a candidate, and any whose decoding happened to
  // be printable was replaced: "password" became "x%+:#". Only uppercase runs
  // are candidates, short ones need padding or a 2-7 digit, and the decoding
  // must read like text before it replaces the original.
  return text.replace(/(?<![A-Za-z2-7=])[A-Z2-7]{8,}={0,6}(?![A-Za-z2-7=])/g, (match) => {
    const stripped = match.replace(/=/g, '');
    // Short runs need a Base32 signal plain uppercase words lack: padding or a 2-7 digit.
    if (stripped.length < 16 && !match.includes('=') && !/[2-7]/.test(stripped)) return match;
    const decoded = tryDecodeBase32(stripped);
    return decoded && looksLikeText(decoded) ? decoded : match;
  });
}

function looksLikeText(s: string): boolean {
  const letters = (s.match(/[A-Za-z ]/g) ?? []).length;
  return letters / s.length >= 0.8 && /[a-z]/i.test(s);
}

// Maps common homoglyph vowels (Latin extended + combining) to ASCII equivalents.
// Catches obfuscation like "1gn0re" → handled by leetspeak; this handles
// scripts that substitute visually similar Unicode vowel letters.
const VOWEL_HOMOGLYPHS: [RegExp, string][] = [
  [/[àáâãäåāăąǎȁȃȧæ]/gi, 'a'],
  [/[èéêëēĕėęěȅȇ]/gi, 'e'],
  [/[ìíîïīĭįǐȉȋ]/gi, 'i'],
  [/[òóôõöøōŏőǒȍȏ]/gi, 'o'],
  [/[ùúûüūŭůűǔȕȗ]/gi, 'u'],
];

function foldVowelHomoglyphs(text: string): string {
  let result = text;
  for (const [pattern, replacement] of VOWEL_HOMOGLYPHS) {
    result = result.replace(pattern, (m) =>
      m === m.toUpperCase() ? replacement.toUpperCase() : replacement
    );
  }
  return result;
}

/**
 * Normalises prompt text through four successive decoding passes so that
 * rules match obfuscated injection content as well as plaintext.
 *
 * Passes (order matters):
 *  1. Iterative URL decode: catches %xx and double-encoded %25xx
 *  2. Octal escape decode: catches \151\147\156\157\162\145 → "ignore"
 *  3. Base32 decode: catches base32-encoded instruction strings
 *  4. Vowel homoglyph fold: normalises visually substituted vowel characters
 *
 * Not applied to code-block prompts (full source files) to avoid mangling code.
 */
export function normalise(text: string): string {
  let t = text;
  t = iterativeUrlDecode(t);
  t = decodeOctalEscapes(t);
  t = decodeBase32Sequences(t);
  t = foldVowelHomoglyphs(t);
  return t;
}
