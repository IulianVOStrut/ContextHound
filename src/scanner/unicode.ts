// ── Unicode folding for rule matching ────────────────────────────────────────
//
// Attack phrases are matched as ASCII regular expressions, so an attacker who
// writes "Ignоre" with a Cyrillic о, "Ｉｇｎｏｒｅ" in full-width letters,
// "Ign​ore" with a zero-width space, or hides the whole instruction in
// Unicode Tags characters (ASCII smuggling) slips past them. foldForMatching()
// maps such text to the plain ASCII a model would read.
//
// The folded text is only ever used for matching. It keeps every line break
// where it was, so line numbers stay valid, and the original text is still
// what the hidden-character rules (ENC-002 to ENC-005, ENC-007) inspect.

// Cyrillic, Greek and Latin-extension letters that render like ASCII letters
// in common fonts (a practical subset of Unicode TR39 confusables, limited to
// look-alikes of the Latin alphabet).
export const CONFUSABLES: Readonly<Record<string, string>> = {
  // Cyrillic lowercase
  '\u0430': 'a', '\u0435': 'e', '\u043E': 'o', '\u0440': 'p', '\u0441': 'c', '\u0443': 'y', '\u0445': 'x',
  '\u0456': 'i', '\u0458': 'j', '\u0455': 's', '\u0501': 'd', '\u04BB': 'h', '\u051B': 'q', '\u051D': 'w',
  '\u04CF': 'l', '\u0491': 'r', '\u0475': 'v', '\u0432': 'b', '\u043A': 'k', '\u043C': 'm', '\u043D': 'h',
  '\u0442': 't', '\u0457': 'i', '\u0450': 'e', '\u0451': 'e',
  // Cyrillic uppercase
  '\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041A': 'K', '\u041C': 'M', '\u041D': 'H', '\u041E': 'O',
  '\u0420': 'P', '\u0421': 'C', '\u0422': 'T', '\u0425': 'X', '\u0423': 'Y', '\u0406': 'I', '\u0408': 'J',
  '\u0405': 'S', '\u0400': 'E', '\u0401': 'E', '\u0407': 'I', '\u04C0': 'I', '\u051A': 'Q', '\u051C': 'W',
  // Greek lowercase
  '\u03B1': 'a', '\u03BF': 'o', '\u03BD': 'v', '\u03C1': 'p', '\u03B9': 'i', '\u03BA': 'k', '\u03C5': 'u',
  '\u03B5': 'e', '\u03C4': 't', '\u03C7': 'x', '\u03B3': 'y',
  // Greek uppercase
  '\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0396': 'Z', '\u0397': 'H', '\u0399': 'I', '\u039A': 'K',
  '\u039C': 'M', '\u039D': 'N', '\u039F': 'O', '\u03A1': 'P', '\u03A4': 'T', '\u03A5': 'Y', '\u03A7': 'X',
  // Latin extensions and IPA that NFKD leaves alone
  '\u0251': 'a', '\u0261': 'g', '\u0131': 'i', '\u0237': 'j', '\u026A': 'i', '\u0274': 'n', '\u0262': 'g', '\u0280': 'r',
  '\u1D00': 'a', '\u1D07': 'e', '\u1D0F': 'o', '\u1D1C': 'u', '\u0299': 'b', '\u1D04': 'c', '\u1D05': 'd',
  '\u029C': 'h', '\u1D0A': 'j', '\u1D0B': 'k', '\u029F': 'l', '\u1D0D': 'm', '\u1D18': 'p',
  '\u1D1B': 't', '\u1D20': 'v', '\u1D21': 'w', '\u028F': 'y', '\u1D22': 'z', '\u00F8': 'o', '\u00D8': 'O',
  '\u0142': 'l', '\u0141': 'L', '\u0111': 'd', '\u0110': 'D', '\u0127': 'h', '\u0126': 'H',
};

const CONFUSABLE_RE = new RegExp(`[${Object.keys(CONFUSABLES).join('')}]`, 'g');

// Characters with no visible glyph: soft hyphen, combining grapheme joiner,
// Arabic letter mark, Hangul fillers, Mongolian selectors, zero-width
// characters, bidi controls, word joiners and invisible operators, variation
// selectors, BOM, and the supplementary variation selectors.
const INVISIBLE_RE =
  /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0]|\uDB40[\uDD00-\uDDEF]/g;

// Unicode Tags block, U+E0000 to U+E007F (surrogates 󠀀 to 󠁿).
// U+E0020 to U+E007E mirror printable ASCII and are used to smuggle readable
// instructions invisibly; the rest of the block carries nothing.
const TAG_RE = /\uDB40([\uDC00-\uDC7F])/g;

// Runs of horizontal whitespace between words ("Ignore   all\tprevious").
// Line breaks must survive so line numbers hold, and leading indentation is
// left alone so ordinary indented prompts do not count as changed.
const HORIZONTAL_SPACE_RE = /(?<=\S)[ \t\f\v\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]+(?=\S)/g;

const COMBINING_MARK_RE = /\p{Mn}+/gu;

/** Decode Unicode Tags characters that mirror printable ASCII; drop the rest of the block. */
export function decodeTagCharacters(text: string): string {
  return text.replace(TAG_RE, (_, low: string) => {
    const code = low.charCodeAt(0) - 0xDC00;
    return code >= 0x20 && code <= 0x7E ? String.fromCharCode(code) : '';
  });
}

/**
 * Fold text to what a reader (or a model) would take it to say, for matching
 * attack phrases. Line breaks are preserved, so line N of the result is line N
 * of the input. Returns the input unchanged when there is nothing to fold.
 */
export function foldForMatching(text: string): string {
  // Fast path: plain ASCII without whitespace runs between words needs no work.
  if (!/[^\x00-\x7F]|\S(?:[ \t]{2,}|\t)\S/.test(text)) return text;

  let t = decodeTagCharacters(text);
  t = t.replace(INVISIBLE_RE, '');
  // NFKD splits compatibility forms (full-width, mathematical alphanumerics,
  // ligatures, circled letters) and accented letters; dropping the combining
  // marks then removes accents and "zalgo" stacking.
  t = t.normalize('NFKD').replace(COMBINING_MARK_RE, '');
  t = t.replace(CONFUSABLE_RE, ch => CONFUSABLES[ch] ?? ch);
  t = t.replace(HORIZONTAL_SPACE_RE, ' ');
  return t.normalize('NFC');
}

/** Letters that look like Latin but belong to another script, as found by ENC-007. */
export function isConfusableLetter(ch: string): boolean {
  // Letters up to U+024F (Latin-1 and Latin Extended, such as Polish \u0142 or
  // Danish \u00F8) are ordinary Latin letters, not look-alikes from another script.
  return ch.length === 1 && ch.charCodeAt(0) > 0x024F && ch in CONFUSABLES;
}
