// Master-password strength. Deliberately conservative: it estimates what an offline
// attacker with a copy of the vault would have to guess, not what "looks" complex.
// Repeats, keyboard runs, sequences and common words count for almost nothing.

import { t } from './i18n.js';

const COMMON = [
  'password', 'passw0rd', 'p@ssword', 'p@ssw0rd', 'qwerty', 'azerty', 'asdf', 'zxcv', 'admin', 'administrator',
  'welcome', 'letmein', 'iloveyou', 'monkey', 'dragon', 'master', 'login', 'football', 'baseball', 'soccer',
  'sunshine', 'princess', 'shadow', 'superman', 'batman', 'hello', 'freedom', 'whatever', 'trustno1', 'secret',
  'changeme', 'default', 'computer', 'internet', 'samsung', 'iphone', 'google', 'facebook', 'instagram', 'khaznati',
  'love', 'test', 'user', 'pass', 'abc', 'qwe', 'asd', 'zxc',
  // Arabic
  'كلمةالمرور', 'كلمةمرور', 'كلمةسر', 'كلمه', 'كلمة', 'مرور', 'السر', 'سري', 'مرحبا', 'السلام', 'اهلا', 'أهلا',
  'احبك', 'أحبك', 'حبيبي', 'حبيبتي', 'الله', 'محمد', 'السعودية', 'الرياض', 'جدة', 'مكة', 'المدينة',
  'بسمالله', 'الحمدلله', 'ماشاءالله', 'سبحانالله', 'خزنتي', 'عليكم', 'ورحمة', 'وبركاته', 'رمضان',
  // seasons and months: the usual "Summer2025!"
  'summer', 'winter', 'spring', 'autumn', 'january', 'february', 'march', 'april', 'june', 'july',
  'august', 'september', 'october', 'november', 'december',
  // global common weak words (ES, FR, DE, RU, TR, PT, ZH pinyin)
  'contraseña', 'contrasena', 'motdepasse', 'passwort', 'geheim', 'пароль', 'привет', 'любовь',
  'parola', 'sifre', 'şifre', 'senha', 'woaini', 'nihao',
];
const ROWS = [
  '`1234567890-=', '~!@#$%^&*()_+', 'qwertyuiop[]', 'asdfghjkl;\'', 'zxcvbnm,./', 'abcdefghijklmnopqrstuvwxyz', '01234567890',
  // AZERTY & QWERTZ
  'azertyuiop', 'qsdfghjklm', 'wxcvbn', 'qwertzuiop', 'yxcvbnm',
  // Russian ЙЦУКЕН and Cyrillic alphabet
  'йцукенгшщзхъ', 'фывапролджэ', 'ячсмитьбю', 'абвгдеёжзийклмнопрстуфхцчшщъыьэюя',
  // Arabic keyboard rows and alphabet order, plus Arabic-Indic digits
  'ذ١٢٣٤٥٦٧٨٩٠', 'ضصثقفغعهخحجد', 'شسيبلاتنمكط', 'ئءؤرلاىةوزظ', 'ابتثجحخدذرزسشصضطظعغفقكلمنهوي', '٠١٢٣٤٥٦٧٨٩',
];

// The keyboard as a grid (English, Arabic, and Russian, same physical keys), so that walks down
// columns and diagonals ("1qaz2wsx", "1q2w3e4r") count as patterns too, not only along a row.
// x is the key's horizontal position: each row starts a bit further right than the one above.
const GRID = {
  L: ['`1234567890-=', 'qwertyuiop[]\\', "asdfghjkl;'", 'zxcvbnm,./'],
  A: ['ذ1234567890-=', 'ضصثقفغعهخحجد', 'شسيبلاتنمكط', ['ئ', 'ء', 'ؤ', 'ر', '', 'ى', 'ة', 'و', 'ز', 'ظ']], // '' = the lam-alef key
  R: ['ё1234567890-=', 'йцукенгшщзхъ\\', 'фывапролджэ', 'ячсмитьбю.'],
};
const ROW_X = [0, 1.5, 1.75, 2.25];
const KEYPOS = new Map(); // char -> [[layout, row, x], ...]
for (const [lay, rows] of Object.entries(GRID)) {
  rows.forEach((row, r) => [...row].forEach((ch, i) => {
    if (!ch) return;
    const layout = /\d/.test(ch) ? 'D' : lay; // the digit row is shared by both layouts
    if (!KEYPOS.has(ch)) KEYPOS.set(ch, []);
    KEYPOS.get(ch).push([layout, r, i + ROW_X[r]]);
  }));
}
// what a key types with Shift, and Arabic-Indic digits, read back as the key itself
const UNSHIFT = Object.fromEntries([...'~!@#$%^&*()_+{}|:"<>?٠١٢٣٤٥٦٧٨٩'].map((c, i) => [c, "`1234567890-=[]\\;',./0123456789"[i]]));
const unshift = (c) => UNSHIFT[c] || c;
function neighbours(a, b) {
  const pa = KEYPOS.get(unshift(a)), pb = KEYPOS.get(unshift(b));
  if (!pa || !pb) return false;
  return pa.some(([la, ra, xa]) => pb.some(([lb, rb, xb]) =>
    (la === lb || la === 'D' || lb === 'D') &&
    ((ra === rb && Math.abs(xa - xb) === 1) || (Math.abs(ra - rb) === 1 && Math.abs(xa - xb) <= 1))));
}

// collapse runs of 3+ characters that repeat, follow a sequence, or walk across the keyboard
// (along a row, down a column or diagonally) into one character
function collapse(s) {
  const out = [];
  let i = 0;
  while (i < s.length) {
    let j = i + 1;
    const step = (a, b) => {
      if (a === b || unshift(a) === unshift(b)) return true;
      if (neighbours(a, b)) return true;
      return ROWS.some((r) => { const x = r.indexOf(a); return x >= 0 && (r[x + 1] === b || r[x - 1] === b); });
    };
    while (j < s.length && step(s[j - 1], s[j])) j++;
    out.push(s[i]);
    i = j - i >= 3 ? j : i + 1;
  }
  return out.join('');
}

// A word an attacker would try from a dictionary costs him about 17 bits (~130k words), whatever
// its length: "Summer" is not 6 random letters. Long letter runs get a little extra on top,
// since a random string of letters is not a word.
const WORD_BITS = 17;
const letterBits = (run, alpha) => {
  const L = [...run].length;
  const raw = L * Math.log2(alpha);
  return L >= 3 ? Math.min(raw, WORD_BITS + 2 * Math.max(0, L - 6)) : raw;
};
const SEPARATORS = new Set([' ', '-', '_', '.', ',', '+']);
const SORTED_COMMON = [...COMMON].sort((a, b) => b.length - a.length);
// symbols and digits people use for letters; '1' is read as both i and l
const LEET_BASE = { '@': 'a', '4': 'a', '$': 's', '5': 's', '0': 'o', '3': 'e', '7': 't', '+': 't', '!': 'i', '8': 'b', '9': 'g' };
const LEET = [{ ...LEET_BASE, '1': 'i', '|': 'i' }, { ...LEET_BASE, '1': 'l', '|': 'l' }];
const MARK = '\u0000';

export function assessMaster(pw) {
  pw = String(pw ?? '').normalize('NFC');
  const reasons = [];
  if (pw.length < 12) reasons.push(t('pwMinLen'));
  if (!pw.trim()) return { ok: false, bits: 0, label: t('strengthWeak'), reasons: [t('pwEmpty')] };
  if (new Set(pw).size < 6) reasons.push(t('pwRepeats'));

  // 1. common words and years, found anywhere, cost almost nothing. Also in their "leet" spelling
  //    (P@$$w0rd, S3cr3t): the same words are searched in copies with symbols read back as letters
  let low = pw.toLowerCase();
  let s = low.length === pw.length ? pw : low; // keeps capitals where lower-casing kept the length
  let leet = LEET.map((m) => [...low].map((c) => m[c] || c).join(''));
  let bits = 0;
  const cut = (i, len, cost) => {
    const put = (x) => x.slice(0, i) + MARK + x.slice(i + len);
    low = put(low); s = put(s); leet = leet.map(put);
    bits += cost;
  };
  for (const w of SORTED_COMMON) {
    for (const v of [() => low, ...leet.map((_, k) => () => leet[k])]) {
      for (let i = v().indexOf(w); i >= 0; i = v().indexOf(w)) cut(i, w.length, 8);
    }
  }
  for (let m = /(19|20)\d\d/.exec(low); m; m = /(19|20)\d\d/.exec(low)) cut(m.index, 4, 5);

  // 2. the rest, piece by piece: letter runs (split where the case changes, like "SummerTime"),
  //    digit runs and symbol runs; repeats, sequences and keyboard rows collapse to one character
  //    A piece seen before ("orange orange orange orange") and a repeated pattern inside a piece
  //    ("!@!@!@", "abcabc") add almost nothing.
  const seen = new Set();
  for (const part of s.split(MARK)) {
    const tokens = part.match(/\p{Nd}+|[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\p{L}+|[^\p{L}\p{Nd}]+/gu) || [];
    for (const tok of tokens) {
      const c = collapse(tok.toLowerCase().replace(/(.{2,4}?)\1+/gu, '$1'));
      if (!(tok.length === 1 && SEPARATORS.has(tok))) {
        if (seen.has(c)) { bits += 2; continue; }
        seen.add(c);
      }
      if (/^\p{Nd}+$/u.test(tok)) bits += [...c].length * Math.log2(10);
      else if (/^\p{L}+$/u.test(tok)) {
        bits += letterBits(c, /^[a-z]+$/.test(c) ? 26 : 30);
        if (tok !== tok.toLowerCase()) bits += 1; // "Summer" or "KSA": capitals add next to nothing
      } else bits += tok.length === 1 && SEPARATORS.has(tok) ? 2 : [...c].length * 5;
    }
  }
  // 3. the whole thing at once: a walk that hops between digits and letters ("1q2w3e4r") or a
  //    doubled alphabet ("AaBbCc") is only seen before splitting into pieces
  const whole = collapse(pw.toLowerCase().replace(/\s+/g, ' '));
  bits = Math.min(bits, [...whole].length * 5);
  bits = Math.round(bits);

  if (bits < 60) reasons.push(t('pwEasy'));
  const label = bits < 60 ? t('strengthWeak') : bits < 80 ? t('strengthMedium') : t('strengthStrong');
  return { ok: reasons.length === 0, bits, label, reasons };
}

// A random passphrase from crypto.generatePassphrase() that this estimator also accepts (a few
// unlucky draws, like a word of three equal syllables, are drawn again).
export function suggestPassphrase(generate) {
  for (let i = 0; i < 50; i++) {
    const p = generate();
    if (assessMaster(p).ok) return p;
  }
  throw new Error(t('errGenPhrase'));
}
