import { LABELS, REGIONS } from './rules.js';

export const DEFAULT_MIN_SCORE = 0.5;
export const ENTITIES = Object.freeze(['NIK', 'NPWP', 'NITKU', 'PHONE']);

const CONTEXT_CHARS = 48;
const SUBDISTRICTS = new Set();
const DISTRICTS = new Set();
const PROVINCES = new Set();
for (const packed of REGIONS.split(' ')) {
  const district = packed.slice(0, 4);
  DISTRICTS.add(district);
  PROVINCES.add(district.slice(0, 2));
  for (let i = 4; i < packed.length; i += 2) SUBDISTRICTS.add(district + packed.slice(i, i + 2));
}

const digits = (value) => value.replace(/[^0-9]/g, '');

export function parseNik(value, { today = new Date() } = {}) {
  const number = digits(value);
  if (number.length !== 16 || number.endsWith('0000')) return null;
  let day = Number(number.slice(6, 8));
  const sex = day > 40 ? 'female' : 'male';
  if (day > 40) day -= 40;
  const birthDate = findBirthDate(day, number.slice(8, 10), number.slice(10, 12), today);
  if (!birthDate) return null;

  const regionCode = number.slice(0, 6);
  let regionMatch = 'unknown';
  if (SUBDISTRICTS.has(regionCode)) regionMatch = 'subdistrict';
  else if (DISTRICTS.has(regionCode.slice(0, 4))) regionMatch = 'district';
  else if (PROVINCES.has(regionCode.slice(0, 2))) regionMatch = 'province';
  return { regionCode, regionMatch, birthDate, sex, serial: number.slice(12) };
}

function findBirthDate(day, month, year, today) {
  const pad = (n) => String(n).padStart(2, '0');
  const limit = `${today.getFullYear()}-${pad(today.getMonth() + 1)}-${pad(today.getDate())}`;
  for (const century of ['20', '19']) {
    const iso = `${century}${year}-${month}-${pad(day)}`;
    const time = Date.parse(`${iso}T00:00:00Z`);
    // The round trip rejects dates such as 30 February.
    if (!Number.isNaN(time) && new Date(time).toISOString().startsWith(iso) && iso <= limit) {
      return iso;
    }
  }
  return null;
}

function luhnValid(number) {
  let total = 0;
  for (let i = 0; i < number.length; i++) {
    let digit = Number(number[number.length - 1 - i]);
    if (i % 2) digit = digit > 4 ? digit * 2 - 9 : digit * 2;
    total += digit;
  }
  return total % 10 === 0;
}

export function npwpChecksumValid(value) {
  let number = digits(value);
  if (number.length === 16 && number[0] === '0') number = number.slice(1);
  const body = number.slice(0, 9);
  return number.length === 15 && body !== '000000000' && luhnValid(body);
}

export function normalizeNpwp(value) {
  const number = digits(value);
  if (number.length === 15) return `0${number}`;
  return number.length === 16 ? number : null;
}

export function normalizeMobile(value) {
  const number = digits(value).replace(/^62/, '').replace(/^0/, '');
  return /^8[1-35-9][0-9]{7,10}$/.test(number) ? `+62${number}` : null;
}

const SEP = '[ .\\-\\u00a0\\u2010-\\u2013]';
const START = '(?<![0-9])(?<![0-9][.,])';
const END = '(?![0-9])(?![.,][0-9])';
const PLAIN = new RegExp(`${START}(?:[0-9]{22}|[0-9]{16}|[0-9]{15})${END}`, 'g');
const GROUPED_16 = new RegExp(
  `${START}(?:[0-9]{4}(${SEP})[0-9]{4}\\1[0-9]{4}\\1[0-9]{4}` +
    `|[0-9]{6}(${SEP})[0-9]{6}\\2[0-9]{4}` +
    `|[0-9]{2}(${SEP})[0-9]{2}\\3[0-9]{2}\\3[0-9]{6}\\3[0-9]{4})${END}`,
  'g',
);
const FORMATTED_NPWP = new RegExp(
  `${START}0?[0-9]{2}[. ][0-9]{3}[. ][0-9]{3}[. ][0-9]` +
    `[\\-. \\u2010-\\u2013][0-9]{3}[. ][0-9]{3}${END}`,
  'g',
);
const PHONE = new RegExp(
  `(?<![0-9])(?<![0-9][.,\\-])(?:\\(?\\+?62\\)?${SEP}?(?:\\(0\\)|0)?|0)?${SEP}?` +
    `8[1-35-9](?:${SEP}?[0-9]){7,10}(?![0-9])(?![.,\\-][0-9])`,
  'g',
);
const LEADING_SEP = new RegExp(`^${SEP}+`);

const label = (words) => new RegExp(`(?<![A-Za-z])(?:${words})(?![A-Za-z])`, 'gi');
const POSITIVE = ENTITIES.map((entity) => [entity, label(LABELS[entity])]);
const NEGATIVE = label(LABELS.negative);
const LONG_NUMBER = /[0-9](?:[ .-]?[0-9]){7,}/g;
const TRAILING_LABEL = /[ \t\r\n]{0,2}[([][ \t\r\n]?/y;
const NO_CONTEXT = Object.freeze({ label: null, negative: false });

function contextOf(text, start, end) {
  // Count code points, so that emoji do not shrink the window.
  let before = [...text.slice(Math.max(0, start - 2 * CONTEXT_CHARS), start)]
    .slice(-CONTEXT_CHARS)
    .join('');
  // A label belongs to the first number that follows it.
  let cut = 0;
  for (const match of before.matchAll(LONG_NUMBER)) cut = match.index + match[0].length;
  before = before.slice(cut);

  let bestEnd = -1;
  let best = NO_CONTEXT;
  const consider = (pattern, context) => {
    for (const match of before.matchAll(pattern)) {
      const matchEnd = match.index + match[0].length;
      if (matchEnd > bestEnd) [bestEnd, best] = [matchEnd, context];
    }
  };
  for (const [entity, pattern] of POSITIVE) consider(pattern, { label: entity, negative: false });
  consider(NEGATIVE, { label: null, negative: true });
  if (bestEnd >= 0) return best;

  TRAILING_LABEL.lastIndex = end;
  const opening = TRAILING_LABEL.exec(text);
  if (opening) {
    const from = end + opening[0].length;
    const after = [...text.slice(from, from + 2 * CONTEXT_CHARS)].slice(0, CONTEXT_CHARS).join('');
    const startsWith = (pattern) => after.matchAll(pattern).next().value?.index === 0;
    for (const [entity, pattern] of POSITIVE) {
      if (startsWith(pattern)) return { label: entity, negative: false };
    }
    if (startsWith(NEGATIVE)) return { label: null, negative: true };
  }
  return best;
}

const isIdLabel = (name) => name === 'NIK' || name === 'NPWP' || name === 'NITKU';
const REGION_SCORE = { subdistrict: 0.75, district: 0.65, province: 0.4, unknown: 0.1 };
const LABELLED = ', label nearby';
const CONTRADICTED = ', label suggests another number';

function scoreNik(number, context) {
  const nik = parseNik(number);
  if (!nik) {
    if (context.label !== 'NIK') return null;
    return ['NIK', 0.55, 'label NIK/KTP, but the structure is unusual'];
  }
  const score = REGION_SCORE[nik.regionMatch];
  const reason = `valid birth date, region match: ${nik.regionMatch}`;
  if (isIdLabel(context.label)) {
    return ['NIK', Math.max(0.7, Math.min(0.98, score + 0.22)), reason + LABELLED];
  }
  if (context.negative) return ['NIK', Math.max(0.05, score - 0.4), reason + CONTRADICTED];
  return ['NIK', score, reason];
}

function scoreNpwp(number, formatted, context) {
  if (number.length === 16 && number[0] !== '0') {
    return context.label === 'NPWP' ? ['NPWP', 0.6, '16 digits with an NPWP label'] : null;
  }
  const checksum = npwpChecksumValid(number);
  const note = checksum ? 'check digit matches' : 'check digit does not match';
  let score = checksum ? 0.35 : 0.1;
  let reason = `${number.length} digits, ${note}`;
  if (formatted) {
    score = checksum ? 0.85 : 0.45;
    reason = `NPWP punctuation, ${note}`;
  }
  if (isIdLabel(context.label)) return ['NPWP', checksum ? 0.95 : 0.7, reason + LABELLED];
  if (context.negative) return ['NPWP', Math.max(0.05, score - 0.3), reason + CONTRADICTED];
  return ['NPWP', score, reason];
}

function scoreNitku(number, context) {
  if (context.label === 'NITKU' || context.label === 'NPWP') {
    return ['NITKU', 0.95, '22 digits, label nearby'];
  }
  const base = number.slice(0, 16);
  const match = parseNik(base)?.regionMatch;
  let score;
  let reason;
  if (match === 'subdistrict' || match === 'district') {
    [score, reason] = [0.7, '22 digits starting with a plausible NIK'];
  } else if (base[0] === '0' && npwpChecksumValid(base)) {
    [score, reason] = [0.55, '22 digits starting with a plausible NPWP'];
  } else {
    return null;
  }
  return context.negative
    ? ['NITKU', score - 0.4, reason + CONTRADICTED]
    : ['NITKU', score, reason];
}

function scorePhone(value, context) {
  if (!normalizeMobile(value)) return null;
  const number = digits(value);
  let score = 0.2;
  let reason = 'mobile number without prefix';
  if (value.includes('+62')) [score, reason] = [0.9, '+62 mobile prefix'];
  else if (number.startsWith('62')) [score, reason] = [0.65, '62 mobile prefix'];
  else if (number.startsWith('0')) [score, reason] = [0.7, '08 mobile prefix'];
  if (context.label === 'PHONE') {
    return ['PHONE', Math.max(0.65, Math.min(0.97, score + 0.25)), reason + LABELLED];
  }
  if (context.negative || isIdLabel(context.label)) {
    return ['PHONE', Math.max(0.05, score - 0.35), reason + CONTRADICTED];
  }
  return ['PHONE', score, reason];
}

const letterAt = (text, index) =>
  index < text.length && /^\p{L}/u.test(String.fromCodePoint(text.codePointAt(index)));

function letterBefore(text, index) {
  if (index === 0) return false;
  const pair = index > 1 && /[\udc00-\udfff]/.test(text[index - 1]);
  return letterAt(text, pair ? index - 2 : index - 1);
}

function normalize(entity, value) {
  if (entity === 'PHONE') return normalizeMobile(value) ?? digits(value);
  if (entity === 'NPWP') return normalizeNpwp(value) ?? digits(value);
  return digits(value);
}

function finding(entity, start, end, score, reason, value) {
  const result = { entity, start, end, score: Math.round(score * 100) / 100, reason };
  // Not enumerable, so console.log and JSON.stringify do not leak the identifier.
  Object.defineProperty(result, 'value', { value });
  Object.defineProperty(result, 'normalized', { value: normalize(entity, value) });
  return result;
}

function candidates(text) {
  const found = [];
  for (const pattern of [PLAIN, GROUPED_16, FORMATTED_NPWP, PHONE]) {
    for (const match of text.matchAll(pattern)) {
      const end = match.index + match[0].length;
      const start = match.index + (LEADING_SEP.exec(match[0])?.[0].length ?? 0);
      const formatted = pattern === FORMATTED_NPWP;
      if (!formatted && letterAt(text, end)) continue; // part of a longer alphanumeric code
      const context = contextOf(text, start, end);
      if (context === NO_CONTEXT && letterBefore(text, start)) continue;
      const value = text.slice(start, end);
      const number = digits(value);
      let results;
      if (pattern === PHONE) results = [scorePhone(value, context)];
      else if (number.length === 22) results = [scoreNitku(number, context)];
      else if (number.length === 16 && !formatted) {
        results = [scoreNik(number, context), scoreNpwp(number, false, context)];
      } else results = [scoreNpwp(number, formatted, context)];
      for (const result of results) {
        if (result) found.push(finding(result[0], start, end, result[1], result[2], value));
      }
    }
  }
  return found;
}

export function detect(text, { entities = ENTITIES, minScore = DEFAULT_MIN_SCORE } = {}) {
  if (typeof text !== 'string') throw new TypeError('text must be a string');
  if (!(minScore >= 0 && minScore <= 1)) throw new RangeError('minScore must be between 0 and 1');
  const wanted = new Set(entities);
  for (const entity of wanted) {
    if (!ENTITIES.includes(entity)) throw new RangeError(`unknown entity: ${entity}`);
  }

  const ranked = candidates(text)
    .filter((f) => f.score >= minScore)
    .sort((a, b) => b.score - a.score || b.end - b.start - (a.end - a.start) || a.start - b.start);
  const chosen = []; // kept sorted by start, so only neighbours can overlap
  for (const item of ranked) {
    let low = 0;
    let high = chosen.length;
    while (low < high) {
      const middle = (low + high) >> 1;
      if (chosen[middle].start < item.start) low = middle + 1;
      else high = middle;
    }
    if (low > 0 && chosen[low - 1].end > item.start) continue;
    if (low < chosen.length && chosen[low].start < item.end) continue;
    chosen.splice(low, 0, item);
  }
  return chosen.filter((f) => wanted.has(f.entity));
}

export function replace(text, replacer, options) {
  let output = '';
  let position = 0;
  for (const item of detect(text, options)) {
    output += text.slice(position, item.start) + replacer(item);
    position = item.end;
  }
  return output + text.slice(position);
}

function partial(value) {
  let hidden = digits(value).length - 4;
  return value.replace(/[0-9]/g, (digit) => (hidden-- > 0 ? '*' : digit));
}

export function mask(text, { style = 'label', ...options } = {}) {
  if (style === 'label') return replace(text, (f) => `[${f.entity}]`, options);
  if (style === 'partial') return replace(text, (f) => partial(f.value), options);
  if (style === 'hash') throw new RangeError("for keyed hashes, use pseudonymize from 'nirnama/node'");
  throw new RangeError(`unknown style: ${style}`);
}
