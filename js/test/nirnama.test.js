import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { inspect } from 'node:util';
import {
  DEFAULT_ENTITIES, ENTITIES, detect, mask, normalizeMobile, normalizeNpwp, npwpChecksumValid,
  parseNik, replace,
} from 'nirnama';
import { pseudonymize } from 'nirnama/node';

const spec = JSON.parse(readFileSync(new URL('../../spec/cases.json', import.meta.url), 'utf8'));

test('matches the shared cases', () => {
  for (const item of spec.cases) {
    const options = { minScore: item.min_score, entities: item.entities ?? undefined };
    const findings = detect(item.text, options);
    const actual = findings.map(({ entity, value, normalized, score, reason }) => ({
      entity, value, normalized, score, reason,
    }));
    assert.deepEqual(actual, item.findings, item.text);
    for (const f of findings) assert.equal(item.text.slice(f.start, f.end), f.value);
    assert.equal(mask(item.text, options), item.label);
    assert.equal(mask(item.text, { ...options, style: 'partial' }), item.partial);
    assert.equal(pseudonymize(item.text, { ...options, key: spec.hash_key }), item.hash);
  }
});

test('parses NIKs like the reference', () => {
  const today = new Date(`${spec.today}T12:00:00`);
  for (const { value, parsed } of spec.niks) {
    const nik = parseNik(value, { today });
    const actual = nik && {
      region_code: nik.regionCode, region_match: nik.regionMatch,
      birth_date: nik.birthDate, sex: nik.sex, serial: nik.serial,
    };
    assert.deepEqual(actual, parsed, value);
  }
});

test('normalizes numbers like the reference', () => {
  for (const { value, mobile, npwp, npwp_checksum: checksum } of spec.numbers) {
    assert.equal(normalizeMobile(value), mobile, value);
    assert.equal(normalizeNpwp(value), npwp, value);
    assert.equal(npwpChecksumValid(value), checksum, value);
  }
});

test('filters entities and leaves IP off by default', () => {
  const text = 'NIK 3171011708450001 dari 203.0.113.7';
  assert.equal(mask(text), 'NIK [NIK] dari 203.0.113.7');
  assert.equal(mask(text, { entities: ['IP'] }), 'NIK 3171011708450001 dari [IP]');
  assert.equal(mask(text, { entities: [] }), text);
  assert.deepEqual(ENTITIES.filter((entity) => !DEFAULT_ENTITIES.includes(entity)), ['IP']);
});

test('replaces findings with a custom function', () => {
  const text = '👋 HP 081234567890, email budi@contoh.id.';
  assert.equal(replace(text, (f) => `<${f.normalized}>`), '👋 HP <+6281234567890>, email <budi@contoh.id>.');
  assert.equal(replace(text, () => '$&', { entities: ['PHONE'] }), '👋 HP $&, email budi@contoh.id.');
});

test('pseudonyms ignore notation and depend on the key', () => {
  const key = spec.hash_key;
  const one = pseudonymize('HP 0812-3456-7890', { key });
  assert.equal(one, pseudonymize('HP +6281234567890', { key }));
  assert.equal(one, pseudonymize('HP 0812-3456-7890', { key: Buffer.from(key) }));
  assert.notEqual(one, pseudonymize('HP 0812-3456-7890', { key: `${key}2` }));
});

test('logging a finding does not leak the value', () => {
  const [finding] = detect('NIK 3171011708450001');
  assert.equal(finding.value, '3171011708450001');
  assert.ok(!inspect(finding).includes('3171') && !JSON.stringify(finding).includes('3171'));
});

test('rejects bad options', () => {
  assert.throws(() => detect('x', { minScore: 2 }), RangeError);
  assert.throws(() => detect('x', { entities: ['KTP'] }), RangeError);
  assert.throws(() => detect(null), TypeError);
  assert.throws(() => detect('x', { minScore: NaN }), RangeError);
  assert.throws(() => mask('x', { style: 'rot13' }), RangeError);
  assert.throws(() => mask('x', { style: 'hash' }), /nirnama\/node/);
  assert.throws(() => pseudonymize('x', { key: 'pendek' }), RangeError);
  assert.throws(() => pseudonymize('x'), RangeError);
});

test('stays fast on hostile input', () => {
  for (const unit of ['8 1', '0812 ', '3171 ', '1', '+62', '01.312.', 'NIK ', 'a.', 'a@', 'a@b.', '1-']) {
    const started = performance.now();
    detect(unit.repeat(Math.floor(60_000 / unit.length)));
    assert.ok(performance.now() - started < 5000, unit);
  }
});
