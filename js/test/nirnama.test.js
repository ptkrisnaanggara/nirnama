import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { inspect } from 'node:util';
import { detect, mask, parseNik } from 'nirnama';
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

test('logging a finding does not leak the value', () => {
  const [finding] = detect('NIK 3171011708450001');
  assert.equal(finding.value, '3171011708450001');
  assert.ok(!inspect(finding).includes('3171') && !JSON.stringify(finding).includes('3171'));
});

test('rejects bad options', () => {
  assert.throws(() => detect('x', { minScore: 2 }), RangeError);
  assert.throws(() => detect('x', { entities: ['KTP'] }), RangeError);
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
