import { createHmac } from 'node:crypto';
import { replace } from './index.js';

export const MIN_KEY_BYTES = 16;

export function pseudonymize(text, { key, ...options } = {}) {
  // The space of possible NIKs is small enough to brute-force an unkeyed hash.
  if (key == null || Buffer.byteLength(key) < MIN_KEY_BYTES) {
    throw new RangeError(`pseudonymize needs a secret key of at least ${MIN_KEY_BYTES} bytes`);
  }
  const hash = (f) =>
    createHmac('sha256', key).update(`${f.entity}:${f.normalized}`).digest('hex').slice(0, 16);
  return replace(text, (f) => `[${f.entity}:${hash(f)}]`, options);
}
