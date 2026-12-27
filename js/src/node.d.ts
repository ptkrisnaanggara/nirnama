import type { DetectOptions } from './index.js';

export const MIN_KEY_BYTES: number;

/** Replace identifiers with keyed HMAC-SHA256 pseudonyms. Needs a key of 16+ bytes. */
export function pseudonymize(
  text: string,
  options: DetectOptions & { key: string | Uint8Array },
): string;
