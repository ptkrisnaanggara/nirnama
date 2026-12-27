export type Entity =
  | 'NIK'
  | 'KK'
  | 'NPWP'
  | 'NITKU'
  | 'NIP'
  | 'NISN'
  | 'BPJS'
  | 'PASSPORT'
  | 'PHONE'
  | 'EMAIL'
  | 'CARD'
  | 'BANK_ACCOUNT'
  | 'IP';

export interface Finding {
  readonly entity: Entity;
  /** Start offset in UTF-16 code units, as used by `String.prototype.slice`. */
  readonly start: number;
  readonly end: number;
  /** Heuristic confidence from 0 to 1. It is not a calibrated probability. */
  readonly score: number;
  readonly reason: string;
  /** The identifier itself. Not enumerable, so logging a finding does not leak it. */
  readonly value: string;
  /** Canonical form, equal for the same identifier in different notations. */
  readonly normalized: string;
}

export interface DetectOptions {
  /** Default: all entities except `IP`. */
  entities?: Iterable<Entity>;
  /** Default 0.5. Lower it to about 0.3 when a miss costs more than a false alarm. */
  minScore?: number;
}

export interface MaskOptions extends DetectOptions {
  /** `label` gives `[NIK]`; `partial` keeps the last four characters. Default `label`. */
  style?: 'label' | 'partial';
}

export interface Nik {
  regionCode: string;
  regionMatch: 'subdistrict' | 'district' | 'province' | 'unknown';
  /** ISO date. The century is a guess: a NIK stores only two year digits. */
  birthDate: string;
  sex: 'male' | 'female';
  serial: string;
}

export const DEFAULT_MIN_SCORE: number;
export const ENTITIES: readonly Entity[];
export const DEFAULT_ENTITIES: readonly Entity[];

export function detect(text: string, options?: DetectOptions): Finding[];
export function mask(text: string, options?: MaskOptions): string;
/** Replace every finding with the return value of `replacer`. */
export function replace(
  text: string,
  replacer: (finding: Finding) => string,
  options?: DetectOptions,
): string;
/** Returns null if the structure is impossible. Does not prove that a NIK was issued. */
export function parseNik(value: string, options?: { today?: Date }): Nik | null;
export function npwpChecksumValid(value: string): boolean;
export function normalizeNpwp(value: string): string | null;
export function normalizeMobile(value: string): string | null;
