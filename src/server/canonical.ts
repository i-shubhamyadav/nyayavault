/**
 * RFC 8785 (JCS) canonical JSON serialization & SHA-256 helpers.
 * Deterministic across runtimes so offline verification (verify.mjs)
 * never fails due to key ordering, whitespace, or numeric normalization.
 */
import crypto from 'node:crypto';

export type CanonicalValue =
  | string
  | number
  | boolean
  | null
  | Date
  | CanonicalValue[]
  | { [key: string]: CanonicalValue | undefined };

function serializeNumber(n: number): string {
  if (!Number.isFinite(n)) {
    throw new TypeError(`RFC8785_NON_FINITE_NUMBER: ${String(n)}`);
  }
  if (Object.is(n, -0) || n === 0) {
    return '0';
  }
  return JSON.stringify(n);
}

/**
 * Compares strings strictly by UTF-16 code units as required by RFC 8785 Section 3.2.3.
 */
export function compareUtf16CodeUnits(a: string, b: string): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const ca = a.charCodeAt(i);
    const cb = b.charCodeAt(i);
    if (ca !== cb) return ca - cb;
  }
  return a.length - b.length;
}

export function canonicalize(value: unknown): string {
  if (value === null) {
    return 'null';
  }
  if (typeof value === 'boolean') {
    return value ? 'true' : 'false';
  }
  if (typeof value === 'number') {
    return serializeNumber(value);
  }
  if (typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (value instanceof Date) {
    const ms = value.getTime();
    if (!Number.isFinite(ms)) {
      throw new TypeError('RFC8785_INVALID_DATE');
    }
    return JSON.stringify(value.toISOString());
  }
  if (Array.isArray(value)) {
    const items: string[] = [];
    for (let i = 0; i < value.length; i++) {
      const el = value[i];
      if (el === undefined) {
        throw new TypeError(`RFC8785_UNDEFINED_ARRAY_ELEMENT at index ${i}`);
      }
      items.push(canonicalize(el));
    }
    return '[' + items.join(',') + ']';
  }
  if (typeof value === 'object') {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw new TypeError('RFC8785_UNSUPPORTED_OBJECT_TYPE');
    }
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort(compareUtf16CodeUnits);
    const pairs: string[] = [];
    for (const key of keys) {
      const propVal = record[key];
      if (propVal === undefined) {
        continue;
      }
      pairs.push(JSON.stringify(key) + ':' + canonicalize(propVal));
    }
    return '{' + pairs.join(',') + '}';
  }
  throw new TypeError(`RFC8785_UNSUPPORTED_TYPE: ${typeof value}`);
}

export function sha256Hex(input: Buffer | Uint8Array | string): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function canonicalHashHex(value: unknown): string {
  return sha256Hex(Buffer.from(canonicalize(value), 'utf8'));
}

export function nowUtcIso(): string {
  return new Date().toISOString();
}

export function assertUtcIso(value: string): string {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)) {
    throw new Error(`INVALID_UTC_ISO_TIMESTAMP: ${value}`);
  }
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) {
    throw new Error(`UNPARSEABLE_UTC_ISO_TIMESTAMP: ${value}`);
  }
  return value;
}

export function computeMerkleRootHex(leafHashesHex: string[]): string {
  if (leafHashesHex.length === 0) {
    return sha256Hex('NYAYAVAULT_EMPTY_MERKLE_ROOT');
  }
  let level = leafHashesHex.map((h) => h.toLowerCase());
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      next.push(sha256Hex(Buffer.from(`${left}:${right}`, 'utf8')));
    }
    level = next;
  }
  return level[0];
}
