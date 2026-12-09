/**
 * RFC 8785 (JSON Canonicalization Scheme): the one byte sequence a JSON value is signed as.
 *
 * Object keys are sorted by UTF-16 code unit, numbers and strings are written as ECMAScript
 * writes them, and there is no white space. Values JSON cannot carry (undefined, functions,
 * non-finite numbers, bigint, class instances, lone surrogates) are refused, never dropped:
 * a signature must cover exactly what the other side reads.
 */
export class CanonicalJsonError extends Error {
  constructor(message: string) {
    super(`canonical JSON: ${message}`);
    this.name = 'CanonicalJsonError';
  }
}

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

function writeString(value: string): string {
  if (LONE_SURROGATE.test(value)) throw new CanonicalJsonError('string holds a lone surrogate');
  return JSON.stringify(value);
}

function write(value: unknown, depth: number): string {
  if (depth > 64) throw new CanonicalJsonError('nested too deeply');
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'number':
      if (!Number.isFinite(value)) throw new CanonicalJsonError('number is not finite');
      return JSON.stringify(value);
    case 'string':
      return writeString(value);
    case 'object':
      break;
    default:
      throw new CanonicalJsonError(`a ${typeof value} cannot be written`);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => write(item, depth + 1)).join(',')}]`;
  }
  const prototype: unknown = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    throw new CanonicalJsonError('only plain objects can be written');
  }
  const record = value as Record<string, unknown>;
  const members = Object.keys(record)
    .sort()
    .map((key) => `${writeString(key)}:${write(record[key], depth + 1)}`);
  return `{${members.join(',')}}`;
}

export function canonicalJson(value: unknown): string {
  return write(value, 0);
}

/** The canonical form as UTF-8 bytes. */
export function canonicalJsonBytes(value: unknown): Uint8Array {
  return new TextEncoder().encode(canonicalJson(value));
}

export function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64Url(text: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new Error('not base64url');
  const binary = atob(text.replace(/-/g, '+').replace(/_/g, '/'));
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index++) bytes[index] = binary.charCodeAt(index);
  return bytes;
}
