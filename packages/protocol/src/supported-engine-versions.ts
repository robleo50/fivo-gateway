/**
 * M14 CC5: the engine versions Fivo counts as supported (D-127). A file in the repo,
 * maintained by Fivo and changed only by a PR: there is no live lookup of a vendor's
 * end-of-life data anywhere.
 *
 * An entry covers a product from `from` to `to`, both included; a bound left out is open.
 * A version is compared number by number (4.10.0 is later than 4.5.2), never as text. A
 * product or a version no entry covers is `unlisted`: nothing is guessed, so a version text
 * that cannot be read is `unlisted` too, never `unsupported`.
 */
export interface SupportedEngineVersionEntry {
  /** The product's key, lower case: an engine family (`mirth`; `oie` has no entry yet). */
  product: string;
  /** The first version the entry covers; left out: every version up to `to`. */
  from?: string;
  /** The last version the entry covers; left out: every version from `from` on. */
  to?: string;
  status: 'supported' | 'unsupported';
  note: string;
}

/**
 * M22 O1 (D-182): Mirth Connect is supported at 4.5.2 only, its last open-source release.
 * Later Mirth versions are a commercial product Fivo has never tested: no entry covers them,
 * so they are `unlisted`, not `unsupported`.
 *
 * OIE (product `oie`) has no entry on purpose. It is not proven yet (M22 O2), and an entry
 * can only say `supported` or `unsupported`; there is no status for "not proven yet". So an
 * OIE engine is `unlisted` until O2 proves it, and it is never listed as supported before.
 */
export const SUPPORTED_ENGINE_VERSIONS: readonly SupportedEngineVersionEntry[] = [
  {
    product: 'mirth',
    from: '4.5.2',
    to: '4.5.2',
    status: 'supported',
    note: 'Mirth Connect 4.5.2, the last open-source release: the version the Fivo engine connector is built and tested against. Later Mirth versions are not listed.',
  },
  {
    product: 'mirth',
    to: '4.5.1',
    status: 'unsupported',
    note: 'Mirth Connect before 4.5.2: not supported by Fivo.',
  },
];

export const ENGINE_VERSION_SUPPORT = ['supported', 'unsupported', 'unlisted'] as const;
export type EngineVersionSupport = (typeof ENGINE_VERSION_SUPPORT)[number];

/**
 * M22 O1: the engine families Fivo stores in `engines.engine_family`. Set once, when the
 * engine is registered, and never changed after. A discovery sets it from evidence the
 * gateway read on the engine (never from the version number, never from the server's
 * configured name); a manual registration takes it from the request, default `mirth`.
 */
export const ENGINE_FAMILIES = ['mirth', 'oie'] as const;
export type EngineFamily = (typeof ENGINE_FAMILIES)[number];

/**
 * What a discovery read on the engine about its family (M22 O1): `oie` or `mirth` for a
 * clear signal, `unclear` for none or a mixed one. Only `oie` stores `oie`; `unclear` is
 * stored as `mirth` for compatibility and shows in the audit event as `unclear`.
 */
export const ENGINE_FAMILY_EVIDENCE = ['mirth', 'oie', 'unclear'] as const;
export type EngineFamilyEvidence = (typeof ENGINE_FAMILY_EVIDENCE)[number];

/**
 * The product key of an engine from its registered family (`engines.engine_family`, NOT NULL;
 * `mirth` or `oie`, M22 O1): trimmed and in lower case. A blank family is
 * `unknown`, which no entry lists. The engine's own "about" name is the server's configured
 * name, not the product, and is never read for this.
 */
export function engineProductOfFamily(family: string | null | undefined): string {
  const key = (family ?? '').trim().toLowerCase();
  return key === '' ? 'unknown' : key;
}

/** The version text of an engine: `version`, else `about_version`; a blank one is not stored. */
export function storedEngineVersion(row: {
  version?: string | null;
  about_version?: string | null;
}): string | null {
  for (const text of [row.version, row.about_version]) {
    const trimmed = (text ?? '').trim();
    if (trimmed !== '') return trimmed;
  }
  return null;
}

/** `4.5.2` as numbers, or null for a text that is not one to four dot-separated numbers. */
export function parseEngineVersion(text: string): number[] | null {
  const trimmed = text.trim();
  if (!/^\d{1,6}(\.\d{1,6}){0,3}$/.test(trimmed)) return null;
  return trimmed.split('.').map((part) => Number(part));
}

/** Number by number; a part left out counts as 0 (4.5 equals 4.5.0). */
export function compareEngineVersions(a: readonly number[], b: readonly number[]): number {
  for (let i = 0; i < Math.max(a.length, b.length); i += 1) {
    const diff = (a[i] ?? 0) - (b[i] ?? 0);
    if (diff !== 0) return diff < 0 ? -1 : 1;
  }
  return 0;
}

export interface EngineVersionVerdict {
  support: EngineVersionSupport;
  /** The entry that covers the version; null when none does. */
  entry: SupportedEngineVersionEntry | null;
}

/** Where a product's version stands on the list. */
export function engineVersionSupport(
  product: string,
  version: string,
  list: readonly SupportedEngineVersionEntry[] = SUPPORTED_ENGINE_VERSIONS,
): EngineVersionVerdict {
  const parsed = parseEngineVersion(version);
  if (parsed === null) return { support: 'unlisted', entry: null };
  for (const entry of list) {
    if (entry.product !== product) continue;
    const from = entry.from === undefined ? null : parseEngineVersion(entry.from);
    const to = entry.to === undefined ? null : parseEngineVersion(entry.to);
    // An entry whose own bound cannot be read covers nothing.
    if ((entry.from !== undefined && from === null) || (entry.to !== undefined && to === null)) {
      continue;
    }
    if (from !== null && compareEngineVersions(parsed, from) < 0) continue;
    if (to !== null && compareEngineVersions(parsed, to) > 0) continue;
    return { support: entry.status, entry };
  }
  return { support: 'unlisted', entry: null };
}
