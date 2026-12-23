import { compareEngineVersions, parseEngineVersion } from './supported-engine-versions';
import type { EngineFamily } from './supported-engine-versions';

/**
 * M25 K1: the published security flaws of the supported engine families, by version. A file
 * in the repo, maintained by Fivo and changed only by a PR, so that no wrong match reaches a
 * customer without a review: there is no live lookup of a public database anywhere.
 *
 * What an entry says: the source names this version as affected. Nothing more. It never says
 * that an engine was attacked, and a version no entry covers is not "safe" and not "without
 * flaws": the list holds only what a person read in a primary source on `readOn`.
 *
 * Rules for an entry:
 * - Read in a primary source: the public CVE record, the NVD entry, the maintainers' own
 *   advisory, or a GitHub advisory of the engine's repository. Never a blog or a scanner.
 * - Tied to a version. An advisory about settings (default passwords, password rules) is not
 *   an entry unless its source names affected versions.
 * - One entry per family. The same public id on `mirth` and on `oie` is two entries, each
 *   with its own source: a range of one family is never assumed for the other.
 * - The affected range is exactly what the source states. When a source is unclear about a
 *   version, there is no entry.
 * - Only ids, versions, the severity word and the source address: no text of the source.
 */
export const KNOWN_FLAW_SEVERITIES = ['low', 'medium', 'high', 'critical'] as const;
export type KnownFlawSeverity = (typeof KNOWN_FLAW_SEVERITIES)[number];

export interface KnownEngineFlawEntry {
  /** The public id, as published: `CVE-2023-43208`, `GHSA-xxxx-xxxx-xxxx`. */
  id: string;
  /** `engines.engine_family` of the engines the entry is about. */
  family: EngineFamily;
  /** The first affected version, included; left out: every version up to the upper bound. */
  from?: string;
  /** The last affected version, included ("up to and including"). */
  to?: string;
  /** The first version that is not affected ("before"). Never together with `to`. */
  before?: string;
  /** The version of this family that fixes it; left out when the source names none. */
  fixedIn?: string;
  /** The severity word as the source gives it. */
  severity: KnownFlawSeverity;
  /** The address of the primary source that was read. */
  source: string;
  /** The day it was read there, `YYYY-MM-DD`. */
  readOn: string;
}

export interface KnownEngineFlawList {
  /** The day the whole list was last compared with its sources, `YYYY-MM-DD`. */
  lookedAt: string;
  entries: readonly KnownEngineFlawEntry[];
}

/**
 * The list. Change it only by a PR, and set `lookedAt` whenever the sources were looked at
 * again, also when nothing changed: every finding shows that date.
 */
export const KNOWN_ENGINE_FLAWS: KnownEngineFlawList = {
  lookedAt: '2026-12-22',
  entries: [
    // The public CVE records of 11 September 2026 (CISA ICSMA-26-253-01): every Mirth
    // Connect version up to 4.7.1, fixed in 4.7.2, a commercial release. The records do
    // not name OIE, so there is no `oie` entry for them.
    {
      id: 'CVE-2026-78224',
      family: 'mirth',
      to: '4.7.1',
      fixedIn: '4.7.2',
      severity: 'high',
      source: 'https://cveawg.mitre.org/api/cve/CVE-2026-78224',
      readOn: '2026-12-22',
    },
    {
      id: 'CVE-2026-82578',
      family: 'mirth',
      to: '4.7.1',
      fixedIn: '4.7.2',
      severity: 'high',
      source: 'https://cveawg.mitre.org/api/cve/CVE-2026-82578',
      readOn: '2026-12-22',
    },
    {
      id: 'CVE-2026-82583',
      family: 'mirth',
      to: '4.7.1',
      fixedIn: '4.7.2',
      severity: 'high',
      source: 'https://cveawg.mitre.org/api/cve/CVE-2026-82583',
      readOn: '2026-12-22',
    },
    // Older Mirth Connect versions, ranges as the NVD entries give them.
    {
      id: 'CVE-2023-43208',
      family: 'mirth',
      before: '4.4.1',
      fixedIn: '4.4.1',
      severity: 'critical',
      source: 'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2023-43208',
      readOn: '2026-12-22',
    },
    {
      // The NVD entry lists 4.3.0 alone and names no fixed version.
      id: 'CVE-2023-37679',
      family: 'mirth',
      from: '4.3.0',
      to: '4.3.0',
      severity: 'critical',
      source: 'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2023-37679',
      readOn: '2026-12-22',
    },
  ],
};

const PUBLIC_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;
const DAY = /^\d{4}-\d{2}-\d{2}$/;
const isDay = (text: string): boolean =>
  DAY.test(text) && !Number.isNaN(Date.parse(`${text}T00:00:00Z`));

/**
 * Why an entry is not usable, as fixed words; an empty list for a good entry. An entry with
 * a problem matches nothing (see `knownEngineFlawsOf`), and a test keeps the real list clean.
 */
export function knownEngineFlawEntryProblems(entry: KnownEngineFlawEntry): string[] {
  const problems: string[] = [];
  if (!PUBLIC_ID.test(entry.id)) problems.push('id');
  if (!KNOWN_FLAW_SEVERITIES.includes(entry.severity)) problems.push('severity');
  if (!/^https:\/\/[^\s]+$/.test(entry.source ?? '')) problems.push('source');
  if (!isDay(entry.readOn ?? '')) problems.push('readOn');
  for (const bound of ['from', 'to', 'before', 'fixedIn'] as const) {
    const text = entry[bound];
    if (text !== undefined && parseEngineVersion(text) === null) problems.push(bound);
  }
  // No bound at all would be "every version": nothing is guessed, so it is refused.
  if (entry.to === undefined && entry.before === undefined && entry.from === undefined) {
    problems.push('no_bound');
  }
  if (entry.to !== undefined && entry.before !== undefined) problems.push('to_and_before');
  return problems;
}

const SEVERITY_RANK: Readonly<Record<string, number>> = { low: 1, medium: 2, high: 3, critical: 4 };

/**
 * The entries that cover a family's version, the highest severity first and then by id.
 * Versions are compared number by number (4.10.0 is later than 4.5.2), never as text. A
 * version text that cannot be read, another family and an entry with a problem match
 * nothing. An id listed twice for a family counts once.
 */
export function knownEngineFlawsOf(
  family: string,
  version: string,
  list: KnownEngineFlawList = KNOWN_ENGINE_FLAWS,
): KnownEngineFlawEntry[] {
  const parsed = parseEngineVersion(version);
  if (parsed === null) return [];
  const byId = new Map<string, KnownEngineFlawEntry>();
  for (const entry of list.entries) {
    if (entry.family !== family) continue;
    if (knownEngineFlawEntryProblems(entry).length > 0) continue;
    const bound = (text: string | undefined) =>
      text === undefined ? null : parseEngineVersion(text);
    const from = bound(entry.from);
    const to = bound(entry.to);
    const before = bound(entry.before);
    if (from !== null && compareEngineVersions(parsed, from) < 0) continue;
    if (to !== null && compareEngineVersions(parsed, to) > 0) continue;
    if (before !== null && compareEngineVersions(parsed, before) >= 0) continue;
    const held = byId.get(entry.id);
    if (held === undefined || SEVERITY_RANK[entry.severity]! > SEVERITY_RANK[held.severity]!) {
      byId.set(entry.id, entry);
    }
  }
  return [...byId.values()].sort(
    (a, b) => SEVERITY_RANK[b.severity]! - SEVERITY_RANK[a.severity]! || (a.id < b.id ? -1 : 1),
  );
}
