/**
 * M22 O1 (D-182): which engine family answered a discovery, from evidence read on the engine.
 *
 * The evidence is the `url` field of the connectors the engine itself reports
 * (`GET /api/extensions/connectors`, already a read call on the allow-list). These connectors
 * ship with the engine. On OIE 4.7.0 they report `https://openintegrationengine.org` (read on
 * the test engine, carried into M22); Mirth's own connectors name the Mirth or NextGen site.
 *
 * Never read for this: the version number (OIE and Mirth share the 4.x numbers), the server's
 * configured name (anyone can name a server "OIE"), and the `author` field (OIE 4.7.0 still
 * says NextGen Healthcare there).
 *
 * The answer is `oie` only when every connector that names a known site names OIE's, `mirth`
 * only when every one names a Mirth site, and `unclear` for anything else: no known site, a
 * mix, or an answer that cannot be read. Nothing the engine said leaves this function.
 */
import { mapEntries, obj } from './reads/mirth-json';

/** The same three words as @fivo/protocol ENGINE_FAMILY_EVIDENCE (this package does not import it). */
export type EngineFamilyEvidence = 'mirth' | 'oie' | 'unclear';

const OIE_HOSTS = ['openintegrationengine.org'];
const MIRTH_HOSTS = ['mirthcorp.com', 'nextgen.com'];

const onHost = (host: string, domains: readonly string[]): boolean =>
  domains.some((domain) => host === domain || host.endsWith(`.${domain}`));

function hostOf(url: unknown): string | undefined {
  if (typeof url !== 'string') return undefined;
  try {
    return new URL(url.trim()).hostname.toLowerCase();
  } catch {
    return undefined;
  }
}

/** The family the connectors answer points to. Never throws. */
export function engineFamilyFromConnectors(body: string): EngineFamilyEvidence {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return 'unclear';
  }
  let oie = 0;
  let mirth = 0;
  for (const entry of mapEntries(parsed)) {
    // `{ "string": name, "connectorMetaData": { ..., "url": ... } }`
    const meta = obj(entry.value);
    const host = hostOf(meta.url);
    if (host === undefined) continue;
    if (onHost(host, OIE_HOSTS)) oie += 1;
    else if (onHost(host, MIRTH_HOSTS)) mirth += 1;
  }
  if (oie > 0 && mirth === 0) return 'oie';
  if (mirth > 0 && oie === 0) return 'mirth';
  return 'unclear';
}
