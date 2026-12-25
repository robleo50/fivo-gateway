/**
 * M32 R1 (openspec change engine-plugin-watch, design.md "The contract"): the one call to an
 * engine's Fivo plugin that is not a GET, `POST /api/extensions/fivo/rules`, and its gate.
 * The four GETs are read calls (read-calls.ts: pluginStatus, pluginRecords,
 * pluginLineageNext, pluginLineagePrevious).
 *
 * The body is `{"text": <the rule set's exact text>, "sig": <its signature>}` and nothing
 * else. The gateway never reads the text: the hub signed it, the gateway checked the
 * signature with its pinned key (apps/gateway/src/plugin.ts) and the plugin checks it again.
 */
import type { AllowedCall, RequestSpec } from './allowlist';

export const PLUGIN_RULES_CALL = 'plugin-rules';
export const PLUGIN_RULES_PATH = '/api/extensions/fivo/rules';
export const PLUGIN_RULES_BODY_KIND = 'plugin-rules-json';
/** A rule set's exact text, in UTF-8 bytes (the plugin refuses more). */
export const PLUGIN_RULES_MAX_BYTES = 2 * 1024 * 1024;

export const PLUGIN_RULES_ENTRY: AllowedCall = {
  id: PLUGIN_RULES_CALL,
  method: 'POST',
  path: PLUGIN_RULES_PATH,
  query: {},
  // The plugin takes its JSON body and gives its JSON answer as text: under a JSON content type
  // the engine's own serializer would read the body.
  accept: 'text/plain',
  body: PLUGIN_RULES_BODY_KIND,
};

/** What the gate accepts as the body: exactly `text` and `sig`, both texts, within the size. */
export function pluginRulesBodyFits(body: string): boolean {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return false;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return false;
  const { text, sig } = parsed as { text?: unknown; sig?: unknown };
  return (
    Object.keys(parsed).sort().join() === 'sig,text' &&
    typeof text === 'string' &&
    text.length >= 2 &&
    Buffer.byteLength(text, 'utf8') <= PLUGIN_RULES_MAX_BYTES &&
    typeof sig === 'string' &&
    /^[A-Za-z0-9_-]{86}$/.test(sig)
  );
}

/** The request that delivers one rule set. */
export function pluginRulesRequest(text: string, sig: string): RequestSpec {
  return {
    method: 'POST',
    path: PLUGIN_RULES_PATH,
    body: { kind: PLUGIN_RULES_BODY_KIND, text: JSON.stringify({ text, sig }) },
  };
}
