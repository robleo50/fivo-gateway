/**
 * Test only (M20 U5a on XML writes): what a fake engine needs to answer a channel save as a
 * real one does. The read asks for XML, so the definition a fake holds (the engine's JSON form)
 * is answered as its XML twin, with every number written as its text holds it; the save's PUT
 * is XML, so what it sent is read back the way the gateway's own read would read it.
 */
import { definitionJsonToXml, definitionXmlToJson } from '../../src/index';
import type { RequestSpec } from '../../src/index';

const BIG = 64 * 1024 * 1024;

/** The engine's XML for a definition given as JSON text (`{"channel": ...}`). */
export const xmlOfText = (json: string): string =>
  definitionJsonToXml(json, BIG, { roots: ['channel'], bare: true });

/** What a save's PUT sent, as the JSON text a read of the engine gives back. */
export function putJson(spec: RequestSpec): string {
  if (spec.body?.kind !== 'channel-xml') throw new Error('a save is sent as XML');
  return definitionXmlToJson(spec.body.text, BIG);
}

/**
 * A definition as the engine's read shows it: through its XML and back. XML has no list of
 * one apart from the item, no empty list and no text that looks like a number apart from the
 * number, so a fixture in the engine's JSON form is first put in the form a read gives.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- tests read nested fields freely
export const readForm = <T = Record<string, any>>(definition: unknown): T =>
  JSON.parse(definitionXmlToJson(xmlOfText(JSON.stringify(definition)), BIG)) as T;
