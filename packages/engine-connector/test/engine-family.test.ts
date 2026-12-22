/**
 * M22 O1: the family evidence a discovery reads (the `url` of the engine's own connectors).
 * Made-up connector lists in Mirth's JSON map form.
 */
import { describe, expect, it } from 'vitest';
import { engineFamilyFromConnectors } from '../src/index';

function connectors(...urls: (string | undefined)[]): string {
  const entry = urls.map((url, index) => ({
    string: `Made-up Connector ${index}`,
    connectorMetaData: {
      path: `made-up-${index}`,
      name: `Made-up Connector ${index}`,
      // OIE 4.7.0 still writes this author; it is never read.
      author: 'NextGen Healthcare',
      mirthVersion: '4.7.0',
      ...(url === undefined ? {} : { url }),
    },
  }));
  return JSON.stringify({ map: { entry: entry.length === 1 ? entry[0] : entry } });
}

describe('engineFamilyFromConnectors', () => {
  it('oie only when every known site is OIE', () => {
    expect(engineFamilyFromConnectors(connectors('https://openintegrationengine.org'))).toBe('oie');
    expect(
      engineFamilyFromConnectors(
        connectors(
          'https://openintegrationengine.org',
          'https://www.openintegrationengine.org/x',
          undefined,
        ),
      ),
    ).toBe('oie');
  });

  it('mirth only when every known site is Mirth or NextGen', () => {
    expect(engineFamilyFromConnectors(connectors('http://www.mirthcorp.com'))).toBe('mirth');
    expect(
      engineFamilyFromConnectors(connectors('https://www.nextgen.com', 'http://www.mirthcorp.com')),
    ).toBe('mirth');
  });

  it('unclear for a mix, no known site, no url, or an answer that cannot be read', () => {
    expect(
      engineFamilyFromConnectors(
        connectors('https://openintegrationengine.org', 'http://www.mirthcorp.com'),
      ),
    ).toBe('unclear');
    expect(engineFamilyFromConnectors(connectors('https://example.invalid'))).toBe('unclear');
    // A look-alike host is not the site.
    expect(
      engineFamilyFromConnectors(connectors('https://openintegrationengine.org.example.invalid')),
    ).toBe('unclear');
    expect(engineFamilyFromConnectors(connectors(undefined))).toBe('unclear');
    expect(engineFamilyFromConnectors(connectors('not a url'))).toBe('unclear');
    expect(engineFamilyFromConnectors('')).toBe('unclear');
    expect(engineFamilyFromConnectors('<html>made-up</html>')).toBe('unclear');
    expect(engineFamilyFromConnectors('null')).toBe('unclear');
  });
});
