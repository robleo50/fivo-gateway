import { describe, expect, it } from 'vitest';
import {
  TOPOLOGY_ENCRYPTION_RESTS_ON,
  TOPOLOGY_ENCRYPTION_STATES,
  TOPOLOGY_EXAMPLE,
  TOPOLOGY_LAYERS,
  TOPOLOGY_LIMITS,
  TopologyConnectionSchema,
  TopologyEndSchema,
  TopologyMapQuerySchema,
  TopologyMapResponseSchema,
  TopologyMapSchema,
  topologyLayersOf,
  topologyPatientDataExposure,
} from '../src/index';

// M34 T3: the contract of the Topology map (openspec/changes/topology-map). Made-up data.

const copy = <T>(value: T): T => structuredClone(value);
const map = () => copy(TOPOLOGY_EXAMPLE.map);

describe('topology contract', () => {
  it('the example answer is a valid answer', () => {
    expect(TopologyMapResponseSchema.parse(TOPOLOGY_EXAMPLE)).toEqual(TOPOLOGY_EXAMPLE);
  });

  it('six layers, each with a time and a count of not known in the example', () => {
    expect(TOPOLOGY_LAYERS).toEqual([
      'encryption',
      'patient_data',
      'certificates',
      'findings',
      'changes',
      'people',
    ]);
    for (const layer of TOPOLOGY_LAYERS) {
      const info = TOPOLOGY_EXAMPLE.map.layers[layer];
      expect(info, layer).toBeDefined();
      expect(typeof info?.notKnown).toBe('number');
    }
  });

  it('the states of encryption and what they rest on', () => {
    expect(TOPOLOGY_ENCRYPTION_STATES).toEqual([
      'encrypted',
      'not_encrypted',
      'not_known',
      'not_applicable',
    ]);
    expect(TOPOLOGY_ENCRYPTION_RESTS_ON).toEqual(['probe', 'setting', 'nothing']);
  });

  it('the example holds every kind of end and every state of encryption', () => {
    const ends = new Set<string>();
    const states = new Set<string>();
    for (const c of TOPOLOGY_EXAMPLE.map.connections) {
      ends.add(c.from.kind);
      ends.add(c.to.kind);
      if (c.facts.encryption) states.add(c.facts.encryption.state);
    }
    expect([...ends].sort()).toEqual([
      'channel',
      'other_engine',
      'out_of_reach',
      'place',
      'unknown_sender',
      'unresolved',
    ]);
    expect([...states].sort()).toEqual([...TOPOLOGY_ENCRYPTION_STATES].sort());
  });

  it('every object id a connection names is in the answer, and ids are unique', () => {
    const { channels, places, groups, connections } = TOPOLOGY_EXAMPLE.map;
    const objects = new Set([...channels, ...places].map((o) => o.id));
    expect(objects.size).toBe(channels.length + places.length);
    expect(new Set(connections.map((c) => c.id)).size).toBe(connections.length);
    for (const c of connections) {
      for (const end of [c.from, c.to]) {
        if (end.kind === 'channel' || end.kind === 'place')
          expect(objects.has(end.object)).toBe(true);
      }
    }
    const groupIds = new Set(groups.map((g) => g.id));
    for (const ch of channels) if (ch.group !== null) expect(groupIds.has(ch.group)).toBe(true);
  });

  it('the summary of the example follows the one rule of exposure', () => {
    const { connections, summary, channels } = TOPOLOGY_EXAMPLE.map;
    const by = (word: string) =>
      connections.filter((c) => topologyPatientDataExposure(c) === word).map((c) => c.id);
    expect(summary.patientDataNotEncrypted.connections.map((c) => c.connectionId)).toEqual(
      by('not_encrypted'),
    );
    expect(summary.patientDataEncryptionNotKnown.connections.map((c) => c.connectionId)).toEqual(
      by('not_known'),
    );
    expect(summary.patientDataNotEncrypted.count).toBe(by('not_encrypted').length);
    expect(summary.patientDataEncryptionNotKnown.count).toBe(by('not_known').length);
    expect(summary.linksMayBeIncomplete.channels.map((c) => c.channelRowId)).toEqual(
      channels.filter((c) => c.linksMayBeIncomplete).map((c) => c.channelRowId),
    );
    expect(summary.channels).toBe(channels.length);
    expect(summary.connections).toBe(connections.length);
  });

  it('not known never counts as fine: only not_encrypted and not_known with patient data', () => {
    const fact = (state: string, counts: boolean) =>
      topologyPatientDataExposure({
        facts: {
          encryption: { state: state as 'encrypted', restsOn: 'nothing', at: null },
          patientData: {
            state: counts ? 'not_known' : 'does_not_carry',
            countsAsPatientData: counts,
            classification: null,
          },
        },
      });
    expect(fact('not_encrypted', true)).toBe('not_encrypted');
    expect(fact('not_known', true)).toBe('not_known');
    expect(fact('encrypted', true)).toBe('none');
    expect(fact('not_applicable', true)).toBe('none');
    expect(fact('not_encrypted', false)).toBe('none');
    expect(fact('not_known', false)).toBe('none');
    // A layer that was not asked for gives no verdict.
    expect(topologyPatientDataExposure({ facts: {} })).toBe('none');
  });

  it('an end out of reach carries nothing: no name, id, engine or count', () => {
    expect(TopologyEndSchema.parse({ kind: 'out_of_reach' })).toEqual({ kind: 'out_of_reach' });
    for (const extra of [
      { engineId: '00000000-0000-7000-8000-000000000101' },
      { engineName: 'engine-south' },
      { channelName: 'channel-9' },
      { object: 'channel:x' },
      { connectorId: null },
      { count: 1 },
    ]) {
      expect(TopologyEndSchema.safeParse({ kind: 'out_of_reach', ...extra }).success).toBe(false);
    }
    expect(
      TopologyEndSchema.safeParse({ kind: 'unknown_sender', host: '203.0.113.10' }).success,
    ).toBe(false);
  });

  it('the schemas are strict at every level', () => {
    const top = { ...map(), extra: 1 };
    expect(TopologyMapSchema.safeParse(top).success).toBe(false);
    const inChannel = map();
    (inChannel.channels[0] as Record<string, unknown>).code = 'x';
    expect(TopologyMapSchema.safeParse(inChannel).success).toBe(false);
    const inFacts = map();
    (inFacts.connections[0]!.facts as Record<string, unknown>).traffic = {};
    expect(TopologyMapSchema.safeParse(inFacts).success).toBe(false);
    const inPlace = map();
    (inPlace.places[0] as Record<string, unknown>).path = '/made-up';
    expect(TopologyMapSchema.safeParse(inPlace).success).toBe(false);
    const inLayers = map();
    (inLayers.layers as Record<string, unknown>).traffic = inLayers.layers.encryption;
    expect(TopologyMapSchema.safeParse(inLayers).success).toBe(false);
    const inSummary = map();
    (inSummary.summary as Record<string, unknown>).fine = 3;
    expect(TopologyMapSchema.safeParse(inSummary).success).toBe(false);
    expect(
      TopologyMapResponseSchema.safeParse({ ...copy(TOPOLOGY_EXAMPLE), extra: true }).success,
    ).toBe(false);
  });

  it('a fact has no value outside its fixed words', () => {
    const c = copy(TOPOLOGY_EXAMPLE.map.connections[0]!);
    expect(TopologyConnectionSchema.safeParse(c).success).toBe(true);
    const bad = copy(c);
    (bad.facts.encryption as { state: string }).state = 'fine';
    expect(TopologyConnectionSchema.safeParse(bad).success).toBe(false);
    const rests = copy(c);
    (rests.facts.encryption as { restsOn: string }).restsOn = 'guess';
    expect(TopologyConnectionSchema.safeParse(rests).success).toBe(false);
    const place = map();
    (place.places[0] as { visibility: string }).visibility = 'visible';
    expect(TopologyMapSchema.safeParse(place).success).toBe(false);
  });

  it('a layer that was not asked for is absent, and an answer without layers is valid', () => {
    const bare = map();
    bare.layers = {};
    for (const ch of bare.channels) ch.facts = {};
    for (const c of bare.connections) c.facts = {};
    expect(TopologyMapSchema.safeParse(bare).success).toBe(true);
  });

  it('an engine with no inventory yet: empty lists and a null time', () => {
    const empty = map();
    empty.asOf = null;
    empty.groups = [];
    empty.channels = [];
    empty.places = [];
    empty.connections = [];
    empty.summary = {
      channels: 0,
      connections: 0,
      places: 0,
      patientDataNotEncrypted: { count: 0, connections: [] },
      patientDataEncryptionNotKnown: { count: 0, connections: [] },
      linksMayBeIncomplete: { count: 0, channels: [] },
    };
    for (const layer of TOPOLOGY_LAYERS) {
      empty.layers[layer] = { asOf: null, passSeconds: null, stale: true, notKnown: 0 };
    }
    expect(TopologyMapSchema.safeParse(empty).success).toBe(true);
  });

  it('what was cut is said with fixed reasons', () => {
    const cut = map();
    cut.cut = { reasons: ['depth', 'answer_size'], channels: 2, connections: 5, places: 1 };
    cut.start = { object: cut.channels[0]!.id, depth: 1 };
    expect(TopologyMapSchema.safeParse(cut).success).toBe(true);
    (cut.cut.reasons as string[]).push('because');
    expect(TopologyMapSchema.safeParse(cut).success).toBe(false);
  });

  it('the query: start, depth and layers', () => {
    expect(TopologyMapQuerySchema.parse({})).toEqual({});
    expect(
      TopologyMapQuerySchema.parse({
        start: 'group:1',
        depth: '2',
        layers: 'encryption,patient_data',
      }),
    ).toEqual({ start: 'group:1', depth: 2, layers: 'encryption,patient_data' });
    expect(
      TopologyMapQuerySchema.safeParse({ depth: String(TOPOLOGY_LIMITS.maxDepth + 1) }).success,
    ).toBe(false);
    expect(TopologyMapQuerySchema.safeParse({ layers: 'Encryption' }).success).toBe(false);
    expect(TopologyMapQuerySchema.safeParse({ engine: 'x' }).success).toBe(false);
    expect(topologyLayersOf(undefined)).toEqual([...TOPOLOGY_LAYERS]);
    expect(topologyLayersOf('patient_data,encryption')).toEqual(['encryption', 'patient_data']);
    expect(topologyLayersOf('encryption,traffic')).toBeNull();
  });
});
