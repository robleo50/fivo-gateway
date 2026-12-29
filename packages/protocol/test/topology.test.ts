import { describe, expect, it } from 'vitest';
import {
  CONNECTION_SETTING_WORDS,
  TOPOLOGY_ENCRYPTION_RESTS_ON,
  TOPOLOGY_ENCRYPTION_STATES,
  TOPOLOGY_EXAMPLE,
  TOPOLOGY_LAYERS,
  TOPOLOGY_LIMITS,
  TOPOLOGY_PROBE_WORDS,
  TOPOLOGY_SYSTEM_TRUST,
  TopologyConnectionSchema,
  TopologyEncryptionFactSchema,
  TopologyEndSchema,
  TopologyMapQuerySchema,
  TopologyMapResponseSchema,
  TopologyMapSchema,
  TopologyTrustSetSchema,
  TopologyUseSchema,
  topologyCertificateNotFound,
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

  it('the layers, each with a time and a count of not known in the example', () => {
    expect(TOPOLOGY_LAYERS).toEqual([
      'encryption',
      'patient_data',
      'certificates',
      'findings',
      'changes',
      'people',
      // M35 F1.
      'backups',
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

  it('M35 O1: every use names a channel and an object of the example, and nothing is lost', () => {
    const { channels, connections, objects, uses } = TOPOLOGY_EXAMPLE.map;
    const ids = new Set([...channels, ...objects].map((o) => o.id));
    expect(ids.size).toBe(channels.length + objects.length);
    for (const u of uses) expect([ids.has(u.object), ids.has(u.channel)]).toEqual([true, true]);
    for (const c of connections) {
      expect(
        uses.some((u) => u.connections.includes(c.id)),
        c.id,
      ).toBe(true);
      if (c.through !== undefined) expect(ids.has(c.through)).toBe(true);
    }
    for (const o of objects) {
      const of = uses.filter((u) => u.object === o.id);
      expect([o.channelCount, o.connectorCount], o.id).toEqual([
        new Set(of.map((u) => u.channel)).size,
        of.length,
      ]);
    }
    // A use found in code (M35 O2) fits the contract and needs no connector.
    const code = { ...uses[0]!, source: 'code', connectorId: null, metaDataId: null };
    expect(TopologyUseSchema.safeParse(code).success).toBe(true);
    // Its tables, at most 50; absent is "not known", and the example claims none.
    expect(uses.some((u) => 'tables' in u)).toBe(false);
    const tables = (n: number) => Array.from({ length: n }, (_, i) => `made_up_${i}`);
    expect(TopologyUseSchema.safeParse({ ...code, tables: tables(50) }).success).toBe(true);
    expect(TopologyUseSchema.safeParse({ ...code, tables: tables(51) }).success).toBe(false);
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
    // A switched-off connection is in neither list; its number is given apart.
    const off = (word: string) =>
      connections.filter((c) => c.active === false && topologyPatientDataExposure(c, true) === word)
        .length;
    expect(summary.switchedOff).toEqual({
      patientDataNotEncrypted: off('not_encrypted'),
      patientDataEncryptionNotKnown: off('not_known'),
      encryptionNotKnown: connections.filter(
        (c) => c.active === false && c.facts.encryption?.state === 'not_known',
      ).length,
    });
    expect(summary.switchedOff.patientDataEncryptionNotKnown).toBe(2);
    expect(map().layers.encryption?.notKnown).toBe(
      connections.filter((c) => c.active !== false && c.facts.encryption?.state === 'not_known')
        .length,
    );
    const on = { ...connections.find((c) => c.active === false)!, active: null };
    expect(topologyPatientDataExposure(on)).toBe(topologyPatientDataExposure(on, true));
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
          encryption: {
            state: state as 'encrypted',
            restsOn: 'nothing',
            at: null,
            setting: 'absent',
            probe: 'none',
            differs: false,
          },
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

  it('the encryption fact carries the setting, the test and whether they differ', () => {
    const base = {
      state: 'not_known',
      restsOn: 'nothing',
      at: null,
      probe: 'none',
      differs: false,
    };
    for (const setting of CONNECTION_SETTING_WORDS) {
      expect(TopologyEncryptionFactSchema.safeParse({ ...base, setting }).success, setting).toBe(
        true,
      );
    }
    for (const probe of TOPOLOGY_PROBE_WORDS) {
      expect(
        TopologyEncryptionFactSchema.safeParse({ ...base, setting: 'absent', probe }).success,
        probe,
      ).toBe(true);
    }
    expect(TOPOLOGY_PROBE_WORDS).toEqual(['encrypted', 'not_encrypted', 'no_answer', 'none']);
    // None of the three may be left out, and no other word is taken.
    expect(TopologyEncryptionFactSchema.safeParse(base).success).toBe(false);
    expect(
      TopologyEncryptionFactSchema.safeParse({ ...base, setting: 'absent', probe: 'ok' }).success,
    ).toBe(false);
    const without: Record<string, unknown> = { ...base, setting: 'on' };
    delete without.differs;
    expect(TopologyEncryptionFactSchema.safeParse(without).success).toBe(false);
    // The example shows both when they differ, and a gateway that sent no settings.
    const facts = TOPOLOGY_EXAMPLE.map.connections.map((c) => c.facts.encryption);
    expect(facts.some((f) => f?.differs === true && f.setting === 'on')).toBe(true);
    expect(facts.some((f) => f?.setting === 'absent' && f.state === 'not_known')).toBe(true);
  });

  it('what an end trusts says whether it was cut and whether the system store counts', () => {
    const known = { state: 'known', certificates: [], count: 0, cut: false };
    for (const systemTrust of TOPOLOGY_SYSTEM_TRUST) {
      expect(TopologyTrustSetSchema.safeParse({ ...known, systemTrust }).success).toBe(true);
    }
    expect(TOPOLOGY_SYSTEM_TRUST).toContain('not_known');
    expect(TopologyTrustSetSchema.safeParse(known).success).toBe(false);
    expect(
      TopologyTrustSetSchema.safeParse({ state: 'known', certificates: [], count: 0 }).success,
    ).toBe(false);
    expect(TopologyTrustSetSchema.safeParse({ state: 'not_known' }).success).toBe(true);
    expect(TopologyTrustSetSchema.safeParse({ state: 'none' }).success).toBe(true);
    // An alias no stored certificate of the engine has: said by its form.
    const trusted = TOPOLOGY_EXAMPLE.map.connections
      .flatMap((c) => [c.facts.certificates?.sender, c.facts.certificates?.receiver])
      .flatMap((end) => (end?.trusts.state === 'known' ? end.trusts.certificates : []));
    expect(trusted.filter(topologyCertificateNotFound).map((c) => c.alias)).toEqual([
      'made-up-partner-ca',
    ]);
    expect(
      topologyCertificateNotFound({
        certificateId: null,
        alias: null,
        fingerprintSha256: 'ab'.repeat(32),
        notAfter: null,
        daysLeft: null,
      }),
    ).toBe(false);
  });

  it('the map says when it is stale, beside its time', () => {
    expect(TOPOLOGY_EXAMPLE.map.stale).toBe(false);
    const without: Record<string, unknown> = { ...TOPOLOGY_EXAMPLE.map };
    delete without.stale;
    expect(TopologyMapSchema.safeParse(without).success).toBe(false);
    expect(TopologyMapSchema.safeParse({ ...without, stale: true }).success).toBe(true);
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
      switchedOff: {
        patientDataNotEncrypted: 0,
        patientDataEncryptionNotKnown: 0,
        encryptionNotKnown: 0,
      },
      linksMayBeIncomplete: { count: 0, channels: [] },
    };
    for (const layer of TOPOLOGY_LAYERS) {
      empty.layers[layer] = { asOf: null, passSeconds: null, stale: true, notKnown: 0 };
    }
    expect(TopologyMapSchema.safeParse(empty).success).toBe(true);
  });

  it('what was cut is said with fixed reasons', () => {
    const cut = map();
    cut.cut = {
      reasons: ['depth', 'answer_size'],
      channels: 2,
      connections: 5,
      places: 1,
      objects: 3,
      uses: 4,
    };
    cut.start = { object: cut.channels[0]!.id, depth: 1 };
    expect(TopologyMapSchema.safeParse(cut).success).toBe(true);
    (cut.cut.reasons as string[]).push('because');
    expect(TopologyMapSchema.safeParse(cut).success).toBe(false);
  });

  it('the query: start, depth and layers', () => {
    expect(TopologyMapQuerySchema.parse({})).toEqual({});
    expect(
      TopologyMapQuerySchema.parse({
        start: 'group:group-a',
        depth: '2',
        layers: 'encryption,patient_data',
      }),
    ).toEqual({ start: 'group:group-a', depth: 2, layers: 'encryption,patient_data' });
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
