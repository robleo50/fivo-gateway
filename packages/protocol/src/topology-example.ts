/**
 * M34 T3: a made-up answer of the Topology map, for tests of the web app and of the domain.
 * Every name, id and address is invented (203.0.113.0/24 is a documentation range). It holds
 * each kind of end, each state of each layer, a loop, a channel without a link and two
 * connections between the same two channels.
 */
import type {
  TopologyChangesFact,
  TopologyEndSecurity,
  TopologyFindingsFact,
  TopologyMapResponse,
  TopologyObject,
  TopologyPatientDataFact,
  TopologyPeopleFact,
  TopologyUse,
} from './topology';
import { TOPOLOGY_CODE_ROUTING_NOTE, TOPOLOGY_LIKELY_NOTE } from './topology';

const id = (n: number): string => `00000000-0000-7000-8000-${String(n).padStart(12, '0')}`;
const channel = (n: number): string => `channel:${id(n)}`;

const AT = '2026-12-26T12:00:00.000Z';
const EARLIER = '2026-12-20T09:30:00.000Z';
const TESTED = '2026-12-25T16:00:00.000Z';

const carries: TopologyPatientDataFact = {
  state: 'carries',
  countsAsPatientData: true,
  classification: 'phi',
};
const notSaid: TopologyPatientDataFact = {
  state: 'not_known',
  countsAsPatientData: true,
  classification: null,
};
const doesNot: TopologyPatientDataFact = {
  state: 'does_not_carry',
  countsAsPatientData: false,
  classification: 'no_phi',
};
const noFindings: TopologyFindingsFact = {
  state: 'known',
  open: 0,
  excepted: 0,
  highestSeverity: null,
  findings: [],
};
const quiet: TopologyChangesFact = {
  saves: { state: 'known', count: 0, lastAt: null },
  addresses: { state: 'known', count: 0, newCount: 0, lastAt: null },
};
const nobody: TopologyPeopleFact = {
  owner: null,
  changedBy: { state: 'known', actors: [], count: 0, savesWithoutPerson: 0 },
};
const endNotKnown: TopologyEndSecurity = {
  presents: { state: 'not_known' },
  trusts: { state: 'not_known' },
  clientCertificate: 'not_known',
};
const noAddressChange: TopologyChangesFact['addresses'] = {
  state: 'known',
  count: 0,
  newCount: 0,
  lastAt: null,
};

const objectId = (end: string): string => `object:${end.padStart(32, '0')}`;
const object = (end: string, kind: TopologyObject['kind']): TopologyObject => ({
  id: objectId(end),
  kind,
  state: 'known',
  addressShown: true,
  host: null,
  port: null,
  channelCount: 1,
  connectorCount: 1,
  depth: null,
});
const KINDS: Record<string, TopologyUse['kind']> = {
  'Channel Reader': 'channel',
  'Channel Writer': 'channel',
  'HTTP Sender': 'web',
};
const use = (
  of: number,
  connector: number,
  metaDataId: number,
  connectorName: string,
  transport: string,
  used: string,
  connections: string[],
): TopologyUse => ({
  object: used,
  channel: channel(of),
  connectorId: id(connector),
  metaDataId,
  connectorName,
  enabled: connector !== 14,
  direction: metaDataId === 0 ? 'receives' : 'sends',
  transport,
  kind: KINDS[transport] ?? 'network',
  source: 'settings',
  connections,
});

export const TOPOLOGY_EXAMPLE: TopologyMapResponse = {
  serverTime: AT,
  note: TOPOLOGY_CODE_ROUTING_NOTE,
  likelyNote: TOPOLOGY_LIKELY_NOTE,
  map: {
    engine: { id: id(100), name: 'engine-north' },
    // A customer engine whose switch "changes from the map" nobody turned on (M35 F1).
    mapChanges: { customerEngine: true, allowed: false, changedAt: null },
    asOf: AT,
    stale: false,
    start: null,
    layers: {
      // The settings were read at noon and the last connection test ran 20 hours before:
      // each inside its own rhythm, so nothing is out of date.
      encryption: {
        asOf: AT,
        passSeconds: 300,
        stale: false,
        sources: [
          { source: 'settings', asOf: AT, passSeconds: 300, stale: false },
          { source: 'connection_test', asOf: TESTED, passSeconds: 86_400, stale: false },
        ],
        notKnown: 1,
      },
      patient_data: { asOf: AT, passSeconds: 300, stale: false, notKnown: 1 },
      // The certificate list is six days old against a reading every 6 hours: a real delay.
      certificates: {
        asOf: AT,
        passSeconds: 300,
        stale: true,
        sources: [
          { source: 'settings', asOf: AT, passSeconds: 300, stale: false },
          { source: 'certificate_list', asOf: EARLIER, passSeconds: 21_600, stale: true },
          { source: 'connection_test', asOf: TESTED, passSeconds: 86_400, stale: false },
        ],
        notKnown: 5,
      },
      findings: { asOf: AT, passSeconds: 3600, stale: false, notKnown: 0 },
      changes: { asOf: AT, passSeconds: 300, stale: false, notKnown: 0 },
      people: { asOf: AT, passSeconds: 300, stale: false, notKnown: 0 },
      // M35 F1: channel-3 has no stored revision, so Fivo cannot say.
      backups: { asOf: AT, passSeconds: 300, stale: false, notKnown: 1 },
    },
    groups: [
      { id: 'group:group-a', groupId: 'group-a', name: 'group-a', channelCount: 3 },
      { id: 'group:group-b', groupId: 'group-b', name: 'group-b', channelCount: 1 },
    ],
    channels: [
      {
        id: channel(1),
        channelRowId: id(1),
        name: 'channel-1',
        enabled: true,
        group: 'group:group-b',
        state: 'STARTED',
        linksMayBeIncomplete: false,
        depth: null,
        connectionCount: 4,
        facts: {
          patientData: carries,
          findings: noFindings,
          changes: {
            saves: { state: 'known', count: 2, lastAt: EARLIER },
            addresses: noAddressChange,
          },
          people: {
            owner: { userId: id(201), name: 'Made-up Owner' },
            changedBy: {
              state: 'known',
              actors: [
                {
                  kind: 'agent',
                  id: id(301),
                  engineUserNumber: null,
                  name: 'agent-one',
                  saves: 1,
                  lastAt: EARLIER,
                },
                {
                  kind: 'engine_user',
                  id: null,
                  engineUserNumber: 4,
                  name: 'made-up-user',
                  saves: 1,
                  lastAt: '2026-12-18T08:00:00.000Z',
                },
              ],
              count: 2,
              savesWithoutPerson: 0,
            },
          },
          backups: { state: 'current', lastAt: EARLIER, revision: 7 },
        },
      },
      {
        id: channel(2),
        channelRowId: id(2),
        name: 'channel-2',
        enabled: true,
        group: 'group:group-a',
        state: 'STARTED',
        linksMayBeIncomplete: true,
        depth: null,
        connectionCount: 4,
        facts: {
          patientData: carries,
          findings: {
            state: 'known',
            open: 1,
            excepted: 0,
            highestSeverity: 'high',
            findings: [
              { id: id(401), checkId: 'tls.plaintext_phi', severity: 'high', state: 'open' },
            ],
          },
          changes: {
            saves: { state: 'known', count: 0, lastAt: null },
            addresses: { state: 'known', count: 1, newCount: 1, lastAt: EARLIER },
          },
          people: nobody,
          // Saved on the engine since its backup of revision 4.
          backups: { state: 'changed', lastAt: EARLIER, revision: 4, channelRevision: 5 },
        },
      },
      {
        id: channel(3),
        channelRowId: id(3),
        name: 'channel-3',
        enabled: false,
        group: 'group:group-a',
        state: 'STOPPED',
        linksMayBeIncomplete: true,
        depth: null,
        connectionCount: 4,
        facts: {
          patientData: notSaid,
          findings: noFindings,
          changes: {
            saves: { state: 'not_known' },
            addresses: { state: 'not_known' },
          },
          people: { owner: null, changedBy: { state: 'not_known' } },
          backups: { state: 'not_known', lastAt: null },
        },
      },
      {
        id: channel(4),
        channelRowId: id(4),
        name: 'channel-4',
        enabled: true,
        group: 'group:group-a',
        state: null,
        linksMayBeIncomplete: false,
        depth: null,
        connectionCount: 0,
        facts: {
          patientData: doesNot,
          findings: noFindings,
          changes: quiet,
          people: nobody,
          backups: { state: 'none' },
        },
      },
    ],
    places: [
      {
        id: `place:${id(12)}`,
        kind: 'network',
        scheme: 'tcp',
        host: '203.0.113.10',
        port: 6661,
        hostShown: true,
        visibility: 'not_visible_to_fivo',
        depth: null,
        connectionCount: 1,
      },
      {
        id: `place:${id(13)}`,
        kind: 'network',
        scheme: 'https',
        host: null,
        port: 443,
        hostShown: false,
        visibility: 'not_visible_to_fivo',
        depth: null,
        connectionCount: 1,
      },
    ],
    connections: [
      {
        id: `c:${id(10)}`,
        from: { kind: 'unknown_sender' },
        to: {
          kind: 'channel',
          object: channel(1),
          connectorId: id(10),
          metaDataId: 0,
          connectorName: 'Source',
          connectorEnabled: true,
        },
        rule: 'connector',
        certainty: 'certain',
        transport: 'TCP Listener',
        active: true,
        facts: {
          encryption: {
            state: 'encrypted',
            restsOn: 'probe',
            at: AT,
            setting: 'on',
            probe: 'encrypted',
            differs: false,
          },
          patientData: carries,
          certificates: {
            sender: null,
            receiver: {
              presents: {
                state: 'known',
                certificates: [
                  {
                    certificateId: id(501),
                    alias: 'lab-inbound',
                    fingerprintSha256: 'ab'.repeat(32),
                    notAfter: '2027-02-09T12:00:00.000Z',
                    daysLeft: 45,
                  },
                ],
                count: 1,
              },
              trusts: {
                state: 'known',
                // The settings name an alias no stored certificate of the engine has.
                certificates: [
                  {
                    certificateId: null,
                    alias: 'made-up-partner-ca',
                    fingerprintSha256: null,
                    notAfter: null,
                    daysLeft: null,
                  },
                ],
                count: 1,
                cut: false,
                systemTrust: 'counts',
              },
              clientCertificate: 'not_known',
            },
            daysLeft: 45,
          },
          findings: noFindings,
          changes: {
            saves: { state: 'known', count: 2, lastAt: EARLIER },
            addresses: noAddressChange,
          },
        },
      },
      {
        id: `c:${id(11)}:${id(20)}`,
        from: {
          kind: 'channel',
          object: channel(1),
          connectorId: id(11),
          metaDataId: 1,
          connectorName: 'To channel-2',
          connectorEnabled: true,
        },
        to: {
          kind: 'channel',
          object: channel(2),
          connectorId: id(20),
          metaDataId: 0,
          connectorName: 'Source',
          connectorEnabled: true,
        },
        rule: 'channel_writer',
        certainty: 'certain',
        transport: 'Channel Writer',
        active: true,
        facts: {
          encryption: {
            state: 'not_applicable',
            restsOn: 'nothing',
            at: null,
            setting: 'not_applicable',
            probe: 'none',
            differs: false,
          },
          patientData: carries,
          certificates: { sender: endNotKnown, receiver: endNotKnown, daysLeft: null },
          findings: noFindings,
          changes: {
            saves: { state: 'known', count: 2, lastAt: EARLIER },
            addresses: noAddressChange,
          },
        },
      },
      {
        // The loop: channel-2 routes back to channel-1.
        id: `c:${id(21)}:${id(10)}`,
        from: {
          kind: 'channel',
          object: channel(2),
          connectorId: id(21),
          metaDataId: 1,
          connectorName: 'Back to channel-1',
          connectorEnabled: true,
        },
        to: {
          kind: 'channel',
          object: channel(1),
          connectorId: id(10),
          metaDataId: 0,
          connectorName: 'Source',
          connectorEnabled: true,
        },
        rule: 'port',
        through: objectId('a1'),
        certainty: 'likely',
        transport: 'TCP Sender',
        active: true,
        facts: {
          encryption: {
            state: 'not_known',
            restsOn: 'nothing',
            at: null,
            setting: 'absent',
            probe: 'none',
            differs: false,
          },
          patientData: carries,
          certificates: { sender: endNotKnown, receiver: endNotKnown, daysLeft: null },
          findings: noFindings,
          changes: quiet,
        },
      },
      {
        // The second connection between the same two channels.
        id: `c:${id(14)}:${id(20)}`,
        from: {
          kind: 'channel',
          object: channel(1),
          connectorId: id(14),
          metaDataId: 2,
          connectorName: 'Copy to channel-2',
          connectorEnabled: false,
        },
        to: {
          kind: 'channel',
          object: channel(2),
          connectorId: id(20),
          metaDataId: 0,
          connectorName: 'Source',
          connectorEnabled: true,
        },
        rule: 'channel_writer',
        certainty: 'certain',
        transport: 'Channel Writer',
        active: false,
        facts: {
          encryption: {
            state: 'not_applicable',
            restsOn: 'nothing',
            at: null,
            setting: 'not_applicable',
            probe: 'none',
            differs: false,
          },
          patientData: carries,
          certificates: { sender: endNotKnown, receiver: endNotKnown, daysLeft: null },
          findings: noFindings,
          changes: {
            saves: { state: 'known', count: 2, lastAt: EARLIER },
            addresses: noAddressChange,
          },
        },
      },
      {
        id: `c:${id(12)}`,
        from: {
          kind: 'channel',
          object: channel(2),
          connectorId: id(12),
          metaDataId: 2,
          connectorName: 'To the lab',
          connectorEnabled: true,
        },
        to: { kind: 'place', object: `place:${id(12)}` },
        rule: 'connector',
        certainty: 'certain',
        transport: 'TCP Sender',
        active: true,
        facts: {
          encryption: {
            state: 'not_encrypted',
            restsOn: 'probe',
            at: AT,
            setting: 'on',
            probe: 'not_encrypted',
            differs: true,
          },
          patientData: carries,
          certificates: { sender: endNotKnown, receiver: endNotKnown, daysLeft: null },
          findings: {
            state: 'known',
            open: 1,
            excepted: 0,
            highestSeverity: 'high',
            findings: [
              { id: id(401), checkId: 'tls.plaintext_phi', severity: 'high', state: 'open' },
            ],
          },
          changes: {
            saves: { state: 'known', count: 0, lastAt: null },
            addresses: { state: 'known', count: 1, newCount: 1, lastAt: EARLIER },
          },
        },
      },
      {
        id: `c:${id(13)}`,
        from: {
          kind: 'channel',
          object: channel(3),
          connectorId: id(13),
          metaDataId: 1,
          connectorName: 'To the portal',
          connectorEnabled: true,
        },
        to: { kind: 'place', object: `place:${id(13)}` },
        rule: 'connector',
        certainty: 'certain',
        transport: 'HTTP Sender',
        active: false,
        facts: {
          encryption: {
            state: 'not_known',
            restsOn: 'nothing',
            at: null,
            setting: 'not_known',
            probe: 'no_answer',
            differs: false,
          },
          patientData: notSaid,
          certificates: { sender: endNotKnown, receiver: null, daysLeft: null },
          findings: noFindings,
          changes: { saves: { state: 'not_known' }, addresses: { state: 'not_known' } },
        },
      },
      {
        id: `c:${id(15)}:${id(90)}`,
        from: {
          kind: 'channel',
          object: channel(3),
          connectorId: id(15),
          metaDataId: 2,
          connectorName: 'To engine-south',
          connectorEnabled: true,
        },
        to: {
          kind: 'other_engine',
          engineId: id(101),
          engineName: 'engine-south',
          channelRowId: id(9),
          channelName: 'channel-9',
          connectorId: id(90),
          metaDataId: 0,
          connectorName: 'Source',
          connectorEnabled: true,
        },
        rule: 'engine_address',
        certainty: 'likely',
        transport: 'TCP Sender',
        active: false,
        facts: {
          encryption: {
            state: 'not_known',
            restsOn: 'nothing',
            at: null,
            setting: 'not_known',
            probe: 'none',
            differs: false,
          },
          patientData: notSaid,
          certificates: { sender: endNotKnown, receiver: endNotKnown, daysLeft: null },
          findings: noFindings,
          changes: { saves: { state: 'not_known' }, addresses: { state: 'not_known' } },
        },
      },
      {
        id: `c:${id(16)}`,
        from: {
          kind: 'channel',
          object: channel(3),
          connectorId: id(16),
          metaDataId: 3,
          connectorName: 'To another facility',
          connectorEnabled: true,
        },
        to: { kind: 'out_of_reach' },
        rule: 'engine_address',
        certainty: 'likely',
        transport: 'TCP Sender',
        active: false,
        facts: {
          encryption: {
            state: 'encrypted',
            restsOn: 'setting',
            at: AT,
            setting: 'on',
            probe: 'none',
            differs: false,
          },
          patientData: notSaid,
          certificates: { sender: endNotKnown, receiver: null, daysLeft: null },
          findings: noFindings,
          changes: { saves: { state: 'not_known' }, addresses: { state: 'not_known' } },
        },
      },
      {
        id: `c:${id(17)}`,
        from: {
          kind: 'channel',
          object: channel(3),
          connectorId: id(17),
          metaDataId: 4,
          connectorName: 'Route by variable',
          connectorEnabled: true,
        },
        to: { kind: 'unresolved', reason: 'variable_target', target: '${routeTo}' },
        rule: 'channel_writer',
        certainty: 'certain',
        transport: 'Channel Writer',
        active: false,
        facts: {
          encryption: {
            state: 'not_applicable',
            restsOn: 'nothing',
            at: null,
            setting: 'not_applicable',
            probe: 'none',
            differs: false,
          },
          patientData: notSaid,
          certificates: { sender: endNotKnown, receiver: null, daysLeft: null },
          findings: noFindings,
          changes: { saves: { state: 'not_known' }, addresses: { state: 'not_known' } },
        },
      },
    ],
    // M35 O1: every source and destination once. Channel-2 sends to the port channel-1 listens
    // on: that connection goes through the engine's own address, which both use.
    objects: [
      {
        ...object('a1', 'network'),
        host: 'localhost',
        port: 6661,
        channelCount: 2,
        connectorCount: 2,
      },
      { ...object('a2', 'network'), host: '203.0.113.10', port: 6661 },
      { ...object('a3', 'network'), host: 'south.example.invalid', port: 7771 },
      // An end out of reach: nothing is said of its address either.
      { ...object('a4', 'network'), state: 'not_known' },
      { ...object('a5', 'not_found'), state: 'variable', variable: 'routeTo' },
      { ...object('a7', 'network'), state: 'sender_not_known', port: 6661 },
      // The reader is not shown this address: its id is a row id.
      {
        ...object('a6', 'web'),
        id: `place:${id(13)}`,
        addressShown: false,
        port: 443,
        scheme: 'https',
      },
    ],
    uses: [
      use(1, 10, 0, 'Source', 'TCP Listener', objectId('a1'), [`c:${id(21)}:${id(10)}`]),
      use(1, 10, 0, 'Source', 'TCP Listener', objectId('a7'), [`c:${id(10)}`]),
      use(1, 11, 1, 'To channel-2', 'Channel Writer', channel(2), [`c:${id(11)}:${id(20)}`]),
      use(1, 14, 2, 'Copy to channel-2', 'Channel Writer', channel(2), [`c:${id(14)}:${id(20)}`]),
      use(2, 20, 0, 'Source', 'Channel Reader', channel(1), [
        `c:${id(11)}:${id(20)}`,
        `c:${id(14)}:${id(20)}`,
      ]),
      use(2, 21, 1, 'Back to channel-1', 'TCP Sender', objectId('a1'), [`c:${id(21)}:${id(10)}`]),
      use(2, 12, 2, 'To the lab', 'TCP Sender', objectId('a2'), [`c:${id(12)}`]),
      use(3, 13, 1, 'To the portal', 'HTTP Sender', `place:${id(13)}`, [`c:${id(13)}`]),
      use(3, 15, 2, 'To engine-south', 'TCP Sender', objectId('a3'), [`c:${id(15)}:${id(90)}`]),
      use(3, 16, 3, 'To another facility', 'TCP Sender', objectId('a4'), [`c:${id(16)}`]),
      use(3, 17, 4, 'Route by variable', 'Channel Writer', objectId('a5'), [`c:${id(17)}`]),
    ],
    summary: {
      channels: 4,
      connections: 9,
      places: 2,
      patientDataNotEncrypted: {
        count: 1,
        connections: [
          {
            connectionId: `c:${id(12)}`,
            channelRowId: id(2),
            channelName: 'channel-2',
            metaDataId: 2,
            connectorName: 'To the lab',
          },
        ],
      },
      // The two of channel-3, which is switched off, are left out and counted in `switchedOff`.
      patientDataEncryptionNotKnown: {
        count: 1,
        connections: [
          {
            connectionId: `c:${id(21)}:${id(10)}`,
            channelRowId: id(2),
            channelName: 'channel-2',
            metaDataId: 1,
            connectorName: 'Back to channel-1',
          },
        ],
      },
      switchedOff: {
        patientDataNotEncrypted: 0,
        patientDataEncryptionNotKnown: 2,
        encryptionNotKnown: 2,
      },
      linksMayBeIncomplete: {
        count: 2,
        channels: [
          { channelRowId: id(2), channelName: 'channel-2' },
          { channelRowId: id(3), channelName: 'channel-3' },
        ],
      },
    },
    cut: { reasons: [], channels: 0, connections: 0, places: 0, objects: 0, uses: 0 },
  },
};
