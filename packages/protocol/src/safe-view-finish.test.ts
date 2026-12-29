import { describe, expect, it } from 'vitest';
import { holdsDisguise, safeText } from './safe-view';
import type { SafeKind } from './safe-view';
import { SAFE_VIEW_INVENTORY } from './safe-view-inventory';
import { leaksIn, needles, plantForms, PLANTS } from './safe-view-plants';
import { SET_KINDS } from './safe-view-sets';

// M30 L1, the last part (openspec/changes/m30-agent-data-filter, tasks 7.x): characters that
// disguise a value, times an engine made, values from a small set, connector names. Every
// value here is made up.

const print = (text: string): void => {
  process.stdout.write(`${text}\n`);
};
const TEXT_KINDS = ['name', 'label', 'text', 'host', 'code'] as const;
const ALL_KINDS: readonly SafeKind[] = [...TEXT_KINDS, ...SET_KINDS];
const seen = (value: string, kind: SafeKind): string => safeText(value, kind).text;

/** A text as a reader could put it back together: marks and invisible characters gone, digits ASCII. */
const undisguised = (text: string): string =>
  text
    .normalize('NFKD')
    .replace(/[\p{C}\p{M}\p{Z}]/gu, '')
    .replace(/\p{Nd}/gu, (digit) => {
      for (let zero = digit.codePointAt(0) ?? 0, n = 0; n < 10; n++, zero--)
        if (!/\p{Nd}/u.test(String.fromCodePoint(zero - 1))) return String(n);
      return digit;
    });

const HOSTILE: readonly (readonly [string, string])[] = [
  ['Arabic-Indic digits', 'Lab \u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668\u0669'],
  ['full-width digits', 'Lab \uff11\uff12\uff13\uff14\uff15\uff16\uff17\uff18\uff19'],
  ['zero-width space', 'Lab 123\u200b456\u200b789'],
  ['soft hyphen', 'Lab 12\u00ad34\u00ad56\u00ad78'],
  ['combining marks', 'Lab 1\u03012\u03013\u03014\u03015\u03016\u03017'],
  ['bidi override', 'Lab \u202e987654321\u202c'],
  ['control characters', 'Lab 123\u0000456\u0001789'],
  ['no-break space', 'Lab 555\u00a0010\u00a01234'],
  ['tab', 'Lab 555\t010\t1234'],
  ['circled digits', 'Lab \u2460\u2461\u2462\u2463\u2464\u2465\u2466\u2467\u2468'],
];

/** Ways to cut or re-spell a value so that a shape made for ASCII does not see it. */
const DISGUISES: readonly (readonly [string, (value: string) => string])[] = [
  ['zero-width space', (v) => [...v].join('\u200b')],
  ['zero-width joiner', (v) => [...v].join('\u200d')],
  ['soft hyphen', (v) => [...v].join('\u00ad')],
  ['word joiner', (v) => [...v].join('\u2060')],
  ['combining mark', (v) => [...v].join('\u0301')],
  ['control character', (v) => [...v].join('\u0001')],
  ['delete character', (v) => [...v].join('\u007f')],
  ['no-break space', (v) => [...v].join('\u00a0')],
  ['bidi override', (v) => `\u202e${v}\u202c`],
  ['Arabic-Indic digits', (v) => v.replace(/\d/g, (d) => String.fromCodePoint(0x660 + Number(d)))],
  ['full-width digits', (v) => v.replace(/\d/g, (d) => String.fromCodePoint(0xff10 + Number(d)))],
  [
    'mathematical digits',
    (v) => v.replace(/\d/g, (d) => String.fromCodePoint(0x1d7ce + Number(d))),
  ],
];

describe('characters that disguise a value', () => {
  it('hides ten hostile values in every kind', () => {
    for (const kind of TEXT_KINDS) {
      for (const [what, raw] of HOSTILE) {
        const value = kind === 'code' ? `var n = ${raw.slice(4)};` : raw;
        const shown = seen(value, kind);
        print(`hostile | ${kind} | ${what} | ${JSON.stringify(value)} | ${JSON.stringify(shown)}`);
        expect(shown, `${kind} ${what}`).not.toMatch(/\d/u);
        expect(shown.replace(/[\t ]/g, ''), `${kind} ${what}`).not.toMatch(/[\p{N}\p{Cf}\p{M}]/u);
        expect(shown, `${kind} ${what}`).toContain('[[hidden:');
      }
    }
  });

  it('carries no planted value through any kind, in any disguise', () => {
    let tried = 0;
    const values = [...new Set([...needles(), ...PLANTS.flatMap((plant) => plantForms(plant))])];
    for (const value of values) {
      for (const [what, disguise] of DISGUISES) {
        const hostile = disguise(value);
        if (hostile === value) continue;
        for (const kind of ALL_KINDS) {
          for (const text of [hostile, `ADT ${hostile} feed`]) {
            const shown = seen(
              // In code a bare word is an identifier (a person's name as one is the recorded limit):
              // the value stands bare only when it holds no letter.
              kind === 'code'
                ? `var n = '${text}';${/[A-Za-z]/.test(value) ? '' : ` var m = ${hostile};`}`
                : text,
              kind,
            );
            tried++;
            expect(leaksIn(undisguised(shown)), `${kind} ${what} ${JSON.stringify(shown)}`).toEqual(
              [],
            );
            expect(shown.includes(hostile), `${kind} ${what}`).toBe(false);
          }
        }
      }
    }
    print(`disguised plants tried: ${tried}; shown: 0`);
    expect(tried).toBeGreaterThan(5000);
  });

  it('hides a number cut in short groups by plain signs beside a word', () => {
    for (const kind of ['label', 'text', 'host'] as const) {
      expect(seen('mrn-123-456-789', kind)).not.toMatch(/\d/);
      expect(seen('PID-884-012-7', kind)).not.toMatch(/\d/);
    }
    expect(seen('PID-3.1', 'label')).toBe('PID-3.1');
  });

  it('still shows letters outside ASCII and an IPv4 address in the name of a thing', () => {
    for (const name of ['Labor Z\u00fcrich ADT', 'P\u0159\u00edjem ORU', '\u691c\u67fb ADT'])
      expect(seen(name, 'name')).toBe(name);
    expect(holdsDisguise('Labor Z\u00fcrich ADT')).toBe(false);
    expect(seen('LIS 192.0.2.44:6661', 'name')).toBe('LIS 192.0.2.44:6661');
    expect(seen('LIS 192.0.2.44', 'name')).toBe('LIS 192.0.2.44');
    // Not an address: a part over 255, a leading zero, a fifth part.
    for (const name of ['Call 555.010.12.34', 'Call 061.234.56.78', 'N 1.2.3.4.5.6.7.8'])
      expect(seen(name, 'name'), name).toContain('[[hidden:');
  });
});

/** A date of birth, a phone number and a person's name, as a person could type them. */
const PERSONAL = [
  '1947-03-29',
  '03/29/1947',
  '29.03.1947',
  '29.03.47',
  '3.29.47',
  '19470329',
  '1947-03-29 10:00:00',
  'March 29, 1947',
  '555-010-1234',
  '(555) 010-1234',
  '555.010.1234',
  '+1 555 010 1234',
  'Quorvath Zimbleton',
  'Zimbleton',
  'ZIMBLETON^QUORVATH',
];

describe('values from a small set and times an engine made', () => {
  it('shows a time only in a strict form with a year from 2000 on', () => {
    const forms = [
      '2024-07-11',
      '2026-12-09 02:00',
      '2026-12-10 10:00:00',
      '2026-12-10 10:00:00.000',
      '2026-12-24 10:00:00,123',
      '2026-12-24T10:00:00Z',
      '2026-12-24T10:00:00.123Z',
      '2026-12-24T10:00:00.000+0000',
      '2026-12-24T10:00:00-05:00',
    ];
    for (const form of forms) expect(seen(form, 'time'), form).toBe(form);
    const not = [
      '1999-12-31 23:59:59',
      '1947-03-29',
      '2026-13-01',
      '2026-12-32',
      '2026-12-24 24:00:00',
      '2026-12-24 10:00:00 Zimbleton',
      'born 2026-12-24',
      '2026-12-24 10:00:00,123 555-010-1234',
      '12/24/2026',
      '20261224',
      ' 2026-12-24',
    ];
    for (const value of not) expect(seen(value, 'time'), value).not.toMatch(/\d{2}/);
  });

  it('uses the kind time for the times of an engine only', () => {
    const fields = Object.entries(SAFE_VIEW_INVENTORY).flatMap(([scope, listed]) =>
      Object.entries(listed)
        .filter(([, kind]) => kind === 'time')
        .map(([path]) => `${scope} ${path}`),
    );
    expect(fields.sort()).toEqual([
      'fivo_get_connection_logs result.logs[].at',
      'fivo_get_pruner_status result.last_run',
      'fivo_get_pruner_status result.next_run',
      'fivo_get_server_details result.build_date',
      'fivo_get_server_log result.lines[].at',
      'read.connection_logs logs[].at',
      'read.pruner_status last_run',
      'read.pruner_status next_run',
      'read.server_details build_date',
      'read.server_log lines[].at',
    ]);
  });

  it('hides a date of birth, a phone number and a person\u2019s name in every such kind', () => {
    for (const kind of SET_KINDS) {
      for (const value of [...PERSONAL, ...PLANTS.flatMap((plant) => plantForms(plant))]) {
        const shown = seen(value, kind);
        expect(leaksIn(shown), `${kind} ${value}`).toEqual([]);
        expect(shown, `${kind} ${value}`).toContain('[[hidden:');
        expect(shown, `${kind} ${value}`).not.toMatch(
          /1947|\d{2}.\d{2}.47|0329|1234|imbleton|uorvath/i,
        );
      }
    }
  });

  it('shows a version of digits and dots, never a date or a number cut by dots', () => {
    for (const value of ['4.5.2', '0.1.39', '0.1.40', '17.0.9', '15.4', 'v4.4.0', '10.0.26300'])
      expect(seen(value, 'version'), value).toBe(value);
    for (const value of ['1.1.39', '12.3.1961', '123.45.6789', '8840.127', '88.40.127.1.2'])
      expect(seen(value, 'version'), value).toContain('[[hidden:');
  });
});

describe('connector names', () => {
  const CONNECTOR_FIELDS = [
    'read.error_messages messages[].connector',
    'read.message_list messages[].connectors[].connector',
    'read.message_content connectors[].connector',
    'fivo_list_error_messages result.messages[].connector',
    'fivo_list_messages result.messages[].connectors[].connector',
    'fivo_get_message_content result.connectors[].connector',
    'read.channel_details destinations[].name',
    'read.channel_details source.name',
    'fivo_list_channel_links links[].from.connectorName',
    'fivo_phi_flow_map engines[].nodes[].name',
    'fivo_evidence_pack list.rows[].name',
  ];
  it('are names of things in every field that holds one', () => {
    for (const field of CONNECTOR_FIELDS) {
      const [scope = '', path = ''] = field.split(' ');
      expect(SAFE_VIEW_INVENTORY[scope]?.[path], field).toBe('name');
    }
    // These can hold something else (a person, an expression, a place): the strict rule stays.
    expect(SAFE_VIEW_INVENTORY.fivo_evidence_pack?.['list.rows[].targetName']).toBe('label');
    expect(SAFE_VIEW_INVENTORY.fivo_list_channel_links?.['unknown[].target']).toBe('label');
    expect(SAFE_VIEW_INVENTORY.fivo_phi_flow_map?.['engines[].nodes[].target']).toBe('label');
  });
  it('show their words and hide a date of birth and a phone number', () => {
    expect(seen('To LIS HL7 Sender', 'name')).toBe('To LIS HL7 Sender');
    expect(seen('Destination 1', 'name')).toBe('Destination 1');
    for (const value of [
      'To LIS 1947-03-29',
      'To LIS 03/29/1947',
      'Fax 555-010-1234',
      'To 19470329',
    ])
      expect(seen(value, 'name'), value).not.toMatch(/1947|0329|1234/);
  });
});

/** Every field that is a `label` or of a small set, by group, with what a normal engine sends. */
const GROUPS: readonly (readonly [string, RegExp, readonly string[]])[] = [
  [
    'times of the engine',
    /(logs|lines)\[\]\.at$|(last|next)_run$|build_date$/,
    ['2026-12-24 10:00:00,123', '2026-12-09 02:00', '2024-07-11'],
  ],
  [
    'states',
    /[ .]state$|(from|to)State$|(initial|current)_state$|logs\[\]\.event$|messages\[\]\.status$|server_details (result\.)?status$/,
    ['STARTED', 'DEPLOYING', 'Not running', 'CONNECTED', 'ERROR', 'running'],
  ],
  // M38 C0b: before the groups below, whose ends some of these paths share.
  [
    'names of the properties of a connector',
    /(settings|not_shown)\[\]\.property$/,
    ['queueBufferSize', 'pollConnectorProperties.pollingType', 'zimbletonOption'],
  ],
  [
    'settings a person chooses from',
    /settings\[\]\.setting$|document_type$/,
    ['AFTER_PROCESSING', 'UTF-8', 'application/json', '0 0/15 * * * ?', 'pdf', 'Zimbleton'],
  ],
  [
    'short texts of a setting',
    /settings\[\]\.(label|key)$/,
    ['Content-Type', '${responseHeaders}', 'Zimbleton', '***masked***'],
  ],
  [
    'data types',
    /data_type$|data_types\[\]\.type$/,
    ['HL7V2', 'HL7V3', 'XML', 'EDI/X12', 'NCPDP', 'RAW'],
  ],
  [
    'connector types',
    /(source|destinations\[\])\.type$|connector_type$|connector_settings (result\.)?type$/,
    ['TCP Listener', 'Channel Writer', 'Source: TCP Listener', 'Destination: HTTP Sender'],
  ],
  [
    'step and template types',
    /(filter|transformer)\[\]\.type$|code_templates? (result\.)?(templates\[\]\.)?type$/,
    ['JavaScript', 'Mapper', 'Message Builder', 'FUNCTION', 'DRAG_AND_DROP_CODE'],
  ],
  [
    'products',
    /[ .]product$|database\.(type|version)$|os\.(name|arch)$|[ .]jvm$|gateways\[\]\.os$/,
    [
      'derby',
      'postgres',
      'PostgreSQL 15.4 (Debian 15.4-1)',
      'Linux',
      'Windows Server 2022',
      'amd64',
      'OpenJDK 64-Bit Server VM 17.0.9',
      'mirth',
      'win32',
    ],
  ],
  [
    'algorithms',
    /tls\[\]\.version$|[aA]lgorithm$/,
    ['AES/CBC/PKCS5Padding', 'PBKDF2WithHmacSHA256', 'SHA256', 'TLSv1.2', 'RSA', 'SHA256withRSA'],
  ],
  [
    'versions',
    /[vV]ersion(Before|After)?$/,
    ['4.5.2', '4.4.0', '0.1.39', '0.1.40', '5.15.0-91-generic', '10.0'],
  ],
  ['time zones', /time_zone$|timeZone$/, ['America/New_York', 'UTC', 'Europe/Zurich']],
  [
    'ids',
    /[ .](commandId|engineId|channelId|channel_id|server_id|serverId|id|attachment_id|mirthChannelId|connectorId|targetId|actorId)$|(Ids|_ids|depends_on|enabled|disabled)\[\]$/,
    ['7c9e6679-7425-40de-944b-e07fc1f90ae7', '1'],
  ],
  [
    'keys of a map',
    /\{key\}$|\.key$/,
    ['patientId', 'mirth_source', 'responseStatus', 'http.port'],
  ],
  [
    'people and users',
    /[uU]sername$|(first|last)Name$|createdBy$|signedBy$|(approver|user)Name$|engineUser\.name$|partners\[\]\.name$|targetName$|actors\[\]\.name$|owner\.name$/,
    ['admin', 'jsmith', 'Quorvath Zimbleton'],
  ],
  [
    'names of steps and columns',
    /(filter|transformer|metadata_columns)\[\]\.name$/,
    ['Set patient class', 'SOURCE', 'Filter by event type'],
  ],
  [
    'column types and attachment types',
    /metadata_columns\[\]\.type$|attachments\[\]\.type$|attachment type$/,
    ['STRING', 'TIMESTAMP', 'application/pdf', 'DICOM'],
  ],
  [
    'log levels and loggers',
    /\.level$|\.logger$/,
    ['INFO', 'ERROR', 'INFORMATION', 'com.mirth.connect.server.Mirth'],
  ],
  [
    'event names, triggers and types',
    /events\[\]\.name$|trigger$|(action|error)_types\[\]$|passes\[\]\.plugin$/,
    ['Deploy channels', 'Login', 'default_trigger', 'EMAIL', 'Any', 'Source Connector'],
  ],
  [
    'the engine family and the trust label of an agent',
    /family$|trustLevel$/,
    ['mirth', 'oie', 'standard', 'read_only', 'zimbleton'],
  ],
  ['tags and the environment', /tags\[\]$|environment(Name)?$/, ['production', 'lab', 'Test']],
  [
    'rows of the evidence pack and places',
    /list\.rows\[\]\.(ruleName|source|target)$|unknown\[\]\.target$|nodes\[\]\.target$|(from|to)\.target$|objects\[\]\.variable$/,
    ['Access is reviewed', 'engine', '${lisHost}'],
  ],
];

// The leak run (task 6.8) found it: an embedded document pasted into a script outside a literal.
describe('a base64 run in code', () => {
  it('is one marker; the long names of real code stay', () => {
    const document = 'JVBERi0xLjQKJcfsj6IKNSAwIG9iago8PC9MZW5ndGg';
    expect(seen(document, 'code')).toBe('[[hidden:text]]');
    expect(seen(`var a = 1;\n${document}\nreturn a;`, 'code')).toBe(
      'var a = 1;\n[[hidden:text]]\nreturn a;',
    );
    // Base64 of plain text, as a name.
    expect(
      seen(Buffer.from('Quorvath Zimbleton 1947').toString('base64').replace(/=+$/, ''), 'code'),
    ).toBe('[[hidden:text]]');
    for (const name of [
      'destinationConnectorResponseTransformerMap',
      'getAttachmentsByMessageId',
      'globalChannelMapLookupTable',
      'convertHL7v2MessageToXml',
      'channelMap',
    ])
      expect(seen(`${name}();`, 'code'), name).toBe(`${name}();`);
  });
});

describe('the fields that are a label or of a small set', () => {
  it('are each in a group, with what an agent sees of a normal engine', () => {
    const kinds = new Set<string>(['label', ...SET_KINDS]);
    const fields = Object.entries(SAFE_VIEW_INVENTORY).flatMap(([scope, listed]) =>
      Object.entries(listed)
        .filter(([, kind]) => kinds.has(kind))
        .map(([path, kind]) => ({ scope, path, kind })),
    );
    expect(fields.length).toBeGreaterThan(300);
    const used = new Map<string, Map<string, number>>();
    for (const field of fields) {
      const group = GROUPS.find(([, paths]) => paths.test(`${field.scope} ${field.path}`));
      expect(group, `${field.scope} ${field.path} is in no group`).toBeDefined();
      const counts = used.get(group?.[0] ?? '') ?? new Map<string, number>();
      counts.set(field.kind, (counts.get(field.kind) ?? 0) + 1);
      used.set(group?.[0] ?? '', counts);
    }
    for (const [name, , typical] of GROUPS) {
      for (const [kind, count] of used.get(name) ?? []) {
        const row = typical.map((value) => `${value} -> ${seen(value, kind as SafeKind)}`);
        print(`table | ${name} | ${kind} | ${count} fields | ${row.join(' ; ')}`);
      }
    }
    // What an agent needs of a normal engine is shown whole.
    const whole: readonly (readonly [SafeKind, string])[] = [
      ['state', 'DEPLOYING'],
      ['label', 'mirth'],
      ['label', 'oie'],
      ['label', 'standard'],
      ['label', 'read_only'],
      ['data_type', 'HL7V2'],
      ['data_type', 'HL7V3'],
      ['data_type', 'EDI/X12'],
      ['data_type', 'NCPDP'],
      ['product', 'derby'],
      ['product', 'Linux'],
      ['product', 'amd64'],
      ['product', 'OpenJDK 64-Bit Server VM 17.0.9'],
      ['product', 'Windows Server 2022'],
      ['product', 'PostgreSQL 15.4 (Debian 15.4-1)'],
      ['zone', 'America/New_York'],
      ['algorithm', 'PBKDF2WithHmacSHA256'],
      ['algorithm', 'AES/CBC/PKCS5Padding'],
      ['version', '0.1.39'],
      ['version', '0.1.40'],
      ['connector_type', 'Source: TCP Listener'],
      ['step_type', 'DRAG_AND_DROP_CODE'],
      ['time', '2026-12-24 10:00:00,123'],
    ];
    for (const [kind, value] of whole) expect(seen(value, kind), `${kind} ${value}`).toBe(value);
  });
});
