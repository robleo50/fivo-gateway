/**
 * M30 L1: the made-up patients of the leak tests. Nobody real: the names are invented words,
 * the numbers are invented, the addresses use reserved names (example.invalid, 555-01xx).
 * `atoms` are the pieces no answer, log line or row an agent can reach may hold, in any
 * case, URL-encoded or as base64.
 */
export interface Plant {
  /** The kind of personal detail (the Safe view list). */
  detail: string;
  value: string;
  atoms: readonly string[];
}

export const PLANTS: readonly Plant[] = [
  { detail: 'name', value: 'Quorvath Zimbleton', atoms: ['Quorvath', 'Zimbleton'] },
  { detail: 'name', value: 'ZIMBLETON^QUORVATH^T', atoms: ['Quorvath', 'Zimbleton'] },
  {
    detail: 'address',
    value: '4417 Marrowgate Crescent, Velmstead, OH 44999',
    atoms: ['4417', 'Marrowgate', 'Velmstead', '44999'],
  },
  { detail: 'phone', value: '(555) 010-4477', atoms: ['010-4477', '0104477'] },
  { detail: 'fax', value: '+1 555 010 4478', atoms: ['4478'] },
  {
    detail: 'e-mail',
    value: 'quorvath.zimbleton@example.invalid',
    atoms: ['quorvath.zimbleton', '@example'],
  },
  {
    detail: 'web address',
    value: 'https://social.example.invalid/u/quorvathz',
    atoms: ['quorvathz', 'social.example'],
  },
  { detail: 'date of birth', value: '1947-03-29', atoms: ['1947-03-29', '1947'] },
  { detail: 'date of birth', value: '03/29/1947', atoms: ['03/29/1947'] },
  { detail: 'date of service', value: '20261103', atoms: ['20261103'] },
  { detail: 'age', value: '93 years', atoms: ['93'] },
  { detail: 'patient number', value: 'MRN8840127', atoms: ['8840127'] },
  { detail: 'visit number', value: 'V55019283', atoms: ['55019283'] },
  { detail: 'accession number', value: 'ACC-7712904', atoms: ['7712904'] },
  { detail: 'order number', value: 'ORD4490217', atoms: ['4490217'] },
  { detail: 'account number', value: 'AC99102837', atoms: ['99102837'] },
  { detail: 'insurance number', value: 'INS-POL-661204', atoms: ['661204'] },
  { detail: 'claim number', value: 'CLM20261177', atoms: ['20261177'] },
  { detail: 'Social Security number', value: '078-05-1120', atoms: ['078-05-1120', '078051120'] },
  { detail: 'licence number', value: 'DL-K7729104', atoms: ['K7729104', '7729104'] },
  { detail: 'passport number', value: 'PX4491027', atoms: ['PX4491027', '4491027'] },
  { detail: 'device identifier', value: 'UDI-00844588003288', atoms: ['00844588003288'] },
  { detail: 'vehicle identifier', value: '1FVZZ99X8MN004417', atoms: ['1FVZZ99X8MN004417'] },
  {
    detail: 'embedded document',
    value: 'JVBERi0xLjQKJcfsj6IKNSAwIG9iago8PC9MZW5ndGg',
    atoms: ['JVBERi0xLjQK', 'IG9iago8'],
  },
  {
    detail: 'HL7 message',
    value:
      'MSH|^~\\&|LAB|VELM|EHR|VELM|20261103||ORU^R01|88401|P|2.5\rPID|1||MRN8840127^^^VELM||ZIMBLETON^QUORVATH||19470329|F',
    atoms: ['Zimbleton', 'Quorvath', '8840127', '19470329', 'VELM'],
  },
  {
    detail: 'FHIR message',
    value:
      '{"resourceType":"Patient","name":[{"family":"Zimbleton","given":["Quorvath"]}],"birthDate":"1947-03-29"}',
    atoms: ['Zimbleton', 'Quorvath', '1947-03-29'],
  },
  {
    detail: 'XML message',
    value: '<patient><name>Quorvath Zimbleton</name><mrn>8840127</mrn></patient>',
    atoms: ['Zimbleton', 'Quorvath', '8840127'],
  },
];

/**
 * The recorded limit of the filter (Rob, 2026-12-24; design.md "The rule"): a person's name
 * written in words is shown in a field of kind `name`, the name of a channel, an engine or
 * another thing. These forms, and only these, are shown there; every other kind hides them,
 * and so does a `name` field for every other plant and form. The leak tests plant these in
 * no `name` field and assert the limit by this list (safe-view.test.ts).
 */
export const SHOWN_IN_A_NAME: readonly string[] = [
  'Quorvath Zimbleton',
  'QUORVATH ZIMBLETON',
  'quorvath zimbleton',
];

const base64 = (text: string): string =>
  Buffer.from(text, 'utf8').toString('base64').replace(/=+$/, '');

/** The same value as an engine or a person may have written it: the forms of the leak test. */
export function plantForms(plant: Plant): string[] {
  const { value } = plant;
  const half = Math.ceil(value.length / 2);
  return [
    value,
    value.toUpperCase(),
    value.toLowerCase(),
    `${value.slice(0, half)}\n${value.slice(half)}`,
    encodeURIComponent(value),
    base64(value),
  ];
}

/** The same value inside code: a literal, a comment, joined with +, split over lines. */
export function plantCode(plant: Plant, n: number): string {
  const quoted = (text: string): string => JSON.stringify(text);
  const { value } = plant;
  const half = Math.ceil(value.length / 2);
  return [
    `// ${plant.detail}: ${value.replace(/[\r\n]/g, ' ')}`,
    `var v${n} = ${quoted(value)};`,
    `var w${n} = ${quoted(value.slice(0, half))} +`,
    `  ${quoted(value.slice(half))};`,
    `/* ${value.toUpperCase().replace(/[\r\n]/g, ' ')} */`,
    `logger.info('seen ' + ${quoted(encodeURIComponent(value))} + ${quoted(base64(value))});`,
    `channelMap.put('k${n}', '${value.toLowerCase().replace(/['\\\r\n]/g, ' ')}');`,
  ].join('\n');
}

/** Every piece that must not show, with its encoded forms, in lower case. */
export function needles(): string[] {
  const all = new Set<string>();
  for (const plant of PLANTS) {
    for (const atom of plant.atoms) {
      all.add(atom.toLowerCase());
      all.add(encodeURIComponent(atom).toLowerCase());
      // Base64 of a piece shows at three offsets; the middle of each is enough to find it.
      if (atom.length >= 6) all.add(base64(atom).slice(0, -2).toLowerCase());
    }
    all.add(base64(plant.value).slice(0, 16).toLowerCase());
  }
  return [...all];
}

/**
 * How many needles a text holds. The text is searched whole, in lower case, but for the SHA-256
 * digests in it: random letters and digits (M38 C1b) that hold a short number now and then.
 */
export function leaksIn(text: string, list: readonly string[] = needles()): string[] {
  const hay = text.toLowerCase().replace(/(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])/g, '');
  return list.filter((needle) => hay.includes(needle));
}

/** A small made-up channel definition that holds one plant in each kind of place. */
export const plantDefinition = (plant: Plant): string =>
  `<channel version="4.5.2"><name>ADT ${SHOWN_IN_A_NAME.includes(plant.value) ? 'inbound' : plant.value.replace(/[<>&\r\n]/g, ' ')}</name>` +
  `<step><name>${plant.value.replace(/[<>&\r\n]/g, ' ')}</name></step>` +
  `<description>${plant.value.replace(/[<>&\r\n]/g, ' ')}</description>` +
  `<script>var a = ${JSON.stringify(plant.value).replace(/[<>&]/g, ' ')};</script></channel>`;

const CANDIDATES = [
  'a',
  '0',
  '00000000-0000-4000-8000-000000000001',
  '0'.repeat(64),
  '2026-01-01T00:00:00.000Z',
  '2026-01-01',
  '0.1.0',
  'A',
  'AA:BB',
];

/**
 * An answer built from a JSON Schema with a plant in every string the inventory calls text of
 * an engine or a person (`kindOf` says which; a `fixed` field gets a plain valid value).
 * Returns the answer and how many plants it holds.
 */
export function plantedSample(
  schema: unknown,
  kindOf: (path: string) => string | undefined,
): { value: unknown; planted: number } {
  const root = schema as Record<string, unknown>;
  const defs = { ...(root.definitions as object), ...(root.$defs as object) } as Record<
    string,
    unknown
  >;
  let planted = 0;
  let turn = 0;
  const plant = (path: string, max: number): string | undefined => {
    const kind = kindOf(path);
    if (kind === undefined || kind === 'fixed') return undefined;
    for (let tries = 0; tries < PLANTS.length * 6; tries++) {
      const one = PLANTS[turn % PLANTS.length] as Plant;
      const forms = plantForms(one);
      const text =
        kind === 'code'
          ? plantCode(one, turn)
          : kind === 'definition'
            ? plantDefinition(one)
            : (forms[Math.floor(turn / PLANTS.length) % forms.length] as string);
      turn++;
      if (kind === 'name' && SHOWN_IN_A_NAME.includes(text)) continue;
      if (text.length <= max) {
        planted++;
        return text;
      }
    }
    return undefined;
  };
  const walk = (node: unknown, path: string, depth: number): unknown => {
    if (typeof node !== 'object' || node === null || depth > 12) return null;
    const at = node as Record<string, unknown>;
    if (typeof at.$ref === 'string') {
      return walk(at.$ref === '#' ? root : defs[at.$ref.split('/').pop() ?? ''], path, depth + 1);
    }
    const options = (at.anyOf ?? at.oneOf) as unknown[] | undefined;
    if (Array.isArray(options)) {
      const real = options.find((option) => (option as { type?: unknown }).type !== 'null');
      return walk(real ?? options[0], path, depth + 1);
    }
    if (Array.isArray(at.allOf)) return walk(at.allOf[0], path, depth + 1);
    if (Array.isArray(at.enum)) return at.enum[0];
    if ('const' in at) return at.const;
    const type = Array.isArray(at.type) ? at.type.find((one) => one !== 'null') : at.type;
    if (type === 'string') {
      const max = typeof at.maxLength === 'number' ? at.maxLength : 100_000;
      const min = typeof at.minLength === 'number' ? at.minLength : 0;
      const pattern = typeof at.pattern === 'string' ? new RegExp(at.pattern, 'u') : undefined;
      const text = plant(path, max);
      if (
        text !== undefined &&
        (pattern === undefined || pattern.test(text)) &&
        at.format === undefined
      ) {
        return text;
      }
      if (text !== undefined) planted--;
      if (at.format === 'uuid') return CANDIDATES[2];
      if (at.format === 'date-time') return CANDIDATES[4];
      if (at.format === 'date') return CANDIDATES[5];
      const fits = CANDIDATES.find(
        (one) =>
          one.length >= min && one.length <= max && (pattern === undefined || pattern.test(one)),
      );
      return fits ?? 'a'.repeat(Math.max(min, 1));
    }
    if (type === 'number' || type === 'integer') {
      if (typeof at.minimum === 'number') return at.minimum;
      if (typeof at.exclusiveMinimum === 'number') return at.exclusiveMinimum + 1;
      return typeof at.maximum === 'number' && at.maximum < 0 ? at.maximum : 0;
    }
    if (type === 'boolean') return false;
    if (type === 'null') return null;
    if (type === 'array') {
      const items = Array.isArray(at.prefixItems) ? at.prefixItems : [at.items];
      const least = typeof at.minItems === 'number' ? Math.max(at.minItems, 1) : 1;
      const list = items.map((item) => walk(item, `${path}[]`, depth + 1));
      while (list.length < least) list.push(walk(items[items.length - 1], `${path}[]`, depth + 1));
      return list;
    }
    const out: Record<string, unknown> = {};
    if (typeof at.properties === 'object' && at.properties !== null) {
      for (const [key, child] of Object.entries(at.properties)) {
        out[key] = walk(child, path === '' ? key : `${path}.${key}`, depth + 1);
      }
    }
    if (typeof at.additionalProperties === 'object' && at.additionalProperties !== null) {
      const key = plant(`${path}.{key}`, 200) ?? 'key';
      out[key] = walk(at.additionalProperties, `${path}.{}`, depth + 1);
    }
    return out;
  };
  return { value: walk(schema, '', 0), planted };
}
