/**
 * M30 L4a: the Safe view of XML, JSON, FHIR and CSV. A name of an element, a key or a
 * column is shown only when it is on the list below, is a FHIR resource name or is an HL7 v2
 * field name (`PID.5.1`); any other name can hold a value and is one hidden mark, and
 * nothing under it is read. A value is shown by the rule of the kind its name gives it
 * (`showValue`); a value whose kind is not certain is hidden.
 */
import { hl7HasIdType, hl7KindOf, isShownSegment } from './message-view-hl7';
import { FHIR_RESOURCES, HL7_GROUPS, messageStructure } from './message-view-lists';
import { showValue, ViewStop, VIEW_LIMITS } from './message-view-values';
import type { Budget, Findings, ValueContext, ValueKind, ViewValue } from './message-view-values';
import type { StandInKind } from './stand-ins';

/** The mark of a name that is not shown (the L1 marker for hidden text). */
export const HIDDEN_NAME = '[[hidden:text]]';

export interface LeafView {
  /** Shown names, `#n` for the n-th item or row, `@name` for an attribute, hidden marks. */
  path: string[];
  value: ViewValue;
}

/** `box`: the name is shown and holds other names. `unknown`: shown, its value hidden. */
type NameRule = ValueKind | 'box';
const NAMES = new Map<string, NameRule>();
const list = (rule: NameRule, names: string): void => {
  for (const name of names.split(' ')) NAMES.set(name, rule);
};
list(
  'name',
  'name family given prefix suffix firstname lastname middlename fullname patientname maidenname ' +
    'mothersmaidenname alias nickname surname givenname familyname contactname doctorname ' +
    'providername physicianname guarantorname employername insuredname subscribername',
);
list(
  'street',
  'line street streetaddress streetaddressline address1 address2 addressline addressline1 ' +
    'addressline2 address addr',
);
list('city', 'city');
list('county', 'county district');
list('zip', 'zip zipcode postalcode postcode');
list(
  'phone',
  'phone phonenumber homephone workphone mobile mobilephone cell cellphone fax faxnumber telephone',
);
list('email', 'email emailaddress');
list('url', 'url website webaddress');
list(
  'date',
  'birthdate dob dateofbirth birthtime deceaseddatetime deathdate dateofdeath admitdate ' +
    'admissiondate dischargedate servicedate dateofservice collectiondate effectivedatetime ' +
    'effectivetime issued date datetime start end authoredon occurrencedatetime recorded ' +
    'recordeddate created lastupdated timestamp onsetdatetime performeddatetime valuedatetime',
);
list('age', 'age');
list('patient_number', 'mrn patientid patientnumber medicalrecordnumber');
list('visit_number', 'visitnumber visitid encounternumber encounterid');
list('accession_number', 'accession accessionnumber accessionid specimenid');
list('order_number', 'ordernumber orderid placerordernumber fillerordernumber');
list('account_number', 'accountnumber accountid');
list(
  'insurance_number',
  'insuranceid insurancenumber memberid membernumber subscriberid groupnumber',
);
list('policy_number', 'policynumber policyid');
list('claim_number', 'claimnumber claimid');
list('doctor_number', 'npi providerid doctorid physicianid providernumber');
list(
  'secret_id',
  'ssn socialsecuritynumber socialsecurity driverslicense driverslicence driverlicense ' +
    'licensenumber licencenumber passport passportnumber deviceid deviceidentifier udi ' +
    'serialnumber vin vehicleid licenseplate photo fingerprint biometric',
);
list('sex', 'sex gender administrativegender administrativegendercode');
list('race', 'race racecode');
list('language', 'language languagecode preferredlanguage');
list('religion', 'religion religiousaffiliation religiousaffiliationcode');
list('marital_status', 'maritalstatus maritalstatuscode');
list(
  'result',
  'result resultvalue valuestring valueinteger valuedecimal valueboolean valuequantity quantity',
);
list(
  'text',
  'text note notes comment comments narrative report reporttext description display ' +
    'displayname div summary conclusion title originaltext',
);
list('embedded', 'data pdf base64');
list('code', 'code testcode loinc loinccode resultcode ordercode observationcode');
list('unit', 'unit units uom');
list('message_type', 'messagetype');
list(
  'unknown',
  'id status use system codesystem reference state country extension active version ' +
    'versionid profile rank sequence intent priority class kind mode total value resourcetype',
);
list(
  'box',
  'patient patients person subject visit encounter order orders observation observations ' +
    'results component insurance coverage guarantor nextofkin contact contacts provider doctor ' +
    'physician practitioner performer requester author entry resource bundle identifier ' +
    'telecom addresses coding valuecodeableconcept referencerange low high meta contained ' +
    'communication period type category specimen message header body root record records row ' +
    'rows item items hl7message clinicaldocument recordtarget patientrole section organizer ' +
    'act participant assignedentity attachment content document',
);

const RESOURCE_NUMBER: Record<string, StandInKind> = {
  Patient: 'patient',
  Encounter: 'visit',
  ServiceRequest: 'order',
  MedicationRequest: 'order',
  Specimen: 'accession',
  DiagnosticReport: 'accession',
  Coverage: 'insurance',
  Claim: 'claim',
  Account: 'account',
  Practitioner: 'doctor',
  PractitionerRole: 'doctor',
};
const SECRET_HINTS = ['ssn', 'social', 'driver', 'licen', 'passport', 'tax', 'national'];
const SECRET_CODES = new Set(['ss', 'dl', 'ppn', 'sb', 'ni']);
const TELECOM: Record<string, ValueKind> = {
  phone: 'phone',
  fax: 'phone',
  sms: 'phone',
  pager: 'phone',
  email: 'email',
  url: 'url',
};
const CODED: ReadonlySet<NameRule> = new Set([
  'sex',
  'race',
  'language',
  'religion',
  'marital_status',
]);
/** A message structure and a group of it: `ORU_R01`, `ORU_R01.PATIENT_RESULT`. */
const HL7_XML_STRUCTURE = /^([A-Z]{3}_[A-Z]\d{2})(?:\.([A-Z_]{1,40}))?$/;
const HL7_XML_NAME = /^([A-Z][A-Z0-9]{2})(?:\.(\d{1,3}))?(?:\.(\d{1,3}))?$/;

type Node =
  | { t: 'scalar'; text: string }
  | { t: 'array'; items: Node[] }
  | { t: 'object'; entries: [string, Node][] };

/** A name that may be shown is short and plain; anything else is never looked up. */
const PLAIN_NAME = /^[A-Za-z][A-Za-z0-9_. -]{0,47}$/;
const normal = (name: string): string =>
  PLAIN_NAME.test(name) ? name.toLowerCase().replace(/[_\-. ]/g, '') : '';

interface State {
  /** The kind a nameless value under here has: an item, `value`, an element's own text. */
  kind: ValueKind | undefined;
  coded: ValueKind | undefined;
  resource: string | undefined;
  /** HL7 v2 as XML, inside a CX number: its type (component 5), '' when it has none. */
  idType: string | undefined;
  parent: string;
  depth: number;
}

function anyScalar(node: Node, test: (text: string) => boolean, depth = 0): boolean {
  if (depth > 4) return false;
  if (node.t === 'scalar') return test(node.text.toLowerCase());
  const children = node.t === 'array' ? node.items : node.entries.map(([, child]) => child);
  return children.slice(0, 16).some((child) => anyScalar(child, test, depth + 1));
}

class Walker {
  readonly leaves: LeafView[] = [];
  constructor(
    private readonly context: ValueContext,
    private readonly budget: Budget,
    private readonly findings: Findings,
  ) {}

  emit(kind: ValueKind, raw: string, path: string[], typed = false): void {
    if (raw === '') return;
    this.budget.value();
    const shown = showValue(kind, raw, this.context, typed);
    this.put(path, shown.value);
    for (const fault of shown.faults) {
      this.findings.add({
        code: fault.code,
        fix: fault.fix,
        place: null,
        path,
        ...(fault.looks_like ? { looks_like: fault.looks_like } : {}),
      });
    }
  }

  put(path: string[], value: ViewValue): void {
    this.leaves.push({ path, value });
  }

  /** A name that is not shown, or a subtree that is not read: one mark, "filled". */
  hide(path: string[]): void {
    this.budget.value();
    this.put(path, { kind: 'unknown', shown: 'hidden', says: 'filled' });
  }

  walk(node: Node, path: string[], state: State): void {
    this.budget.tick();
    if (state.depth > VIEW_LIMITS.maxDepth) throw new ViewStop('too_deep');
    const deeper = { ...state, depth: state.depth + 1 };
    if (node.t === 'scalar') {
      this.emit(state.kind ?? 'unknown', node.text, path, (state.idType ?? '') !== '');
      return;
    }
    if (node.t === 'array') {
      node.items.forEach((item, i) => this.walk(item, [...path, `#${i + 1}`], deeper));
      return;
    }
    const scalarOf = (name: string): string | undefined => {
      const found = node.entries.find(([key]) => key === name || key === `@${name}`)?.[1];
      return found?.t === 'scalar' ? found.text : undefined;
    };
    let resource = state.resource;
    const stated = scalarOf('resourceType');
    if (stated !== undefined && FHIR_RESOURCES.includes(stated)) resource = stated;

    // A FHIR identifier: its value is a number of the resource's kind, unless its system or
    // type says it is a Social Security, licence or passport number. Nothing else is read.
    let numberKind: ValueKind | undefined;
    if (state.parent === 'identifier') {
      const secret = node.entries.some(
        ([key, child]) =>
          ['system', 'type'].includes(normal(key)) &&
          anyScalar(
            child,
            (text) => SECRET_CODES.has(text) || SECRET_HINTS.some((hint) => text.includes(hint)),
          ),
      );
      const of = resource === undefined ? undefined : RESOURCE_NUMBER[resource];
      numberKind = secret ? 'secret_id' : of ? (`${of}_number` as ValueKind) : 'unknown';
    }
    const telecom =
      state.parent === 'telecom' ? TELECOM[(scalarOf('system') ?? '').toLowerCase()] : undefined;

    for (const [key, child] of node.entries) {
      this.budget.tick();
      const attribute = key.startsWith('@');
      const bare = attribute ? key.slice(1) : key;
      if (key === '#text') {
        this.walk(child, [...path, key], deeper);
        continue;
      }
      const match = HL7_XML_NAME.exec(bare);
      const hl7 = match && isShownSegment(match[1] ?? '') ? match : null;
      const isResource = FHIR_RESOURCES.includes(bare);
      const name = normal(bare);
      const structure = HL7_XML_STRUCTURE.exec(bare);
      const isStructure =
        structure !== null &&
        messageStructure(structure[1] ?? '') &&
        (structure[2] === undefined || HL7_GROUPS.has(structure[2]));
      const rule = hl7 || isResource || isStructure ? 'box' : NAMES.get(name);
      if (rule === undefined) {
        this.hide([...path, HIDDEN_NAME]);
        continue;
      }
      const at = [...path, key];
      if (numberKind !== undefined) {
        // Inside an identifier only the value is read.
        const inner = child.t === 'object' && child.entries.length === 1 ? child.entries[0] : null;
        if (name === 'value' && child.t === 'scalar') this.emit(numberKind, child.text, at);
        else if (name === 'value' && inner && inner[0] === '@value' && inner[1].t === 'scalar') {
          this.emit(numberKind, inner[1].text, [...at, '@value']);
        } else if (child.t !== 'scalar' || child.text !== '') this.hide(at);
        continue;
      }
      // A resource type and a code system are shown only when they are on their fixed list.
      if (name === 'resourcetype' && child.t === 'scalar') {
        this.emit('resource_type', child.text, at);
        continue;
      }
      if ((name === 'system' || name === 'codesystem') && child.t === 'scalar') {
        this.emit('code_system', child.text, at);
        continue;
      }
      let kind: ValueKind | undefined;
      let idType = hl7 ? state.idType : undefined;
      if (hl7) {
        const [, segment = '', field, component] = hl7;
        if (field !== undefined && component === undefined) {
          // A CX number: its type is component 5, as in the pipe form (one shared rule).
          idType = undefined;
          if (hl7HasIdType(segment, Number(field)) && child.t === 'object') {
            const type = child.entries.find(([k]) => k === `${segment}.${field}.5`)?.[1];
            idType = type?.t === 'scalar' ? type.text : '';
          }
        }
        kind =
          field === undefined
            ? undefined
            : hl7KindOf(segment, Number(field), Number(component ?? 0), idType ?? '');
      } else if (name === 'value') {
        kind = state.kind ?? telecom ?? 'unknown';
      } else if (name === 'code' && state.coded) {
        kind = state.coded;
      } else if (rule !== 'box') {
        kind = rule;
      }
      const coded = rule !== 'box' && CODED.has(rule) ? rule : state.coded;
      this.walk(child, at, {
        ...deeper,
        kind,
        coded,
        idType,
        resource: isResource ? bare : resource,
        parent: name,
      });
    }
  }
}

function fromJson(value: unknown, depth = 0): Node {
  if (depth > VIEW_LIMITS.maxDepth) throw new ViewStop('too_deep');
  if (value === null) return { t: 'scalar', text: '' };
  if (Array.isArray(value)) return { t: 'array', items: value.map((v) => fromJson(v, depth + 1)) };
  if (typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>);
    return { t: 'object', entries: entries.map(([k, v]) => [k, fromJson(v, depth + 1)]) };
  }
  return { t: 'scalar', text: String(value) };
}

const entities = (text: string): string =>
  text.includes('&')
    ? text
        .replaceAll('&lt;', '<')
        .replaceAll('&gt;', '>')
        .replaceAll('&quot;', '"')
        .replaceAll('&apos;', "'")
        .replaceAll('&amp;', '&')
    : text;

interface Element {
  name: string;
  attributes: [string, string][];
  children: Element[];
  text: string;
}
const XML_NAME = /^[A-Za-z_][\w.:-]{0,127}$/;
const local = (name: string): string => name.slice(name.lastIndexOf(':') + 1);
const isSpace = (ch: string | undefined): boolean =>
  ch === ' ' || ch === '\n' || ch === '\r' || ch === '\t';

/** A small XML reader: one pass with `indexOf`, no entity expansion, no DOCTYPE. */
function parseXml(text: string, budget: Budget): Element {
  const bad = (): never => {
    throw new ViewStop('not_readable');
  };
  const until = (mark: string, from: number): number => {
    const at = text.indexOf(mark, from);
    return at === -1 ? bad() : at;
  };
  const stack: Element[] = [];
  let root: Element | undefined;
  let count = 0;
  let i = text.charCodeAt(0) === 0xfeff ? 1 : 0;
  while (i < text.length) {
    budget.tick();
    const top = stack[stack.length - 1];
    if (text[i] !== '<') {
      const next = text.indexOf('<', i);
      const end = next === -1 ? text.length : next;
      const run = text.slice(i, end);
      if (top) top.text += run;
      else if (run.trim() !== '') bad();
      i = end;
    } else if (text.startsWith('<?', i)) i = until('?>', i) + 2;
    else if (text.startsWith('<!--', i)) i = until('-->', i) + 3;
    else if (text.startsWith('<![CDATA[', i)) {
      const end = until(']]>', i);
      if (!top) bad();
      else top.text += text.slice(i + 9, end);
      i = end + 3;
    } else if (text.startsWith('<!', i)) bad();
    else if (text[i + 1] === '/') {
      const end = until('>', i);
      if (!top || text.slice(i + 2, end).trim() !== top.name) bad();
      stack.pop();
      i = end + 1;
    } else {
      let j = i + 1;
      while (j < text.length && !isSpace(text[j]) && text[j] !== '>' && text[j] !== '/') j++;
      const name = text.slice(i + 1, j);
      if (!XML_NAME.test(name)) bad();
      const element: Element = { name, attributes: [], children: [], text: '' };
      if (++count > 50_000) throw new ViewStop('too_many_values');
      let closed = false;
      for (;;) {
        budget.tick();
        while (isSpace(text[j])) j++;
        if (text[j] === '>') break;
        if (text[j] === '/' && text[j + 1] === '>') {
          closed = true;
          j++;
          break;
        }
        const start = j;
        while (j < text.length && text[j] !== '=' && !isSpace(text[j]) && text[j] !== '>') j++;
        const attribute = text.slice(start, j);
        while (isSpace(text[j])) j++;
        if (!XML_NAME.test(attribute) || text[j] !== '=') bad();
        j++;
        while (isSpace(text[j])) j++;
        const quote = text[j];
        if (quote !== '"' && quote !== "'") bad();
        const end = until(quote as string, j + 1);
        element.attributes.push([attribute, text.slice(j + 1, end)]);
        j = end + 1;
      }
      if (top) top.children.push(element);
      else if (root) bad();
      else root = element;
      if (!closed) {
        stack.push(element);
        if (stack.length > VIEW_LIMITS.maxDepth) throw new ViewStop('too_deep');
      }
      i = j + 1;
    }
  }
  if (stack.length > 0 || !root) return bad();
  return root;
}

function fromXml(element: Element): Node {
  const attributes = element.attributes.filter(
    ([name]) => name !== 'xmlns' && !name.startsWith('xmlns:'),
  );
  const text = entities(element.text.trim());
  if (attributes.length === 0 && element.children.length === 0) return { t: 'scalar', text };
  const entries: [string, Node][] = attributes.map(([name, value]) => [
    `@${local(name)}`,
    { t: 'scalar', text: entities(value) },
  ]);
  for (const child of element.children) entries.push([local(child.name), fromXml(child)]);
  if (text !== '') entries.push(['#text', { t: 'scalar', text }]);
  return { t: 'object', entries };
}

/** Rows of a delimited text: quotes as RFC 4180, one pass. */
function parseCsv(text: string, budget: Budget): string[][] {
  const firstLine = text.slice(0, 4096).split(/\r\n|\r|\n/)[0] ?? '';
  let delimiter = '';
  let most = 0;
  for (const candidate of [',', '\t', ';', '|']) {
    const count = firstLine.split(candidate).length - 1;
    if (count > most) [delimiter, most] = [candidate, count];
  }
  if (delimiter === '') throw new ViewStop('not_readable');
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = '';
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i] as string;
    if (quoted) {
      if (ch !== '"') cell += ch;
      else if (text[i + 1] === '"') {
        cell += '"';
        i++;
      } else quoted = false;
    } else if (ch === '"' && cell === '') quoted = true;
    else if (ch === delimiter) {
      row.push(cell);
      cell = '';
    } else if (ch === '\n' || ch === '\r') {
      budget.tick();
      if (ch === '\r' && text[i + 1] === '\n') i++;
      row.push(cell);
      if (row.length > 1 || row[0] !== '') rows.push(row);
      [row, cell] = [[], ''];
    } else cell += ch;
  }
  if (quoted) throw new ViewStop('not_readable');
  row.push(cell);
  if (row.length > 1 || row[0] !== '') rows.push(row);
  if (rows.length === 0) throw new ViewStop('empty');
  return rows;
}

export function treeView(
  format: 'xml' | 'json' | 'csv',
  text: string,
  context: ValueContext,
  budget: Budget,
  findings: Findings,
): { format: 'xml' | 'json' | 'fhir' | 'csv'; leaves: LeafView[] } {
  const walker = new Walker({ ...context, dates: 'either' }, budget, findings);
  const start: State = {
    kind: undefined,
    coded: undefined,
    resource: undefined,
    idType: undefined,
    parent: '',
    depth: 0,
  };
  if (format === 'csv') {
    const [header = [], ...rows] = parseCsv(text, budget);
    const columns = header.map((cell) => {
      const rule = NAMES.get(normal(cell.trim()));
      return rule === undefined || rule === 'box'
        ? { name: HIDDEN_NAME, kind: 'unknown' as ValueKind }
        : { name: cell.trim(), kind: rule };
    });
    rows.forEach((row, r) => {
      budget.tick();
      const at = `#${r + 1}`;
      if (row.length !== columns.length) {
        findings.add({ code: 'column_count', fix: null, place: null, path: [at] });
      }
      row.forEach((cell, c) => {
        const column = columns[c];
        if (cell === '') return;
        if (column) walker.emit(column.kind, cell, [at, column.name]);
        else walker.hide([at, HIDDEN_NAME]);
      });
    });
    return { format, leaves: walker.leaves };
  }
  if (format === 'json') {
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new ViewStop('not_readable');
    }
    if (parsed === null || typeof parsed !== 'object') throw new ViewStop('not_readable');
    const fhir =
      !Array.isArray(parsed) &&
      FHIR_RESOURCES.includes(String((parsed as Record<string, unknown>).resourceType));
    walker.walk(fromJson(parsed), [], start);
    return { format: fhir ? 'fhir' : 'json', leaves: walker.leaves };
  }
  const root = parseXml(text, budget);
  // The root element is a name like any other: it goes through the same list.
  walker.walk({ t: 'object', entries: [[local(root.name), fromXml(root)]] }, [], start);
  return { format, leaves: walker.leaves };
}
