/**
 * A Mirth channel definition parsed on the gateway into the engine-neutral details shape
 * (M10 AC2a). Only named fields are read. Connector user names and passwords are never read;
 * hosts lose any user part and query; descriptions are masked. Script and step code is only
 * read for `read.channel_code`, one script at a time, masked.
 */
import { MASK, codeField, maskText, textField } from './mask';
import { bool, classWord, int, isObj, list, obj, str } from './mirth-json';
import type { Obj } from './mirth-json';
import { channelSecretValues } from './secret-keys';

export interface ReadLimitsLike {
  maxCodeChars: number;
  maxTextChars: number;
}

/** The channel object of `GET /channels/{id}` (JSON). */
export function channelOf(body: unknown): Obj {
  const outer = obj(body);
  return isObj(outer.channel) ? outer.channel : outer;
}

export function connectorsOf(channel: Obj): { source: Obj; destinations: Obj[] } {
  const source = obj(channel.sourceConnector);
  const wrapped = channel.destinationConnectors;
  const destinations = (
    isObj(wrapped) && 'connector' in wrapped ? list(wrapped.connector) : list(wrapped)
  ).map(obj);
  return { source, destinations };
}

/** The rules of a filter or the steps of a transformer, in their order. */
export function elementsOf(part: unknown): Obj[] {
  return elementRefs(part).map(({ ref, type }) =>
    type === undefined ? ref : { ...ref, '@type': type },
  );
}

/**
 * The same rules or steps in the same order, as the objects of the definition itself (not
 * copies): what a write changes (M10 AC6b2a). `type` is the class name when the engine keyed
 * the elements by class.
 */
function elementRefs(part: unknown): { ref: Obj; type: string | undefined }[] {
  const elements = obj(part).elements;
  const found: { ref: Obj; type: string | undefined }[] = [];
  if (Array.isArray(elements)) {
    for (const item of elements) found.push({ ref: obj(item), type: undefined });
  } else if (isObj(elements)) {
    for (const [className, value] of Object.entries(elements)) {
      for (const item of list(value)) found.push({ ref: obj(item), type: className });
    }
  }
  return found.sort((a, b) => (int(a.ref.sequenceNumber) ?? 0) - (int(b.ref.sequenceNumber) ?? 0));
}

/** A name with a password of the channel's connectors masked, should it repeat one. */
function shownName(value: unknown, values: readonly string[]): string | null {
  const name = str(value);
  return name === null || values.length === 0
    ? name
    : maskText(name, MASK, values).text.slice(0, 255);
}

function stepList(part: unknown, values: readonly string[]) {
  return elementsOf(part).map((element, index) => ({
    index,
    name: shownName(element.name, values) ?? '',
    type: classWord(element['@type'] ?? element['@class'] ?? element.type),
    enabled: bool(element.enabled),
  }));
}

const TLS_SCHEMES = new Set(['https', 'sftp', 'ftps', 'ldaps', 'wss', 'smtps', 'imaps']);
const PLAIN_SCHEMES = new Set(['http', 'ftp', 'ldap', 'ws', 'smtp', 'tcp', 'mllp']);

/** Host, port, path and TLS of a connector from its named properties only. */
export function endpoint(
  props: Obj,
  /** M38 C0a: the passwords of the channel's connectors (channelSecretValues). */
  values: readonly string[] = [],
): {
  host: string | null;
  port: number | null;
  path: string | null;
  tls: boolean | null;
  masked: number;
} {
  const listener = obj(props.listenerConnectorProperties);
  let masked = 0;
  const rawHost =
    str(listener.host) ??
    str(props.remoteAddress) ??
    str(props.smtpHost) ??
    str(props.wsdlUrl) ??
    str(props.locationURI) ??
    str(props.host) ??
    str(props.url, 1000);
  let port = int(listener.port) ?? int(props.remotePort) ?? int(props.smtpPort) ?? int(props.port);
  let path = str(props.contextPath);
  let host: string | null = null;
  let tls: boolean | null = null;
  if (rawHost !== null) {
    const scheme = /^([a-z][a-z0-9+.-]*):\/\//i.exec(rawHost)?.[1]?.toLowerCase();
    if (scheme !== undefined && !rawHost.includes('${')) {
      try {
        const url = new URL(rawHost);
        if (url.username !== '' || url.password !== '') masked++;
        // An international name grows when it is written in ASCII.
        host = url.hostname.slice(0, 255);
        port ??= url.port === '' ? null : Number(url.port);
        path ??= url.pathname === '/' ? null : url.pathname;
      } catch {
        host = null;
      }
    }
    if (host === null) {
      // Not a plain URL (a JDBC URL, a directory, a variable): masked text, query dropped.
      const text = maskText(rawHost.split('?')[0] ?? '', MASK, values);
      masked += text.masked;
      host = text.text.slice(0, 255);
    }
    if (scheme !== undefined) {
      if (TLS_SCHEMES.has(scheme)) tls = true;
      else if (PLAIN_SCHEMES.has(scheme)) tls = false;
    }
  }
  const fileScheme = str(props.scheme)?.toLowerCase();
  if (fileScheme !== undefined && fileScheme !== null) {
    if (TLS_SCHEMES.has(fileScheme)) tls = true;
    else if (fileScheme === 'ftp') tls = false;
  }
  const secure = str(props.smtpSecure)?.toLowerCase();
  if (secure === 'ssl' || secure === 'tls') tls = true;
  else if (secure === 'none') tls = false;
  const useSsl = bool(props.useSsl) ?? bool(props.ssl) ?? bool(props.secure);
  if (useSsl !== null) tls = useSsl;
  if (path !== null) {
    const text = maskText(path.split('?')[0] ?? '', MASK, values);
    masked += text.masked;
    path = text.text.slice(0, 255);
  }
  return {
    host,
    port: port !== null && port >= 0 && port <= 65535 ? port : null,
    path,
    tls,
    masked,
  };
}

export interface ConnectorCounters {
  state: string | null;
  received: number;
  filtered: number;
  sent: number;
  errored: number;
  queued: number;
}

/** The type of a connector as one lower-case word: `TCP Listener` is `tcp_listener`. */
export function connectorType(connector: Obj): string {
  const transport = str(connector.transportName) ?? classWord(obj(connector.properties)['@class']);
  return transport
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_|_$/g, '')
    .slice(0, 64);
}

/** One connector in the details shape. */
export function connectorDetails(
  connector: Obj,
  counters: ConnectorCounters | null,
  values: readonly string[] = [],
): { value: Record<string, unknown>; masked: number } {
  const props = obj(connector.properties);
  const where = endpoint(props, values);
  const dest = isObj(props.destinationConnectorProperties)
    ? props.destinationConnectorProperties
    : undefined;
  const transformer = obj(connector.transformer);
  return {
    masked: where.masked,
    value: {
      meta_data_id: Math.max(0, int(connector.metaDataId) ?? 0),
      name: shownName(connector.name, values) ?? '',
      type: connectorType(connector),
      enabled: bool(connector.enabled) ?? true,
      host: where.host,
      port: where.port,
      path: where.path,
      tls: where.tls,
      queue:
        dest === undefined
          ? null
          : {
              enabled: bool(dest.queueEnabled),
              retry_count: int(dest.retryCount),
              retry_interval_ms: int(dest.retryIntervalMillis),
              threads: int(dest.threadCount),
              rotate: bool(dest.rotate),
            },
      filter: stepList(connector.filter, values),
      transformer: stepList(connector.transformer, values),
      response_transformer: stepList(connector.responseTransformer, values),
      inbound_data_type: str(transformer.inboundDataType, 64),
      outbound_data_type: str(transformer.outboundDataType, 64),
      has_script: typeof props.script === 'string' && props.script.trim() !== '',
      counters,
    },
  };
}

const hasCode = (value: unknown): boolean => typeof value === 'string' && value.trim() !== '';

/** The details shape, from the definition plus the other reads of `read.channel_details`. */
export function channelDetails(
  body: unknown,
  extra: {
    state: string | null;
    connectorCounters: Map<number, ConnectorCounters>;
    channelCounters: Record<string, number> | null;
    metadataColumns: { name: string; type: string }[];
    connectorNames: Map<number, string>;
  },
  limits: ReadLimitsLike,
): Record<string, unknown> {
  const channel = channelOf(body);
  const { source, destinations } = connectorsOf(channel);
  const properties = obj(channel.properties);
  const metadata = obj(obj(channel.exportData).metadata);
  const values = channelSecretValues(channel);
  const description = textField(channel.description, limits.maxTextChars, values);
  let masked = description.masked;
  const build = (connector: Obj) => {
    const id = Math.max(0, int(connector.metaDataId) ?? 0);
    const built = connectorDetails(connector, extra.connectorCounters.get(id) ?? null, values);
    masked += built.masked;
    const knownName = extra.connectorNames.get(id);
    if (built.value.name === '' && knownName !== undefined) built.value.name = knownName;
    return built.value;
  };
  const sourceDetails = build({ ...source, metaDataId: source.metaDataId ?? 0 });
  const destinationDetails = destinations.slice(0, 200).map(build);
  return {
    channel_id: str(channel.id, 64) ?? '',
    name: shownName(channel.name, values) ?? '',
    description: description.text,
    revision: int(channel.revision),
    enabled: bool(metadata.enabled),
    initial_state: str(properties.initialState, 64),
    state: extra.state,
    scripts_set: {
      deploy: hasCode(channel.deployScript),
      undeploy: hasCode(channel.undeployScript),
      preprocessor: hasCode(channel.preprocessingScript),
      postprocessor: hasCode(channel.postprocessingScript),
    },
    source: sourceDetails,
    destinations: destinationDetails,
    metadata_columns: extra.metadataColumns.slice(0, 200),
    counters: extra.channelCounters,
    masked,
  };
}

const CHANNEL_SCRIPT_FIELDS: Record<string, string> = {
  deploy: 'deployScript',
  undeploy: 'undeployScript',
  preprocessor: 'preprocessingScript',
  postprocessor: 'postprocessingScript',
};

/** The code of one element: its script, or for a mapper-style step its expression. */
export function elementCode(element: Obj): string {
  if (typeof element.script === 'string') return element.script;
  const target = str(element.variable) ?? str(element.messageSegment) ?? str(element.field);
  const expression = str(element.mapping, 100_000) ?? str(element.condition, 100_000);
  if (target === null && expression === null) return '';
  return `${target ?? ''} = ${expression ?? ''}`;
}

/** One script of a channel, masked; undefined when there is no such script or step. */
export function channelCode(
  body: unknown,
  args: { script: string; meta_data_id?: number | undefined; step?: number | undefined },
  limits: ReadLimitsLike,
): Record<string, unknown> | undefined {
  const channel = channelOf(body);
  const slot = locateChannelCode(channel, args);
  if (slot === undefined) return undefined;
  const values = channelSecretValues(channel);
  return {
    channel_id: str(channel.id, 64) ?? '',
    script: args.script,
    meta_data_id: args.meta_data_id ?? null,
    step: args.step ?? null,
    name: shownName(slot.name, values),
    ...codeField(slot.read(), limits.maxCodeChars, values),
  };
}

/**
 * One place that holds code in a definition: what the read side shows from it and, when the
 * place holds a script of its own, how to replace it (M10 AC6b2a). `write` is undefined where
 * there is no script to replace: a mapper-style step, whose code is only composed for display.
 */
export interface CodeSlot {
  name: string | null;
  read: () => unknown;
  write: ((code: string) => void) | undefined;
}

/**
 * The one locator of a channel's code, for `read.channel_code` and for an agent's edits: the
 * same arguments name the same place for both. Undefined when there is no such script,
 * connector, rule or step. `channel` is the channel object of the definition (channelOf); a
 * write changes that object in place.
 */
export function locateChannelCode(
  channel: Obj,
  args: { script: string; meta_data_id?: number | undefined; step?: number | undefined },
): CodeSlot | undefined {
  if (Object.hasOwn(CHANNEL_SCRIPT_FIELDS, args.script)) {
    const field = CHANNEL_SCRIPT_FIELDS[args.script] as string;
    return {
      name: null,
      read: () => channel[field],
      write:
        typeof channel[field] === 'string'
          ? (code) => {
              channel[field] = code;
            }
          : undefined,
    };
  }
  const connector = connectorOf(channel, args.meta_data_id);
  if (connector === undefined) return undefined;
  if (args.script === 'connector_script') {
    const properties = obj(connector.properties);
    if (typeof properties.script !== 'string') return undefined;
    return {
      name: str(connector.name),
      read: () => properties.script,
      write: (code) => {
        properties.script = code;
      },
    };
  }
  const part =
    args.script === 'filter_rule'
      ? connector.filter
      : args.script === 'transformer_step'
        ? connector.transformer
        : connector.responseTransformer;
  const element = elementRefs(part)[args.step ?? -1]?.ref;
  if (element === undefined) return undefined;
  return {
    name: str(element.name),
    read: () => elementCode(element),
    write:
      typeof element.script === 'string'
        ? (code) => {
            element.script = code;
          }
        : undefined,
  };
}

/**
 * The one locator of a connector by its metaDataId (0 is the source), for code and for the
 * TLS settings (M16): the first connector of that id. Its `properties`, filter and
 * transformers are the definition's own objects, so a write to them changes the definition.
 */
export function connectorOf(channel: Obj, metaDataId: number | undefined): Obj | undefined {
  const { source, destinations } = connectorsOf(channel);
  // The copy of the source only adds its metaDataId: its properties, filter and transformers
  // are still the definition's own objects.
  return [{ ...source, metaDataId: source.metaDataId ?? 0 }, ...destinations].find(
    (candidate) => int(candidate.metaDataId) === metaDataId,
  );
}

/** One script a definition holds, addressed as `read.channel_code` addresses it. */
export interface CodePiece {
  script: string;
  metaDataId?: number;
  step?: number;
  code: string;
}

/**
 * Every script of a channel definition (M10 AC6b2b), found with the one locator above: the
 * four channel scripts, each connector's script, and each rule or step that holds a script
 * of its own. A mapper-style step has none and is left out. `channel` is the channel object
 * (channelOf). At most `max` pieces are returned.
 */
export function channelCodePieces(channel: Obj, max = 2000): CodePiece[] {
  const pieces: CodePiece[] = [];
  const take = (script: string, metaDataId?: number, step?: number): boolean => {
    const slot = locateChannelCode(channel, { script, meta_data_id: metaDataId, step });
    if (slot === undefined) return false;
    const code = slot.read();
    if (slot.write !== undefined && typeof code === 'string' && pieces.length < max) {
      pieces.push({
        script,
        ...(metaDataId === undefined ? {} : { metaDataId }),
        ...(step === undefined ? {} : { step }),
        code,
      });
    }
    return true;
  };
  for (const script of Object.keys(CHANNEL_SCRIPT_FIELDS)) take(script);
  const { source, destinations } = connectorsOf(channel);
  const ids = new Set<number>();
  for (const connector of [{ ...source, metaDataId: source.metaDataId ?? 0 }, ...destinations]) {
    const id = int(connector.metaDataId);
    // The locator finds the first connector of an id: a second one is not read twice.
    if (id === null || id < 0 || ids.has(id)) continue;
    ids.add(id);
    take('connector_script', id);
    for (const script of ['filter_rule', 'transformer_step', 'response_transformer_step']) {
      for (let step = 0; step < 1000 && pieces.length < max; step++) {
        if (!take(script, id, step)) break;
      }
    }
  }
  return pieces;
}

/** The code of a code template (the inner object of `GET /codeTemplates/{id}`), as above. */
export function templateCodeSlot(template: Obj): CodeSlot {
  const properties = obj(template.properties);
  return {
    name: str(template.name),
    read: () => properties.code ?? template.code,
    write:
      typeof properties.code === 'string'
        ? (code) => {
            properties.code = code;
          }
        : typeof template.code === 'string'
          ? (code) => {
              template.code = code;
            }
          : undefined,
  };
}
