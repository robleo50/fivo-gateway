import {
  CALLED_UNSEEN,
  CALLS_BACK,
  MOVES,
  WRAPS,
  CHANNEL_QUESTIONS,
  CLASSES,
  CONTAINER_CLASSES,
  PLAIN_RESULTS,
  READ_CLASSES,
  canMake,
} from './classes';
import { hasList, listed, readsMembers } from './methods';
import { KindReader } from './kinds';
import { NOT_FOLLOWED } from './names';
import { MAP_CALLS, MAP_OBJECTS, RESOLVE_LIMITS, Resolver } from './resolve';
import type { Env, Made, MapName, MapWrite, Ref, Seg, Solution, Unit } from './resolve';
import { RESULT_LIMITS, checkedResult } from './result';
import type {
  CodeUse,
  CodeUses,
  NotReadReason,
  Operation,
  ScriptKind,
  ScriptPlace,
  ScriptRead,
  UseKind,
} from './result';
import {
  PART,
  channelTarget,
  connectionString,
  databaseServer,
  folder,
  productOf,
  remoteFolder,
  server,
  webAddress,
} from './shapes';
import type { ShapeReader } from './shapes';
import { MAX_SQL_CHARS, SQL_STEPS, sqlUses } from './sql';
import type { SqlProduct } from './sql';
import { readsOutside } from './stylesheet';
import { Budget, Script, StepLimit } from './structure';
import type { Func, Range } from './structure';

// What channel code reads and writes (M35 O2, openspec/changes/topology-script-reader). One pure
// function: a channel's scripts, steps, templates and the global scripts go in, a list of uses
// comes out. No network, no clock, no log. It runs on the gateway, over text the gateway holds.
//
// What comes out goes through `checkedResult`: addresses, table names and the names of
// variables and templates, never a piece of a script. User names and passwords are not read:
// the arguments that hold them are not followed and their keys are not looked up.
//
// It never says "uses nothing" of code it could not follow: such a script is `not_read`, with
// the uses that were found.

/** What a step or a rule is. */
export type StepType =
  | 'script'
  /** Puts a value into a map: `variable`, `scope`, `expressions` [mapping, default]. */
  | 'mapper'
  /** Message builder, rule builder and others whose fields are JavaScript expressions. */
  | 'expressions'
  /** `steps` holds the steps inside. */
  | 'iterator'
  /** Runs a script from a file on the engine. */
  | 'external_script'
  /**
   * Its source is an expression the engine runs: `expressions` [source]. `stylesheet` is the
   * text of the style sheet; when the engine's field for it is an expression too, it belongs in
   * `expressions` and `stylesheet` is ''.
   */
  | 'xslt'
  /** A step that can hold no code (a destination filter). */
  | 'no_code'
  | 'unknown';

export interface StepInput {
  /** Its number in its own list, as the engine counts it. */
  number: number;
  type: StepType;
  on: boolean;
  /** Of a `script`. */
  text?: string;
  variable?: string;
  scope?: 'channel' | 'connector' | 'global' | 'global_channel' | 'response';
  expressions?: readonly string[];
  /** Of an `xslt` step. It can read other files, and is then not read. */
  stylesheet?: string;
  steps?: readonly StepInput[];
}

export interface ConnectorInput {
  /** Its metaDataId; 0 is the source. */
  number: number;
  /** For the caller; it is never in a result. */
  name?: string;
  on: boolean;
  rules: readonly StepInput[];
  steps: readonly StepInput[];
  responseSteps: readonly StepInput[];
  /** The scripts of a JavaScript connector, and of a database connector that uses one. */
  scripts: readonly {
    kind: 'connector_script' | 'after_script';
    text: string;
    /** Off when its connector never runs it. Default: on. */
    on?: boolean;
  }[];
  /**
   * The fields of a Database Reader or Writer that runs statements. A connector set to "use
   * JavaScript" opens its own connection: the engine then ignores `url` and the statements, so
   * leave `database` out and give the script. Its user and password are not asked for.
   */
  database?: {
    url: string;
    /** The driver's class; it tells what `SELECT ... INTO` means when `url` does not. */
    driver?: string;
    statement?: string;
    afterStatement?: string;
    /** Off when the reader is set to run no statement after a row or a poll. Default: on. */
    afterStatementOn?: boolean;
  };
}

/**
 * What the engine does with a template (`FUNCTION`, `DRAG_AND_DROP_CODE`, `COMPILED_CODE`).
 * - `function`, `compiled`: its whole text is added to every script it is linked to. A function
 *   counts where it is called; code outside a function runs with each of those scripts.
 * - `drag_and_drop`: a person drags its text into a script, where it is then read. The engine
 *   never runs the template itself, so it is not read.
 */
export type TemplateType = 'function' | 'drag_and_drop' | 'compiled';

export interface TemplateInput {
  name: string;
  type: TemplateType;
  text: string;
  /** Where it is linked, in the engine's words (`DESTINATION_DISPATCHER`); empty: everywhere. */
  contexts: readonly string[];
}

export type ChannelScriptKind =
  'deploy' | 'undeploy' | 'preprocessor' | 'postprocessor' | 'attachment' | 'batch';
export type GlobalScriptKind =
  'global_deploy' | 'global_undeploy' | 'global_preprocessor' | 'global_postprocessor';

export interface CodeUsesInput {
  /** The channel's own scripts. To read the global scripts themselves, give them here. */
  scripts: readonly { kind: ChannelScriptKind | GlobalScriptKind; text: string }[];
  /** The source first, then the destinations in their order. */
  connectors: readonly ConnectorInput[];
  /** The templates of the libraries linked to the channel. */
  templates: readonly TemplateInput[];
  /** Read for the values they put into maps; their own uses are not the channel's. */
  globalScripts: readonly { kind: GlobalScriptKind; text: string }[];
  /** One value of the configuration map. Never asked for a user or a password. */
  configuration?: (key: string) => string | undefined;
}

export const USES_LIMITS = {
  /** The steps of the work on one script. */
  maxSteps: 3_000_000,
  /** The steps of the work on one channel. */
  maxChannelSteps: 30_000_000,
  /**
   * The steps between two turns of the event loop, about 25 ms at most on a PC (the spec allows
   * 100 ms for one hold; a million steps came to 95 to 134 ms on a loaded one). One question
   * that takes more ends the reading of its script.
   */
  atOnce: 500_000,
  /** The tables one statement keeps; the rest is counted. */
  maxTables: 200,
} as const;

// ---------------------------------------------------------------------------------------
// The calls
// ---------------------------------------------------------------------------------------

/** Clients with `connect(host, port)`. */
const CONNECTS: Readonly<Record<string, UseKind>> = {
  Socket: 'network',
  TelnetClient: 'network',
  SMTPClient: 'mail',
  SMTPSClient: 'mail',
  AuthenticatingSMTPClient: 'mail',
};
/** A text given to one of these is an address; a stream or a reader is not. */
const TAKES_ADDRESS: Readonly<Record<string, Operation>> = {
  InputSource: 'read',
  StreamSource: 'read',
  StreamResult: 'write',
};
/** `parse(address)`, `build(address)`, `read(address)` of an XML parser. */
const XML_PARSERS = new Set([
  ...['DocumentBuilderFactory', 'DocumentBuilder', 'SAXParserFactory', 'SAXParser', 'XMLReader'],
  ...['SAXBuilder', 'SAXReader'],
]);
const FLUENT: Readonly<Record<string, Operation>> = {
  Get: 'read',
  Head: 'read',
  Options: 'read',
  Post: 'send',
  Put: 'send',
  Patch: 'send',
  Delete: 'delete',
};
/** Named, these can send anywhere in a way the design has no kind for. */
const OTHER_WAYS: Readonly<Record<string, NotReadReason>> = {
  Runtime: 'starts_a_program',
  ProcessBuilder: 'starts_a_program',
  KafkaProducer: 'unknown_library',
  InitialContext: 'unknown_library',
  InitialDirContext: 'unknown_library',
  InitialLdapContext: 'unknown_library',
  ConnectionFactory: 'unknown_library',
  ActiveMQConnectionFactory: 'unknown_library',
  JmsTemplate: 'unknown_library',
  MqttClient: 'unknown_library',
};
const REQUESTS: Readonly<Record<string, Operation>> = {
  HttpGet: 'read',
  HttpHead: 'read',
  GetMethod: 'read',
  HttpPost: 'send',
  HttpPut: 'send',
  HttpPatch: 'send',
  PostMethod: 'send',
  PutMethod: 'send',
  HttpDelete: 'delete',
  DeleteMethod: 'delete',
};
const DATA_SOURCES = new Set([
  ...['DataSource', 'BasicDataSource', 'HikariDataSource', 'HikariConfig', 'SQLServerDataSource'],
  ...['PGSimpleDataSource', 'MysqlDataSource', 'OracleDataSource'],
]);
const MAILS = new Set(['HtmlEmail', 'SimpleEmail', 'MultiPartEmail']);
/** `new X(path)`. */
const FILE_CLASSES: Readonly<Record<string, Operation>> = {
  FileWriter: 'write',
  FileOutputStream: 'write',
  FileReader: 'read',
  FileInputStream: 'read',
};
/** `new X(path)` or `new X(stream)`. */
const WRITERS = new Set(['PrintWriter', 'PrintStream', 'BufferedWriter', 'OutputStreamWriter']);
/** `Class.method`: which argument is a path, what is done with it, and whether it is a folder. */
type FileArgument = [argument: number, operation: Operation, isFolder?: true];
const FILE_METHODS: Readonly<Record<string, readonly FileArgument[]>> = {
  'FileUtil.write': [[0, 'write']],
  'FileUtil.read': [[0, 'read']],
  'FileUtil.readBytes': [[0, 'read']],
  'FileUtil.deleteFile': [[0, 'delete']],
  'Files.write': [[0, 'write']],
  'Files.writeString': [[0, 'write']],
  'Files.newOutputStream': [[0, 'write']],
  'Files.newBufferedWriter': [[0, 'write']],
  'Files.createFile': [[0, 'write']],
  'Files.readAllBytes': [[0, 'read']],
  'Files.readAllLines': [[0, 'read']],
  'Files.readString': [[0, 'read']],
  'Files.lines': [[0, 'read']],
  'Files.newInputStream': [[0, 'read']],
  'Files.newBufferedReader': [[0, 'read']],
  'Files.list': [[0, 'read', true]],
  'Files.walk': [[0, 'read', true]],
  'Files.newDirectoryStream': [[0, 'read', true]],
  'Files.copy': [
    [0, 'read'],
    [1, 'write'],
  ],
  'Files.move': [
    [0, 'read'],
    [1, 'write'],
  ],
  'Files.delete': [[0, 'delete']],
  'Files.deleteIfExists': [[0, 'delete']],
  'FileUtils.readFileToString': [[0, 'read']],
  'FileUtils.readFileToByteArray': [[0, 'read']],
  'FileUtils.readLines': [[0, 'read']],
  'FileUtils.openInputStream': [[0, 'read']],
  'FileUtils.listFiles': [[0, 'read', true]],
  'FileUtils.writeStringToFile': [[0, 'write']],
  'FileUtils.writeByteArrayToFile': [[0, 'write']],
  'FileUtils.writeLines': [[0, 'write']],
  'FileUtils.write': [[0, 'write']],
  'FileUtils.openOutputStream': [[0, 'write']],
  'FileUtils.copyFile': [
    [0, 'read'],
    [1, 'write'],
  ],
  'FileUtils.moveFile': [
    [0, 'read'],
    [1, 'write'],
  ],
  'FileUtils.copyFileToDirectory': [
    [0, 'read'],
    [1, 'write', true],
  ],
  'FileUtils.moveFileToDirectory': [
    [0, 'read'],
    [1, 'write', true],
  ],
  'FileUtils.deleteQuietly': [[0, 'delete']],
  'FileUtils.forceDelete': [[0, 'delete']],
  'BodyPublishers.ofFile': [[0, 'read']],
  'BodyHandlers.ofFile': [[0, 'write']],
};
/** Methods of the same classes that touch no content. */
const FILE_HARMLESS = new Set([
  ...['encode', 'decode', 'rtfToPlainText', 'exists', 'notExists', 'isDirectory', 'isRegularFile'],
  ...['size', 'createDirectories', 'createDirectory', 'getLastModifiedTime', 'isReadable'],
  ...['isWritable', 'forceMkdir', 'getFile', 'getTempDirectory', 'getTempDirectoryPath', 'sizeOf'],
  ...['byteCountToDisplaySize'],
]);

/** SQL is their first argument. */
const STATEMENTS = new Set([
  ...['executeQuery', 'executeCachedQuery', 'executeUpdate', 'executeLargeUpdate'],
  ...['executeUpdateAndGetGeneratedKeys', 'prepareStatement', 'prepareCall', 'addBatch', 'execute'],
]);
/** Only a database has these: without a known connection the use is still one. */
const ONLY_DATABASE = new Set([
  ...['executeQuery', 'executeCachedQuery', 'executeUpdate', 'executeLargeUpdate'],
  ...['executeUpdateAndGetGeneratedKeys', 'prepareStatement', 'prepareCall'],
]);

/** Calls that take a text of SQL in some class; which one, the text itself says. */
const MAY_TAKE_SQL =
  /^(?:execute[A-Za-z]{0,40}|addBatch|prepareStatement|prepareCall|query[A-Za-z]{0,40}|update)$/;
const SQL_START =
  /^[\s(;]{0,64}(?:--|\/\*|\{\s{0,8}(?:\?\s{0,8}=\s{0,8})?call\s|(?:select|insert|update|delete|merge|with|call|exec|execute|create|alter|drop|truncate|begin|declare|replace|upsert|set|use)\s)/i;
const INTO_DRIVER = /sqlserver|jtds|sybase|postgres|access/i;

type FileAct = [operation: Operation, argument: number, isFolder?: true];
const FTP_ACTS: Readonly<Record<string, FileAct>> = {
  storeFile: ['write', 0],
  storeFileStream: ['write', 0],
  storeUniqueFile: ['write', 0],
  appendFile: ['write', 0],
  appendFileStream: ['write', 0],
  retrieveFile: ['read', 0],
  retrieveFileStream: ['read', 0],
  listFiles: ['read', 0, true],
  listNames: ['read', 0, true],
  deleteFile: ['delete', 0],
  rename: ['write', 1],
};
const SFTP_ACTS: Readonly<Record<string, FileAct>> = {
  put: ['write', 1],
  get: ['read', 0],
  ls: ['read', 0, true],
  rm: ['delete', 0],
  rename: ['write', 1],
};
const PATH_ACTS: Readonly<Record<string, Operation>> = {
  listFiles: 'read',
  list: 'read',
  getInputStream: 'read',
  getOutputStream: 'write',
  createNewFile: 'write',
  delete: 'delete',
  renameTo: 'write',
  mkdir: 'write',
  mkdirs: 'write',
};
/** Calls on a thing that tell where it goes or what is done with it. */
const TOLD = new Set([
  ...['connect', 'changeWorkingDirectory', 'cd', 'setRequestMethod', 'setDoOutput', 'setURI'],
  ...['setUrl', 'setURL', 'setJdbcUrl', 'setServerName', 'setPortNumber', 'setPort'],
  ...['setDatabaseName', 'setHostName', 'setSmtpPort', 'send', 'uri', 'POST', 'PUT', 'DELETE'],
  ...Object.keys(FTP_ACTS),
  ...Object.keys(SFTP_ACTS),
  ...Object.keys(PATH_ACTS),
]);

/** Functions every script has; any other one that is not found may do anything. */
const KNOWN_CALLS = new Set([
  ...['if', 'for', 'while', 'switch', 'catch', 'function', 'return', 'typeof', 'each', 'in', 'of'],
  ...['and', 'delete', 'void', 'throw', 'case', 'else', 'do', 'instanceof', 'new', 'super'],
  ...[
    'String',
    'Number',
    'Boolean',
    'Array',
    'Object',
    'Date',
    'RegExp',
    'Error',
    'XML',
    'XMLList',
  ],
  ...['QName', 'Namespace', 'parseInt', 'parseFloat', 'isNaN', 'isFinite', 'Symbol', 'TypeError'],
  ...['encodeURIComponent', 'decodeURIComponent', 'encodeURI', 'decodeURI', 'escape', 'unescape'],
  ...['importPackage', 'importClass', 'isXMLName', 'print', 'BigInt', 'Uint8Array'],
  ...['$', ...Object.keys(MAP_CALLS), '$h'],
  ...['validate', 'createSegment', 'createSegmentAfter', 'getArrayOrXmlLength', 'getAttachments'],
  ...['addAttachment', 'updateAttachment', 'getAttachment', 'getAttachmentIds', 'removeAttachment'],
  ...['newStringOrUndefined', 'newBooleanOrUndefined', 'newNumberOrUndefined', 'type'],
]);
/** Libraries whose classes the lists above cover. */
const KNOWN_PACKAGES = [
  ...['java', 'javax', 'com.mirth.connect', 'org.apache', 'org.w3c', 'org.xml', 'org.json'],
  ...['org.joda', 'org.bouncycastle', 'org.dom4j', 'org.jdom', 'org.jdom2', 'org.mozilla'],
  ...['org.jsoup', 'org.postgresql', 'org.mariadb', 'com.google.gson', 'com.google.common'],
  ...['com.fasterxml', 'com.microsoft.sqlserver', 'com.mysql', 'com.zaxxer', 'com.jcraft'],
  ...['com.itextpdf', 'com.lowagie', 'ca.uhn.hl7v2', 'oracle', 'net.sourceforge.jtds', 'jcifs'],
  ...['com.ibm.db2'],
];
const PACKAGE_ROOTS = new Set(['org', 'com', 'net', 'edu', 'io', 'ca', 'oracle', 'jcifs']);

const CONTEXTS: Readonly<Record<ScriptKind, string>> = {
  deploy: 'CHANNEL_DEPLOY',
  undeploy: 'CHANNEL_UNDEPLOY',
  preprocessor: 'CHANNEL_PREPROCESSOR',
  postprocessor: 'CHANNEL_POSTPROCESSOR',
  attachment: 'CHANNEL_ATTACHMENT',
  batch: 'CHANNEL_BATCH',
  global_deploy: 'GLOBAL_DEPLOY',
  global_undeploy: 'GLOBAL_UNDEPLOY',
  global_preprocessor: 'GLOBAL_PREPROCESSOR',
  global_postprocessor: 'GLOBAL_POSTPROCESSOR',
  filter: 'FILTER_TRANSFORMER',
  transformer: 'FILTER_TRANSFORMER',
  response_transformer: 'DESTINATION_RESPONSE_TRANSFORMER',
  connector_script: 'RECEIVER_OR_DISPATCHER',
  after_script: 'RECEIVER_OR_DISPATCHER',
  statement: 'NONE',
  after_statement: 'NONE',
};
const CONTEXT_WORDS = new Set([
  ...Object.values(CONTEXTS),
  ...['SOURCE_RECEIVER', 'SOURCE_FILTER_TRANSFORMER', 'DESTINATION_FILTER_TRANSFORMER'],
  ...['DESTINATION_DISPATCHER'],
]);

const has = (table: object, name: string): boolean => Object.hasOwn(table, name);
const take = <T>(table: Readonly<Record<string, T>>, name: string): T | undefined =>
  has(table, name) ? table[name] : undefined;

// ---------------------------------------------------------------------------------------
// The walk
// ---------------------------------------------------------------------------------------

interface Told {
  name: string;
  env: Env;
  at: number;
  args: Range[];
}
/** A connection, a client or a file, and what the scripts do with it. */
interface Thing {
  made: Made;
  /** It was made in a script of this channel, not only found through a map. */
  walked: boolean;
  told: Told[];
}
interface Read {
  place: ScriptPlace;
  on: boolean;
  reason: NotReadReason | undefined;
  found: number;
}

class Reader {
  readonly reads: Read[] = [];
  readonly uses: CodeUse[] = [];
  readonly dropped = { values: 0, uses: 0, tables: 0, alternatives: 0 };
  private readonly units: Unit[] = [];
  private readonly readOf = new Map<Unit, Read>();
  private readonly globals: Unit[] = [];
  private readonly templates: Unit[] = [];
  private readonly fields: { unit: Unit; database: NonNullable<ConnectorInput['database']> }[] = [];
  private readonly writes = new Map<string, MapWrite[]>();
  private readonly things = new Map<string, Thing>();
  private readonly walked = new Set<Func>();
  private readonly entered = new Set<number>();
  /** Per script: the kinds of the classes it names, with the line of the first. */
  private readonly named = new Map<Unit, Map<UseKind, { env: Env; at: number }>>();
  /** Per script: the kinds something was said of. */
  private readonly told = new Map<Unit, Set<UseKind>>();
  private readonly mailHosts: { port: boolean; ref: Ref }[] = [];
  private readonly mailSends: { env: Env; at: number }[] = [];
  private readonly resolver: Resolver;
  private readonly kinds: KindReader;
  /** Some code puts values into a map under a key nobody can tell, or was not read. */
  private hasOpenWrites = false;
  private rank = 0;
  /** Some script makes a file object: only then a value can be one. */
  private hasFiles = false;
  private channelSteps: number = USES_LIMITS.maxChannelSteps;

  constructor(private readonly input: CodeUsesInput) {
    this.resolver = new Resolver(new Budget(0), this.templates, this.writes, input.configuration);
    this.kinds = new KindReader(
      this.resolver,
      this.templates,
      this.writes,
      () => this.hasOpenWrites,
    );
  }

  /** The whole work. At each `yield` the caller can give the event loop back. */
  *read(): Generator<void, CodeUses> {
    yield* this.build(this.input);
    yield* this.findWrites();
    for (const { script } of [...this.units, ...this.globals, ...this.templates]) {
      this.hasFiles ||= script.toks.some(
        (tok) => tok.t === 'id' && /^(?:File|Paths?)$/.test(tok.v),
      );
      yield;
    }
    return yield* this.run();
  }

  // --- What there is to read -----------------------------------------------------------

  private *script(code: string): Generator<void, Script> {
    const budget = this.budget();
    const script = new Script(code, budget, true);
    try {
      const steps = script.read(code, budget);
      while (steps.next().done !== true) {
        yield;
        budget.rested();
      }
    } catch (error) {
      if (!(error instanceof StepLimit)) throw error;
      const empty = new Script('', new Budget(1));
      empty.bad = 'too_large';
      return empty;
    } finally {
      this.channelSteps -= budget.used;
    }
    return script;
  }

  private budget(): Budget {
    const steps = Math.max(0, Math.min(USES_LIMITS.maxSteps, this.channelSteps));
    return new Budget(steps, USES_LIMITS.atOnce);
  }

  private place(place: ScriptPlace, on: boolean, reason?: NotReadReason): Read {
    const read = { place, on, reason, found: 0 };
    this.reads.push(read);
    return read;
  }

  private *unit(read: Read, code: string, group?: Unit[]): Generator<void, Unit> {
    this.rank += 1;
    const unit: Unit = {
      rank: this.rank,
      place: read.place,
      on: read.on,
      script: yield* this.script(code),
      group: group ?? [],
    };
    unit.group.push(unit);
    read.reason ??= unit.script.bad;
    this.units.push(unit);
    this.readOf.set(unit, read);
    return unit;
  }

  private *build(input: CodeUsesInput): Generator<void, void> {
    const unit = this.unit.bind(this);
    const place = this.place.bind(this);
    const read = this.script.bind(this);
    const nextRank = (): number => (this.rank += 1);
    const units = this.globals;
    function* scripts(
      list: CodeUsesInput['scripts'],
      kinds: readonly ScriptKind[],
    ): Generator<void, void> {
      for (const kind of kinds) {
        for (const script of list) {
          if (script.kind === kind) yield* unit(place({ kind }, true), script.text);
        }
      }
    }
    function* globals(kinds: readonly ScriptKind[]): Generator<void, void> {
      for (const { kind, text } of input.globalScripts) {
        if (!kinds.includes(kind)) continue;
        const one: Unit = {
          rank: nextRank(),
          place: { kind },
          on: true,
          script: yield* read(text),
          group: [],
        };
        one.group.push(one);
        units.push(one);
      }
    }
    yield* globals(['global_deploy', 'global_preprocessor']);
    yield* scripts(input.scripts, ['global_deploy', 'deploy', 'batch', 'attachment']);
    const [source, ...rest] = input.connectors;
    function* own(
      connector: ConnectorInput,
      kind: 'connector_script' | 'after_script',
    ): Generator<void, void> {
      for (const script of connector.scripts) {
        if (script.kind !== kind) continue;
        const at = { kind, connector: connector.number };
        yield* unit(place(at, connector.on && script.on !== false), script.text);
      }
    }
    if (source !== undefined) {
      yield* own(source, 'connector_script');
      yield* this.database(source);
    }
    yield* scripts(input.scripts, ['global_preprocessor', 'preprocessor']);
    if (source !== undefined) {
      yield* this.steps(source, 'filter', source.rules);
      yield* this.steps(source, 'transformer', source.steps);
    }
    for (const connector of rest) {
      yield* this.steps(connector, 'filter', connector.rules);
      yield* this.steps(connector, 'transformer', connector.steps);
      yield* own(connector, 'connector_script');
      yield* this.database(connector);
      yield* own(connector, 'after_script');
      yield* this.steps(connector, 'response_transformer', connector.responseSteps);
    }
    yield* scripts(input.scripts, ['postprocessor', 'global_postprocessor']);
    if (source !== undefined) {
      yield* this.steps(source, 'response_transformer', source.responseSteps);
      yield* own(source, 'after_script');
    }
    yield* scripts(input.scripts, ['undeploy', 'global_undeploy']);
    yield* globals(['global_postprocessor', 'global_undeploy']);
    for (const { name, type, text, contexts } of input.templates) {
      // Nobody but a person uses its text.
      if (type === 'drag_and_drop') continue;
      this.rank += 1;
      const words = contexts.map((word) => word.toUpperCase());
      const unit: Unit = {
        rank: this.rank,
        place: { kind: 'connector_script' },
        on: true,
        script: yield* this.script(text),
        group: [],
        template: name,
      };
      if (words.length > 0 && words.every((word) => CONTEXT_WORDS.has(word))) {
        unit.linked = (kind) => {
          const word = CONTEXTS[kind];
          return words.some((one) =>
            word === 'FILTER_TRANSFORMER'
              ? one.endsWith('_FILTER_TRANSFORMER')
              : word === 'RECEIVER_OR_DISPATCHER'
                ? one === 'SOURCE_RECEIVER' || one === 'DESTINATION_DISPATCHER'
                : one === word,
          );
        };
      }
      this.templates.push(unit);
    }
  }

  private *database(connector: ConnectorInput): Generator<void, void> {
    const { database } = connector;
    if (database === undefined) return;
    const { url, driver = '', statement, afterStatement, afterStatementOn = true } = database;
    for (const [kind, text, runs] of [
      ['statement', statement, true],
      ['after_statement', afterStatement, afterStatementOn],
    ] as const) {
      if (text === undefined || text.trim() === '') continue;
      const place = { kind, connector: connector.number };
      const unit = yield* this.unit(this.place(place, connector.on && runs), '');
      this.fields.push({ unit, database: { url, driver, statement: text } });
    }
  }

  private *steps(
    connector: ConnectorInput,
    kind: 'filter' | 'transformer' | 'response_transformer',
    list: readonly StepInput[],
  ): Generator<void, void> {
    const group: Unit[] = [];
    function* add(
      self: Reader,
      step: StepInput,
      outside: number[],
      outsideOn: boolean,
    ): Generator<void, void> {
      const number = [...outside, step.number];
      const on = outsideOn && step.on;
      const place = { kind, connector: connector.number, step: number };
      if (step.type === 'iterator') {
        for (const expression of step.expressions ?? []) {
          yield* self.unit(self.place(place, on), expression, group);
        }
        if (number.length >= RESULT_LIMITS.maxStepDepth) self.place(place, on, 'unknown_step');
        else for (const inner of step.steps ?? []) yield* add(self, inner, number, on);
        return;
      }
      const reason =
        step.type === 'external_script'
          ? 'outside_file'
          : isIncomplete(step)
            ? 'unknown_step'
            : step.type === 'xslt' && readsOutside(step.stylesheet ?? '')
              ? 'outside_file'
              : undefined;
      const read = self.place(place, on, reason);
      // What it puts into the maps, nobody can tell.
      if (reason !== undefined) self.hasOpenWrites = true;
      if (step.type === 'script' && step.text !== undefined)
        yield* self.unit(read, step.text, group);
      const made: Unit[] = [];
      for (const text of step.expressions ?? []) made.push(yield* self.unit(read, text, group));
      if (step.type !== 'mapper' || step.variable === undefined) return;
      const map = MAPPER_SCOPES[step.scope ?? 'channel'];
      // The default stands when the mapping gives nothing: either can be the value.
      const values = made.filter((unit) => unit.script.n > 0);
      for (const unit of values.toReversed()) {
        const write = { map, key: step.variable, unit, at: 0, from: 0, to: unit.script.n };
        self.addWrite({ ...write, final: unit === values.at(-1) });
      }
    }
    for (const step of list) yield* add(this, step, [], connector.on);
  }

  private addWrite(write: MapWrite): void {
    const list = this.writes.get(write.key) ?? [];
    list.push(write);
    this.writes.set(write.key, list);
  }

  /** Every value the scripts put into a map under a key that is written out. */
  private *findWrites(): Generator<void, void> {
    const channel = [...this.units, ...this.globals];
    // A template nobody calls puts nothing: the functions that are called, through others too.
    const called = new Set<string>();
    const waiting: string[] = [];
    const calls = (unit: Unit, from: number, to: number, outside = false): void => {
      const s = unit.script;
      for (let i = from; i < to; i += 1) {
        if (outside && s.funcOf[i] !== -1) continue;
        const name = s.is(i + 1, '(') ? s.id(i) : undefined;
        if (name !== undefined && !called.has(name)) {
          called.add(name);
          waiting.push(name);
        }
      }
    };
    for (const unit of channel) {
      calls(unit, 0, unit.script.n);
      yield;
    }
    // Code of a template outside its functions runs without a call.
    for (const unit of this.templates) {
      calls(unit, 0, unit.script.n, true);
      yield;
    }
    const reached = new Set<Func>();
    let steps = 0;
    for (let name = waiting.pop(); name !== undefined; name = waiting.pop()) {
      for (const unit of this.templates) {
        for (const func of unit.script.byName.get(name) ?? []) {
          // A function in a function was read with the one around it.
          if (reached.has(func)) continue;
          reached.add(func);
          calls(unit, func.from, func.to);
          steps += 20 + func.to - func.from;
          if (steps > USES_LIMITS.atOnce / 2) {
            steps = 0;
            yield;
          }
        }
        steps += 1;
      }
    }
    for (const unit of [...channel, ...this.templates].sort((a, b) => a.rank - b.rank)) {
      const s = unit.script;
      if (s.bad !== undefined) this.hasOpenWrites = true;
      for (let i = 0; i < s.n; i += 1) {
        const name = s.id(i);
        if (name === undefined) continue;
        let map: MapName | undefined;
        let open = -1;
        if (/^get(?:Channel|Connector|Source|Response)Map$/.test(name.slice(0, 20))) {
          // connectorMessage.getChannelMap().put(...), or the map under another name.
          const isRead = s.is(i + 3, '.') && !/^put/.test(s.id(i + 4)?.slice(0, 8) ?? '');
          if (!isRead) this.hasOpenWrites = true;
        }
        if (has(MAP_OBJECTS, name) && !s.is(i - 1, '.')) {
          const does = s.is(i + 1, '.') ? s.id(i + 2) : undefined;
          if (does === 'put') {
            map = MAP_OBJECTS[name];
            open = i + 3;
          } else if (
            does === undefined ||
            /^(?:put|merge|compute|replace)/.test(does.slice(0, 8))
          ) {
            this.hasOpenWrites = true;
          }
        } else if (has(MAP_CALLS, name) && !s.is(i - 1, '.')) {
          map = MAP_CALLS[name];
          open = i + 1;
        }
        if (map === undefined || !s.is(open, '(') || s.defines(name)) continue;
        if (unit.template !== undefined) {
          const func = s.funcs[s.funcOf[i] ?? -1];
          if (func !== undefined && !reached.has(func)) continue;
        }
        const [key, value] = s.args(open, new Budget(s.n + 10));
        const literal = key === undefined || key[1] !== key[0] + 1 ? undefined : s.toks[key[0]];
        if (value === undefined) continue;
        if (literal?.t !== 'str') {
          if (!this.kinds.isPlain(this.rootOf(unit, i), value)) this.hasOpenWrites = true;
          continue;
        }
        this.addWrite({
          map,
          key: literal.v,
          unit,
          at: i,
          from: value[0],
          to: value[1],
          final: true,
        });
      }
      yield;
    }
  }
  /** The place `i` of a unit, as if nobody told what its function is called with. */
  private rootOf(unit: Unit, i: number): Env {
    const func = unit.script.funcs[unit.script.funcOf[i] ?? -1];
    return func === undefined ? this.resolver.rootEnv(unit) : this.resolver.uncalledEnv(unit, func);
  }

  // --- Reading -------------------------------------------------------------------------

  private *run(): Generator<void, CodeUses> {
    for (const unit of this.units) yield* this.guarded(unit, () => this.whole(unit));
    yield* this.linkedTemplates();
    // A function nobody calls: first those no other one names, so that a call gives the rest
    // their arguments.
    for (const unit of this.units) {
      yield* this.guarded(unit, function* (self) {
        if (unit.script.bad !== undefined) return;
        const left = unit.script.funcs.filter((func) => func.names.length > 0);
        const named = new Set<string>();
        for (let i = 0; i < unit.script.n; i += 1) {
          if (unit.script.is(i + 1, '(') && unit.script.id(i - 1) !== 'function') {
            named.add(unit.script.id(i) ?? '');
          }
        }
        const alone = left.filter((func) => !func.names.some((name) => named.has(name)));
        for (const func of [...alone, ...left]) {
          if (!self.walked.has(func)) yield* self.enter(self.resolver.uncalledEnv(unit, func));
        }
      });
    }
    for (const field of this.fields) yield* this.guarded(field.unit, () => this.fieldUse(field));
    for (const thing of [...this.things.values()]) {
      yield* this.guarded(thing.made.env.root, () => this.thingUses(thing));
    }
    for (const send of this.mailSends) yield* this.guarded(send.env.root, () => this.mailUse(send));
    this.namedOnly();
    this.dropped.alternatives += this.resolver.dropped;
    const scripts = this.reads.map((read): ScriptRead => {
      const { place, on, reason } = read;
      if (reason !== undefined) return { place, on, state: 'not_read', reason };
      return { place, on, state: read.found > 0 ? 'uses' : 'no_use' };
    });
    return checkedResult({ scripts: merged(scripts), uses: this.uses, dropped: this.dropped });
  }

  /** A template is part of every script it is linked to; the steps of a connector are one. */
  private *linkedTemplates(): Generator<void, void> {
    const outside = this.templates.filter(({ script }) => {
      if (script.bad !== undefined) return true;
      for (let i = 0; i < script.n; i = script.skip[i] || i + 1) if (!script.skip[i]) return true;
      return false;
    });
    yield;
    if (outside.length === 0) return;
    const done = new Set<Unit[]>();
    for (const { group } of this.units) {
      if (done.has(group)) continue;
      done.add(group);
      const unit = group.find((one) => one.on) ?? group[0];
      if (unit === undefined || CONTEXTS[unit.place.kind] === 'NONE') continue;
      yield* this.guarded(unit, function* (self) {
        for (const template of outside) {
          if (template.linked?.(unit.place.kind) === false) continue;
          // A template the reader cannot read may do anything in the script.
          if (template.script.bad !== undefined) self.flag(unit, template.script.bad);
          else yield* self.walk(self.resolver.templateEnv(template, unit), 0, template.script.n);
        }
      });
    }
  }

  private flag(unit: Unit, reason: NotReadReason): void {
    const read = this.readOf.get(unit);
    if (read !== undefined) read.reason ??= reason;
  }

  private *guarded(
    unit: Unit,
    work: (self: Reader) => Generator<void, void> | void,
  ): Generator<void, void> {
    yield;
    const budget = this.budget();
    this.resolver.budget = budget;
    try {
      const steps = work(this);
      while (steps && steps.next().done !== true) {
        yield;
        budget.rested();
      }
    } catch (error) {
      if (!(error instanceof StepLimit)) throw error;
      this.flag(unit, 'too_large');
    } finally {
      this.channelSteps -= budget.used;
    }
  }

  private *whole(unit: Unit): Generator<void, void> {
    if (unit.script.bad !== undefined) return;
    yield* this.walk(this.resolver.rootEnv(unit), 0, unit.script.n);
  }

  private *enter(env: Env): Generator<void, void> {
    const { func } = env;
    if (func === null || this.entered.has(env.id)) return;
    this.entered.add(env.id);
    this.walked.add(func);
    if (env.depth > RESOLVE_LIMITS.maxCalls) {
      this.flag(env.root, 'too_large');
      return;
    }
    yield* this.walk(env, func.from, func.to);
  }

  private *walk(env: Env, from: number, to: number): Generator<void, void> {
    const s = env.unit.script;
    const { budget } = this.resolver;
    for (let i = from; i < to; i += 1) {
      budget.spend(2);
      if (budget.isLong) yield;
      // A function with a name is read where it is called.
      const end = s.skip[i] ?? 0;
      if (end > i) {
        i = end - 1;
        continue;
      }
      const name = s.id(i);
      if (name === undefined) {
        if (s.is(i + 1, '(') && this.isMadeCall(env, i)) this.flag(env.root, 'code_at_run_time');
        continue;
      }
      this.follows(env, i, name);
      if (!s.is(i - 1, '.')) this.classNamed(env, i, name);
      else if (ONLY_DATABASE.has(name) || name.startsWith('routeMessage')) {
        // var run = connection.executeQuery: the call has another name.
        if (!s.is(i + 1, '(') && !s.is(i + 1, '.')) this.flag(env.root, 'code_at_run_time');
      }
      if (s.is(i + 1, '(')) yield* this.call(env, i, name, i + 1);
      else yield* this.valueNamed(env, i, name);
      this.mention(env, i, name);
    }
  }

  /** A name that is not called: a function given away, a member that can be a call itself. */
  private *valueNamed(env: Env, i: number, name: string): Generator<void, void> {
    const s = env.unit.script;
    const isMember = s.is(i - 1, '.');
    if (name === 'new' && !isMember) {
      // new Thing; without brackets
      let last = i + 1;
      while (s.is(last + 1, '.') && s.id(last + 2) !== undefined) last += 2;
      if (s.is(last + 1, '(') || s.id(last) === 'function') return;
      if (s.is(last + 1, '[')) return this.flag(env.root, 'code_at_run_time');
      const cls = this.resolver.className(env, i + 1, last + 1);
      const own = this.resolver.functions(env, s.id(last) ?? '', false).length > 0;
      if (!own && (cls === undefined || !canMake(cls, 0))) this.flag(env.root, 'unknown_class');
      return;
    }
    // Whoever holds it can call it.
    for (const { unit, func } of this.resolver.functions(env, name, isMember)) {
      if (unit.template === undefined || this.walked.has(func)) continue;
      yield* this.enter(this.resolver.givenEnv(env, unit, func));
    }
    if ((name === 'in' || name === 'of') && !isMember) {
      const loop = s.eachIn(i);
      if (loop !== undefined && this.kinds.isStrange(env, loop)) {
        this.flag(env.root, 'unknown_class');
      }
      return;
    }
    if (!isMember || s.is(i + 1, '.') || s.is(i - 2, '.')) return;
    // client.data is client.getData() for a thing of Java.
    const start = s.chainStart(i, this.resolver.budget);
    if (start < i - 1 && this.kinds.isStrange(env, [start, i - 1])) {
      this.flag(env.root, 'unknown_class');
    }
  }

  /** Code that is made or found when the script runs, and libraries nobody here knows. */
  private follows(env: Env, i: number, name: string): void {
    const s = env.unit.script;
    const dotted = s.is(i - 1, '.');
    if (NOT_FOLLOWED.has(name) && !(name === 'Function' && !s.is(i + 1, '('))) {
      if (!harmless(s, i, name)) this.flag(env.root, 'code_at_run_time');
    }
    if (this.changesAll(env, i, name)) this.flag(env.root, 'code_at_run_time');
    if (dotted) return;
    if (['load', 'require', 'with'].includes(name) && s.is(i + 1, '(')) {
      this.flag(env.root, 'code_at_run_time');
    }
    if (s.computedRoot(i)) this.flag(env.root, 'code_at_run_time');
    const from = name === 'Packages' ? i + 2 : i;
    if ((name === 'Packages' && s.is(i + 1, '.')) || PACKAGE_ROOTS.has(name)) {
      if (s.defines(name) || (name !== 'Packages' && !s.is(i + 1, '.'))) return;
      let end = from;
      while (s.is(end + 1, '.') && s.id(end + 2) !== undefined && end < from + 40) end += 2;
      const path = (s.path(from, end + 1) ?? []).join('.');
      if (!KNOWN_PACKAGES.some((known) => path === known || path.startsWith(`${known}.`))) {
        this.flag(env.root, 'unknown_library');
      }
    }
  }

  /** What `'' + thing` or a method of every text does from now on, given by a value. */
  private changesAll(env: Env, i: number, name: string): boolean {
    const s = env.unit.script;
    if (name === '__proto__' || name === '__defineGetter__') return true;
    const dotted = s.is(i - 1, '.');
    let set = i + 1;
    if (name === 'prototype' && dotted) {
      // String.prototype.trim = , String.prototype['trim'] = , Thing.prototype =
      if (s.is(set, '[')) set = (s.match[set] ?? set) + 1;
      else if (s.is(set, '.')) set += 2;
      if (!s.is(set, '=')) return false;
    } else if (!CALLED_UNSEEN.has(name)) return false;
    else if (!(dotted ? s.is(set, '=') : s.is(set, ':') || s.is(set, '='))) return false;
    // The code of a function is read where it stands.
    return s.id(set + 1) !== 'function' && !(name === 'prototype' && s.is(set + 1, '{'));
  }

  /** `object[name](...)` and `make()(...)`: nobody can tell what is called. */
  private isMadeCall(env: Env, i: number): boolean {
    const s = env.unit.script;
    if (s.is(i, ']')) return true;
    if (!s.is(i, ')')) return false;
    let open = s.match[i] ?? -1;
    // if (a) (b).c(): no call.
    const before = s.id(open - 1);
    if (before !== undefined && ['if', 'for', 'while', 'each', 'with'].includes(before)) {
      return false;
    }
    while (s.is(open, '(')) open += 1;
    // (function () {...})()
    return s.id(open) !== 'function' && !s.funcs.some((func) => func.start === open);
  }

  /** A class nobody here knows can reach anything; its name is not said. */
  private classNamed(env: Env, i: number, name: string): void {
    const s = env.unit.script;
    const isRoot = (JAVA.has(name) || PACKAGE_ROOTS.has(name)) && s.is(i + 1, '.');
    if (!isRoot && !/^[A-Z]/.test(name)) return;
    if (s.defines(name) || s.id(i - 1) === 'instanceof') return;
    let end = i;
    while (s.is(end + 1, '.') && s.id(end + 2) !== undefined && end < i + 40) end += 2;
    let at = i;
    if (isRoot) {
      if (s.is(i - 1, '(') && ['importClass', 'importPackage'].includes(s.id(i - 2) ?? '')) return;
      while (at <= end && !/^[A-Z]/.test(at === i ? '' : (s.id(at) ?? ''))) at += 2;
      // A package held in a name: its classes are named somewhere else.
      if (at > end) return this.flag(env.root, 'code_at_run_time');
    } else {
      if (s.is(i + 1, ':') && !s.is(i - 1, '?')) return;
      // SENT, QUEUED, MAX_ROWS: a value, unless something is made or called of it.
      const made = s.id(i - 1) === 'new' || s.is(i + 1, '.');
      if (/^[A-Z0-9_$]+$/.test(name) && !made) return;
    }
    const cls = (s.id(at) ?? '').split('$', 1)[0] as string;
    const reported = has(CLASSES, cls) || READ_CLASSES.has(cls);
    if (reported) {
      // var write = FileUtil.write
      const member = s.id(at + 2);
      const taken = s.is(at + 1, '.') && at + 2 === end && !s.is(end + 1, '(');
      if (taken && member !== 'class' && /^[a-z]/.test(member ?? '')) {
        this.flag(env.root, 'code_at_run_time');
      }
      return;
    }
    if (hasList(cls) || has(OTHER_WAYS, cls) || NOT_FOLLOWED.has(cls)) return;
    if (!isRoot) {
      const others = [...env.unit.group, ...this.templates];
      const own = (unit: Unit): boolean =>
        unit.script.defines(name) || unit.script.funcs.some((func) => func.names.includes(name));
      if (own(env.unit) || others.some(own)) return;
    }
    this.flag(env.root, 'unknown_class');
  }

  private mention(env: Env, i: number, name: string): void {
    const kind = take(CLASSES, name);
    const other = take(OTHER_WAYS, name);
    if (kind === undefined && other === undefined) return;
    const s = env.unit.script;
    if (s.defines(name) || s.funcs.some((func) => func.names.includes(name))) return;
    // msg.URL is a field of the message.
    const start = s.chainStart(i, this.resolver.budget);
    const root = s.id(start) === 'new' ? s.id(start + 1) : s.id(start);
    if (s.is(i - 1, '.') && !JAVA.has(root ?? '') && !PACKAGE_ROOTS.has(root ?? '')) return;
    // importClass(java.net.URL) names it and uses nothing.
    if (s.is(start - 1, '(') && ['importClass', 'importPackage'].includes(s.id(start - 2) ?? '')) {
      return;
    }
    if (s.is(i + 1, ':')) return;
    if (other !== undefined) {
      this.flag(env.root, other);
      return;
    }
    const kinds = this.named.get(env.root) ?? new Map<UseKind, { env: Env; at: number }>();
    if (kind !== undefined && !kinds.has(kind)) kinds.set(kind, { env, at: i });
    this.named.set(env.root, kinds);
  }

  /** A class is named and nothing was found of it: a use whose address is not known. */
  private namedOnly(): void {
    for (const [unit, kinds] of this.named) {
      for (const [kind, { env, at }] of kinds) {
        if (this.told.get(unit)?.has(kind) !== true) this.add(env, at, kind, 'not_known', NOT_READ);
      }
    }
  }

  // --- One call ------------------------------------------------------------------------

  private *call(env: Env, at: number, name: string, open: number): Generator<void, void> {
    const { resolver } = this;
    const s = env.unit.script;
    const { budget } = resolver;
    if (s.id(at - 1) === 'function' && !s.is(at - 2, '.')) return;
    const args = s.args(open, budget);
    const ref = (i: number): Ref | undefined => {
      const range = args[i];
      return range === undefined ? undefined : resolver.ref(env, range);
    };
    function* run(self: Reader, found: { unit: Unit; func: Func }[]): Generator<void, void> {
      for (const { unit, func } of found) {
        const inside = resolver.callEnv(env, open, unit, func);
        if (inside !== undefined) yield* self.enter(inside);
      }
    }

    const start = s.chainStart(at, budget);
    if (s.id(start) === 'new' && s.path(start + 1, at + 1) !== undefined) {
      const cls = resolver.className(env, start + 1, at + 1);
      const mine = start + 1 === at ? resolver.functions(env, name, false) : [];
      if (mine.length > 0) yield* run(this, mine);
      else if (cls === undefined) this.flag(env.root, 'code_at_run_time');
      else {
        if (!canMake(cls, args.length) && !has(OTHER_WAYS, cls))
          this.flag(env.root, 'unknown_class');
        if (readsMembers(cls, 'new') && !args.every((range) => this.kinds.isData(env, range)))
          this.flag(env.root, 'unknown_class');
        // It runs what it is given.
        if (cls === 'Thread') this.flag(env.root, 'code_at_run_time');
        if (WRAPS.has(cls)) this.handedOver(env, args);
        this.construct(env, at, open, cls, args);
        const reads = cls === 'File' || cls === 'RandomAccessFile' || has(FILE_CLASSES, cls);
        if (!reads && !WRITERS.has(cls))
          this.passed(env, at, cls === 'Scanner' ? 'read' : 'not_known', args);
      }
      return;
    }

    if (!s.is(at - 1, '.')) {
      const mine = resolver.functions(env, name, false);
      if (mine.length > 0) yield* run(this, mine);
      else if (s.defines(name)) this.flag(env.root, 'code_at_run_time');
      else if (!KNOWN_CALLS.has(name)) this.flag(env.root, 'function_not_found');
      return;
    }

    const receiver: Range = [start, at - 1];
    const holder = s.path(...receiver);
    const isMap = holder?.length === 1 && has(MAP_OBJECTS, holder[0] as string);
    if (isMap && !s.defines(holder[0] as string) && !CALLS_BACK.has(name)) {
      // A map of the engine: what is on its list does nothing here.
      if (
        listed('map:', name, args.length) !== undefined &&
        !this.kinds.isReplaced(env, ENGINE_MAP, name)
      )
        return;
    }
    const cls = holder === undefined ? undefined : resolver.className(env, ...receiver);

    if (name === 'call' || name === 'apply' || name === 'bind') {
      // Array.prototype.slice.call(arguments); a function of the script is read on its own.
      const [root = '', middle] = holder ?? [];
      const plain = middle === 'prototype' && ['Array', 'Object', 'String'].includes(root);
      const called = holder?.at(-1) ?? '';
      const own = [true, false].some((m) => resolver.functions(env, called, m).length > 0);
      if (!plain && !own) this.flag(env.root, 'code_at_run_time');
      return;
    }

    // Class.method(...)
    if (name === 'createDatabaseConnection' && cls === 'DatabaseConnectionFactory') {
      this.make(env, open, name);
      return;
    }
    if (cls === 'DatabaseConnectionFactory' && name === 'createConnection') {
      this.make(env, open, name);
      return;
    }
    if (cls === 'DriverManager') {
      if (name === 'getConnection') this.make(env, open, 'DriverManager');
      return;
    }
    const known = take(FILE_METHODS, `${cls}.${name}`);
    if (known !== undefined || cls === 'FileUtil' || cls === 'Files' || cls === 'FileUtils') {
      for (const [i, operation, isFolder] of known ?? []) {
        this.address(env, at, 'file', operation, ref(i), folder(isFolder === true));
      }
      if (known === undefined && !FILE_HARMLESS.has(name)) {
        this.add(env, at, 'file', 'not_known', NOT_READ);
      }
      return;
    }
    if (cls === 'SMTPConnectionFactory' && name === 'createSMTPConnection') {
      // Without arguments: the mail server of the engine's own settings, which nobody gave.
      if (args.length === 0) this.add(env, at, 'mail', 'send', NOT_READ);
      else this.segments(env, at, 'mail', 'send', pair(ref(0), ref(1)), server());
      return;
    }
    if (cls === 'Transport' && name === 'send') {
      this.mailSends.push({ env, at });
      return;
    }
    if (
      (cls === 'HttpRequest' && name === 'newBuilder') ||
      (cls === 'Jsoup' && name === 'connect')
    ) {
      this.request(env, at, open, ref(0));
      return;
    }
    if (cls === 'Request' && has(FLUENT, name)) {
      this.address(env, at, 'web', FLUENT[name] as Operation, ref(0), webAddress);
      return;
    }
    if (cls === 'SocketChannel' && name === 'open') {
      if (args.length > 0) this.address(env, at, 'network', 'send', ref(0), server());
      else this.make(env, open, 'Socket');
      return;
    }
    if (cls === 'ChannelUtil') {
      if (!CHANNEL_QUESTIONS.has(name)) this.flag(env.root, 'unknown_class');
      return;
    }
    if (name === 'isReachable') {
      this.address(env, at, 'network', 'read', resolver.ref(env, receiver), server());
      return;
    }

    if (name === 'routeMessage' || name === 'routeMessageByChannelId') {
      if (resolver.functions(env, name, true).length === 0) {
        const shape = channelTarget(name === 'routeMessageByChannelId');
        this.address(env, at, 'channel', 'send', ref(0), shape);
        return;
      }
    }
    if (name === 'dispatchRawMessage') {
      this.address(env, at, 'channel', 'send', ref(0), channelTarget(true));
      return;
    }
    if (name === 'createSocket' && args.length > 0) {
      // (host, port, ...) or (socket, host, port, close)
      const second = args[1] === undefined ? undefined : s.toks[args[1][0]];
      const first = args.length >= 4 && second?.t !== 'num' ? 1 : 0;
      this.segments(env, at, 'network', 'send', pair(ref(first), ref(first + 1)), server());
      return;
    }
    if (name === 'getSession' && args.length >= 2 && resolver.isSsh(env, receiver)) {
      this.make(env, open, name);
      return;
    }
    if ((name === 'put' || name === 'setProperty') && args.length === 2) {
      const key = s.toks[(args[0] as Range)[0]];
      const value = ref(1);
      const mail = key?.t === 'str' ? /^mail\.smtps?\.(host|port)$/.exec(key.v.slice(0, 32)) : null;
      if (mail !== null && value !== undefined) {
        this.mailHosts.push({ port: mail[1] === 'port', ref: value });
        return;
      }
    }

    const methods = resolver.functions(env, name, true);
    const asks = STATEMENTS.has(name) || TOLD.has(name);
    if (asks && !(holder !== undefined && holder.length > 1 && JAVA.has(holder[0] as string))) {
      const things = resolver.things(resolver.ref(env, receiver));
      const handled = things.made.filter((made) => isTold(made.what, name));
      const known = handled.filter((made) => methods.length === 0 || has(CLASSES, made.what));
      if (known.length > 0) {
        const told: Told = { name, env, at, args };
        for (const made of known) this.thing(made).told.push(told);
        // Two or more things, one of them from somewhere else: that one is not known.
        if (things.lost !== undefined) this.flag(env.root, 'unknown_class');
        return;
      }
    }
    if (methods.length === 0 && MAY_TAKE_SQL.test(name) && args.length > 0) {
      const things = resolver.things(resolver.ref(env, receiver));
      const asked =
        ONLY_DATABASE.has(name) ||
        resolver.texts(ref(0) as Ref).texts.some((text) => SQL_START.test(text.slice(0, 256)));
      if (asked) {
        const lost: Solution = {
          parts: {},
          sure: 'not_known',
          oneOf: false,
          reason: things.lost?.reason ?? 'not_read',
        };
        if (things.lost?.name !== undefined) lost.variable = things.lost.name;
        this.statement(env, at, args, [lost]);
        return;
      }
    }
    if (methods.length > 0) {
      yield* run(this, methods);
      // Another thing can have a method of the same name.
      if (this.kinds.of(env, receiver) === undefined) this.flag(env.root, 'unknown_class');
      return;
    }
    if (name === 'openConnection' || name === 'openStream') {
      const things = resolver.things(resolver.ref(env, receiver));
      if (!things.made.some((made) => made.what === 'URL')) {
        const url = resolver.ref(env, receiver);
        this.address(env, at, 'web', 'not_known', url, webAddress);
      }
      return;
    }
    if (['updateRow', 'insertRow', 'deleteRow'].includes(name)) {
      // Through the rows of a SELECT: which table, only the database knows.
      const operation = name === 'deleteRow' ? 'delete' : 'write';
      this.add(env, at, 'database', operation, NOT_READ, [], 1);
      return;
    }
    if (cls === 'IOUtils' || cls === 'EntityUtils' || MOVES.has(name)) this.handedOver(env, args);
    this.passed(env, at, 'not_known', args);
    if (CALLS_BACK.has(name)) this.calledBack(env, name, args);
    const first = ref(0);
    if (['parse', 'build', 'read'].includes(name) && first !== undefined) {
      const kinds = resolver.origin(resolver.ref(env, receiver));
      if (kinds !== undefined && [...kinds].some((kind) => XML_PARSERS.has(kind))) {
        this.addressOrStream(env, at, 'read', first);
      }
    }
    if (cls === 'IOUtils' && first !== undefined) {
      if (resolver.things(first).made.some((made) => made.what === 'URI')) {
        this.address(env, at, 'web', 'read', first, webAddress);
      }
    }
    const act = take(PATH_ACTS, name);
    if (act !== undefined) {
      // Paths.get('/data/in').toFile().delete()
      const from = resolver.ref(env, receiver);
      if (this.isPath(from)) {
        this.address(env, at, 'file', act, from, folder(/^(?:list|mkdir)/.test(name)));
        return;
      }
    }
    if (!this.isHarmless(env, at, name, start, args)) this.flag(env.root, 'unknown_class');
  }

  /** list.forEach(client.send), text.replace(/a/g, client.send): called without brackets. */
  private calledBack(env: Env, name: string, args: readonly Range[]): void {
    const s = env.unit.script;
    // The first argument is what is looked for, or the text that is read.
    for (const range of ['replace', 'parse'].includes(name) ? args.slice(1) : args) {
      if (KNOWN_CALLS.has(s.path(...range)?.[0] ?? '') && range[1] === range[0] + 1) continue;
      const kinds = this.kinds.of(env, range);
      const isKnown =
        kinds !== undefined &&
        [...kinds].every(
          (kind) =>
            ['plain', 'text', 'list', 'object', 'mixed', 'func', 'message'].includes(kind) ||
            kind.startsWith('given') ||
            CONTAINER_CLASSES.has(kind),
        );
      if (!isKnown) this.flag(env.root, 'code_at_run_time');
    }
  }

  /**
   * The thing is known, and the method is on the list of its class (`methods.ts`). A member of
   * that name that a script in reach stores is what is called instead, and is not known. Of a
   * thing nobody knows only the methods of text count, by their names.
   */
  private isHarmless(
    env: Env,
    at: number,
    name: string,
    start: number,
    args: readonly Range[],
  ): boolean {
    const kinds = this.kinds.of(env, [start, at - 1]);
    if (this.kinds.isReplaced(env, kinds, name)) return false;
    if (kinds === undefined) return PLAIN_RESULTS.has(name);
    if (![...kinds].every((kind) => listed(kind, name, args.length) !== undefined)) return false;
    if (kinds.has('engine:replacer') && name.startsWith('replaceValues')) {
      return this.isSimpleTemplate(env, args[0]);
    }
    // The second argument of `JSON.stringify` is a function, or the names to write.
    const read = name === 'stringify' ? args.slice(0, 1) : args;
    const reads = [...kinds].some((kind) => readsMembers(kind, name));
    return !reads || read.every((range) => this.kinds.isData(env, range));
  }

  /** The engine's replacer runs its text as a Velocity template: only `${name}` calls nothing. */
  private isSimpleTemplate(env: Env, range: Range | undefined): boolean {
    const tok = range?.[1] === (range?.[0] ?? 0) + 1 ? env.unit.script.toks[range[0]] : undefined;
    return tok?.t === 'str' && /^(?:[^#$]|\$\{\w{1,64}\})*$/.test(tok.v);
  }

  /** A file given to a call or a class that is not known to read or write it. */
  private passed(env: Env, at: number, operation: Operation, args: readonly Range[]): void {
    if (!this.hasFiles) return;
    const s = env.unit.script;
    for (const [from, to] of args) {
      // Only what can be a file: a name, or a call that makes one.
      if (s.toks[from]?.t !== 'id') continue;
      const ref = this.resolver.ref(env, [from, to]);
      const { made } = this.resolver.things(ref);
      if (made.length === 0 && this.isPath(ref)) {
        this.address(env, at, 'file', operation, ref, folder(false));
      }
      for (const one of made) {
        if (one.what === 'File') this.thing(one).told.push({ name: operation, env, at, args: [] });
      }
    }
  }

  /** Made by `Paths.get` or `Path.of`. */
  private isPath(ref: Ref): boolean {
    const kinds = this.hasFiles ? this.resolver.origin(ref) : undefined;
    return kinds !== undefined && (kinds.has('Paths') || kinds.has('Path'));
  }

  /** A stream out of a map can be the one of a connection. */
  private handedOver(env: Env, args: Range[]): void {
    if (args.some((range) => this.kinds.isStrange(env, range))) {
      this.flag(env.root, 'unknown_class');
    }
  }

  /** An argument that is an address when it is a text, and nothing when it is a stream. */
  private addressOrStream(env: Env, at: number, operation: Operation, ref: Ref): void {
    const kinds = this.resolver.origin(ref);
    if (kinds !== undefined && kinds.size > 0) return;
    this.address(env, at, 'web', operation, ref, webAddress);
  }

  private make(env: Env, open: number, what: string): Thing {
    const thing = this.thing({ k: 'made', env, open, what });
    thing.walked = true;
    return thing;
  }

  private thing(made: Made): Thing {
    const key = `${made.env.id}:${made.open}`;
    const thing = this.things.get(key) ?? { made, walked: false, told: [] };
    this.things.set(key, thing);
    return thing;
  }

  private construct(env: Env, at: number, open: number, cls: string, args: Range[]): void {
    const { resolver } = this;
    const ref = (i: number): Ref | undefined => {
      const range = args[i];
      return range === undefined ? undefined : resolver.ref(env, range);
    };
    const taken = take(TAKES_ADDRESS, cls);
    const only = ref(0);
    if (taken !== undefined && only !== undefined) this.addressOrStream(env, at, taken, only);
    const operation = take(FILE_CLASSES, cls);
    if (operation !== undefined) {
      this.address(env, at, 'file', operation, ref(0), folder(false));
      return;
    }
    if (cls === 'RandomAccessFile') {
      const mode = args[1] === undefined ? undefined : env.unit.script.toks[args[1][0]];
      const writes = !(mode?.t === 'str' && mode.v === 'r');
      this.address(env, at, 'file', writes ? 'write' : 'read', ref(0), folder(false));
      return;
    }
    if (WRITERS.has(cls)) {
      const first = ref(0);
      if (first === undefined) return;
      // Around a stream that was counted where it was made; a path is a file of its own.
      const { made } = resolver.things(first);
      if (made.some((one) => one.what !== 'File')) return;
      if (made.length === 0 && streams(env, args[0] as Range)) return;
      this.address(env, at, 'file', 'write', first, folder(false));
      return;
    }
    if (cls === 'SmbFileInputStream' || cls === 'SmbFileOutputStream') {
      const first = ref(0);
      const name = cls === 'SmbFileInputStream' ? 'getInputStream' : 'getOutputStream';
      const made = first === undefined ? [] : resolver.things(first).made;
      for (const one of made) this.thing(one).told.push({ name, env, at, args: [] });
      if (made.length === 0) {
        const does = cls === 'SmbFileInputStream' ? 'read' : 'write';
        this.address(env, at, 'file', does, first, folder(false));
      }
      return;
    }
    if (cls === 'Socket' && args.length >= 2) {
      this.segments(env, at, 'network', 'send', pair(ref(0), ref(1)), server());
      return;
    }
    if (
      ['URL', 'SmbFile', 'File', 'FTPClient', 'FTPSClient', 'JSch'].includes(cls) ||
      has(CONNECTS, cls) ||
      has(REQUESTS, cls) ||
      DATA_SOURCES.has(cls) ||
      MAILS.has(cls)
    ) {
      this.make(env, open, cls);
    }
  }

  // --- What becomes of a thing ---------------------------------------------------------

  private thingUses(thing: Thing): void {
    const { resolver } = this;
    const { made, told, walked } = thing;
    const { env, open, what } = made;
    const at = open - 1;
    const args = env.unit.script.args(open, resolver.budget);
    const ref = (i: number): Ref | undefined => {
      const range = args[i];
      return range === undefined ? undefined : resolver.ref(env, range);
    };
    const argOf = (one: Told | undefined, i: number): Ref | undefined => {
      const range = one?.args[i];
      return one === undefined || range === undefined ? undefined : resolver.ref(one.env, range);
    };
    const last = (...names: string[]): Told | undefined =>
      told.findLast((one) => names.includes(one.name));

    if (['createDatabaseConnection', 'DriverManager'].includes(what) || DATA_SOURCES.has(what)) {
      let where: Solution[];
      if (what === 'createDatabaseConnection') {
        // (driver, url, user, password): the third and the fourth are never looked at.
        where = solveOne(resolver, ref(1), connectionString);
      } else if (what === 'DriverManager') {
        // (url), (url, properties), (url, user, password)
        where = solveOne(resolver, ref(0), connectionString);
      } else {
        const url = last('setUrl', 'setURL', 'setJdbcUrl');
        const host = last('setServerName');
        if (url !== undefined) where = solveOne(resolver, argOf(url, 0), connectionString);
        else if (host !== undefined) {
          const segs = [
            ...pair(argOf(host, 0), argOf(last('setPortNumber', 'setPort'), 0)),
            PART,
            argOf(last('setDatabaseName'), 0) ?? '',
          ];
          where = resolver.solve(segs, databaseServer);
        } else where = [NOT_READ];
      }
      const driver = what === 'createDatabaseConnection' ? ref(0) : undefined;
      if (driver !== undefined) {
        const { texts } = resolver.texts(driver);
        const product = texts.length === 1 ? productOf(texts[0] as string) : undefined;
        if (product !== undefined) where = where.map((one) => ({ product, ...one }));
        if (texts.some((one) => INTO_DRIVER.test(one)))
          where = where.map((one) => ({ ...one, intoTable: true }));
      }
      const statements = told.filter((one) => STATEMENTS.has(one.name) && one.args.length > 0);
      for (const one of statements) {
        // A connection that another script opened: the address is written elsewhere.
        const far = one.env.root !== env.root;
        this.statement(
          one.env,
          one.at,
          one.args,
          where.map((w) => (far && w.sure === 'found' ? { ...w, sure: 'likely' } : w)),
        );
      }
      if (statements.length === 0 && walked) {
        for (const solution of where) this.add(env, at, 'database', 'not_known', solution);
      }
      return;
    }

    if (what === 'URL') {
      const method = last('setRequestMethod');
      let operation: Operation = last('setDoOutput') === undefined ? 'read' : 'send';
      if (method !== undefined) operation = this.httpMethod(method);
      const url: Seg[] = [
        resolver.ref(env, [env.unit.script.chainStart(at, resolver.budget), after(env, open)]),
      ];
      if (walked) this.segments(env, at, 'web', operation, url, webAddress);
      return;
    }
    const request = take(REQUESTS, what);
    if (request !== undefined) {
      const url = ref(0) ?? argOf(last('setURI'), 0);
      if (walked) this.address(env, at, 'web', request, url, webAddress);
      return;
    }

    if (what === 'FTPClient' || what === 'FTPSClient' || what === 'getSession') {
      const sftp = what === 'getSession';
      const scheme = sftp ? 'sftp' : what === 'FTPClient' ? 'ftp' : 'ftps';
      const connect = last('connect');
      // getSession(user, host, port): the first is a login and is not looked at.
      const host = sftp ? pair(ref(1), ref(2)) : pair(argOf(connect, 0), argOf(connect, 1));
      const acts = sftp ? SFTP_ACTS : FTP_ACTS;
      let found = false;
      for (const one of told) {
        const act = take(acts, one.name);
        if (act === undefined) continue;
        found = true;
        const [operation, argument, isFolder] = act;
        const changed = told.findLast(
          (other) =>
            ['cd', 'changeWorkingDirectory'].includes(other.name) &&
            (other.env !== one.env || other.at < one.at),
        );
        const path = argOf(one, argument);
        const segs = [...host, PART, argOf(changed, 0) ?? '', PART, path ?? ''];
        // Without a path, or with a file's name only, it is the folder the login changed to.
        const shape = remoteFolder(scheme, isFolder === true);
        this.segments(one.env, one.at, 'file', operation, segs, shape);
      }
      if (!found && walked && (sftp || connect !== undefined)) {
        const segs = [...host, PART, argOf(last('cd', 'changeWorkingDirectory'), 0) ?? '', PART];
        this.segments(env, at, 'file', 'not_known', segs, remoteFolder(scheme, true));
      }
      return;
    }

    if (what === 'SmbFile' || what === 'File') {
      const path: Seg[] = [
        resolver.ref(env, [env.unit.script.chainStart(at, resolver.budget), after(env, open)]),
      ];
      let found = false;
      for (const one of told) {
        const given = one.name === 'read' || one.name === 'not_known' ? one.name : undefined;
        const operation = given ?? take(PATH_ACTS, one.name);
        if (operation === undefined) continue;
        found = true;
        if (one.name === 'renameTo') {
          this.address(one.env, one.at, 'file', 'write', argOf(one, 0), folder(false));
          continue;
        }
        const isFolder = ['listFiles', 'list', 'mkdir', 'mkdirs'].includes(one.name);
        this.segments(one.env, one.at, 'file', operation, path, folder(isFolder));
      }
      if (!found && walked && what === 'SmbFile') {
        this.segments(env, at, 'file', 'not_known', path, folder(false));
      }
      return;
    }

    const client = take(CONNECTS, what);
    if (client !== undefined) {
      const connect = last('connect');
      if (connect !== undefined) {
        // connect(host, port); connect(new InetSocketAddress(host, port), timeout) of a socket.
        const to = argOf(connect, 0);
        const segs = what === 'Socket' ? [to ?? ''] : pair(to, argOf(connect, 1));
        this.segments(connect.env, connect.at, client, 'send', segs, server());
      }
      return;
    }
    if (MAILS.has(what)) {
      const host = last('setHostName');
      if (host === undefined && !walked) return;
      const segs = pair(argOf(host, 0), argOf(last('setSmtpPort'), 0));
      this.segments(env, at, 'mail', 'send', segs, server());
      return;
    }
    if (what === 'getTransport') {
      for (const one of told) {
        if (one.name !== 'connect') continue;
        // (host, port, user, password), (host, user, password); (user, password) and () take
        // the host from the session's settings.
        if (one.args.length >= 3) {
          const port = one.args.length === 4 ? argOf(one, 1) : undefined;
          this.segments(one.env, one.at, 'mail', 'send', pair(argOf(one, 0), port), server());
        } else this.mailSends.push({ env: one.env, at: one.at });
      }
    }
  }

  private httpMethod(method: Told): Operation {
    const [range] = method.args;
    if (range === undefined) return 'not_known';
    const { texts: words, more } = this.resolver.texts(this.resolver.ref(method.env, range));
    if (more) return 'not_known';
    const operations = new Set(words.map((word) => take(HTTP_METHODS, word.toUpperCase())));
    const [only] = operations;
    return operations.size === 1 && only !== undefined ? only : 'not_known';
  }

  /** HttpRequest.newBuilder(uri).uri(uri).POST(body), Jsoup.connect(url).post(): the chain. */
  private request(env: Env, at: number, open: number, first: Ref | undefined): void {
    const s = env.unit.script;
    let url = first;
    let operation: Operation = 'read';
    let end = s.match[open] ?? open;
    while (s.is(end + 1, '.') && s.is(end + 3, '(')) {
      this.resolver.budget.spend();
      const name = s.id(end + 2) ?? '';
      const [range] = s.args(end + 3, this.resolver.budget);
      if (name === 'uri' && range !== undefined) url = this.resolver.ref(env, range);
      if (name === 'POST' || name === 'PUT' || name === 'post') operation = 'send';
      if (name === 'DELETE') operation = 'delete';
      if (name === 'method' && range !== undefined) {
        operation = this.httpMethod({ name, env, at, args: [range] });
      }
      end = s.match[end + 3] ?? end + 3;
    }
    this.address(env, at, 'web', operation, url, webAddress);
  }

  private mailUse({ env, at }: { env: Env; at: number }): void {
    const host = this.mailHosts.findLast((one) => !one.port && one.ref.env.root === env.root);
    const port = this.mailHosts.findLast((one) => one.port && one.ref.env.root === env.root);
    if (host === undefined) this.add(env, at, 'mail', 'send', NOT_READ);
    else this.segments(env, at, 'mail', 'send', pair(host.ref, port?.ref), server());
  }

  private statement(env: Env, at: number, args: Range[], where: Solution[]): void {
    const [range] = args;
    if (range === undefined) return;
    const { texts, more } = this.resolver.texts(this.resolver.ref(env, range));
    this.sql(env, at, texts, where, more);
  }

  private sql(
    env: Env,
    at: number,
    texts: readonly string[],
    where: readonly Solution[],
    more = false,
    intoTable = where.some((one) => one.intoTable === true),
    driver?: SqlProduct,
  ): void {
    const products = new Set(where.map((one) => one.product ?? driver));
    const [product] = products.size === 1 ? products : [undefined];
    const found = new Map<Operation, { tables: Set<string>; notKnown: number }>();
    for (const text of texts) {
      this.resolver.budget.spend(Math.min(text.length, MAX_SQL_CHARS) * SQL_STEPS);
      const read = sqlUses(text, intoTable, product) ?? [
        { operation: 'not_known' as const, tables: [], notKnown: 0 },
      ];
      for (const { operation, tables, notKnown } of read) {
        const entry = found.get(operation) ?? { tables: new Set<string>(), notKnown: 0 };
        for (const table of tables) entry.tables.add(table);
        entry.notKnown = Math.max(entry.notKnown, notKnown);
        found.set(operation, entry);
      }
    }
    // Texts that were left out can name other tables, and do something else with them.
    if (more && !found.has('not_known')) found.set('not_known', { tables: new Set(), notKnown: 1 });
    for (const [operation, { tables: all, notKnown }] of found) {
      const tables = [...all].slice(0, USES_LIMITS.maxTables);
      this.dropped.tables += all.size - tables.length;
      for (const solution of where) {
        this.add(env, at, 'database', operation, solution, tables, notKnown);
      }
    }
  }

  /** The SQL field of a Database Reader or Writer; `${name}` is a value of a map. */
  private fieldUse({ unit, database }: (typeof this.fields)[number]): void {
    const env = this.resolver.rootEnv(unit);
    const url: Seg[] = [];
    let text = database.url;
    for (let open = text.indexOf('${'); open >= 0; open = text.indexOf('${')) {
      this.resolver.budget.spend(1 + (text.length >> 4));
      const close = text.indexOf('}', open);
      if (close < 0) break;
      const key = text.slice(open + 2, close);
      url.push(text.slice(0, open));
      const plain = key.length <= 64 && /^[A-Za-z_][A-Za-z0-9_.-]*$/.test(key);
      url.push(
        plain
          ? this.resolver.field(env, key)
          : { k: 'unk', reason: 'built_at_run_time', name: undefined },
      );
      text = text.slice(close + 1);
    }
    url.push(text);
    const where = this.resolver.solve(url, connectionString);
    const into = where.some((one) => one.intoTable) || INTO_DRIVER.test(database.driver ?? '');
    const product = productOf(database.driver ?? '');
    this.sql(env, -1, [database.statement ?? ''], where, false, into, product);
  }

  // --- Into the result -----------------------------------------------------------------

  private address(
    env: Env,
    at: number,
    kind: UseKind,
    operation: Operation,
    ref: Ref | undefined,
    shape: ShapeReader,
  ): void {
    if (ref === undefined) this.add(env, at, kind, operation, NOT_READ);
    else this.segments(env, at, kind, operation, [ref], shape);
  }

  private segments(
    env: Env,
    at: number,
    kind: UseKind,
    operation: Operation,
    segs: Seg[],
    shape: ShapeReader,
  ): void {
    this.tell(env, kind);
    for (const solution of this.resolver.solve(segs, shape)) {
      // new URL('ftp://...') is a file, whatever class opens it.
      const { scheme, folder: path } = solution.parts;
      const isFile = kind === 'web' && (path !== undefined || FILE_SCHEMES.has(scheme ?? ''));
      this.add(env, at, isFile ? 'file' : kind, operation, solution);
    }
  }

  private tell(env: Env, kind: UseKind): void {
    const kinds = this.told.get(env.root) ?? new Set<UseKind>();
    kinds.add(kind);
    this.told.set(env.root, kinds);
  }

  private add(
    env: Env,
    at: number,
    kind: UseKind,
    operation: Operation,
    where: Solution,
    tables: string[] = [],
    tablesNotKnown = 0,
  ): void {
    const { root, unit } = env;
    this.tell(env, kind);
    const place: CodeUse['place'] = { ...root.place };
    if (unit.template !== undefined) place.template = unit.template;
    const use: CodeUse = {
      place,
      line: at < 0 ? 1 : unit.script.line(at),
      on: root.on,
      kind,
      operation,
      address: where.parts,
      tables,
      tablesNotKnown,
      sure: where.sure,
      oneOf: where.oneOf,
    };
    if (where.reason !== undefined) use.reason = where.reason;
    if (where.variable !== undefined) use.variable = where.variable;
    const read = this.readOf.get(root);
    if (read !== undefined) read.found += 1;
    const key = JSON.stringify(use);
    if (this.seen.has(key)) return;
    if (this.uses.length >= RESULT_LIMITS.maxUses) {
      this.dropped.uses += 1;
      return;
    }
    this.seen.add(key);
    this.uses.push(use);
  }
  private readonly seen = new Set<string>();
}

/**
 * Whether `thingUses` reads this call on a thing of this kind. Only then the call counts as
 * reported; any other method of the thing is asked of the list of its class.
 */
const isTold = (what: string, name: string): boolean => {
  const isDatabase =
    what === 'createDatabaseConnection' || what === 'DriverManager' || DATA_SOURCES.has(what);
  if (STATEMENTS.has(name)) return isDatabase || (name === 'execute' && has(REQUESTS, what));
  if (isDatabase) return DATA_SOURCE_TOLD.has(name);
  if (what === 'File' || what === 'SmbFile') return has(PATH_ACTS, name);
  if (what === 'URL') return name === 'setRequestMethod' || name === 'setDoOutput';
  if (has(REQUESTS, what)) return name === 'setURI';
  if (what === 'FTPClient' || what === 'FTPSClient') {
    return ['connect', 'cd', 'changeWorkingDirectory'].includes(name) || has(FTP_ACTS, name);
  }
  if (what === 'getSession') return ['connect', 'cd'].includes(name) || has(SFTP_ACTS, name);
  if (has(CONNECTS, what) || what === 'getTransport') return name === 'connect';
  if (MAILS.has(what)) return ['setHostName', 'setSmtpPort', 'send'].includes(name);
  return false;
};
const DATA_SOURCE_TOLD = new Set([
  ...['setUrl', 'setURL', 'setJdbcUrl', 'setServerName', 'setPortNumber', 'setPort'],
  ...['setDatabaseName'],
]);
/** A step whose code the caller did not give. */
const isIncomplete = (step: StepInput): boolean =>
  step.type === 'unknown' ||
  (step.type === 'script' && step.text === undefined) ||
  (['mapper', 'expressions', 'xslt'].includes(step.type) && step.expressions === undefined) ||
  (step.type === 'xslt' && step.stylesheet === undefined);
const ENGINE_MAP: ReadonlySet<string> = new Set(['map:']);
const JAVA = new Set(['Packages', 'java', 'javax']);
const FILE_SCHEMES = new Set(['ftp', 'ftps', 'sftp', 'smb']);
const HTTP_METHODS: Readonly<Record<string, Operation>> = {
  GET: 'read',
  HEAD: 'read',
  OPTIONS: 'read',
  POST: 'send',
  PUT: 'send',
  PATCH: 'send',
  DELETE: 'delete',
};
const MAPPER_SCOPES: Readonly<Record<NonNullable<StepInput['scope']>, MapName>> = {
  channel: 'channel',
  connector: 'connector',
  global: 'global',
  global_channel: 'globalChannel',
  response: 'response',
};
const NOT_READ: Solution = { parts: {}, sure: 'not_known', oneOf: false, reason: 'not_read' };

const pair = (host: Ref | undefined, port: Ref | undefined): Seg[] => [
  host ?? '',
  PART,
  port ?? '',
];
const solveOne = (resolver: Resolver, ref: Ref | undefined, shape: ShapeReader): Solution[] =>
  ref === undefined ? [NOT_READ] : resolver.solve([ref], shape);
/** The token behind the call that opens at `open`. */
const after = (env: Env, open: number): number => (env.unit.script.match[open] ?? open) + 1;

/** `socket.getOutputStream()`, `System.out`: not a path. */
function streams(env: Env, [from, to]: Range): boolean {
  const s = env.unit.script;
  const name = s.is(to - 1, ')') ? s.id((s.match[to - 1] ?? 0) - 1) : s.id(to - 1);
  if (name === 'getOutputStream' || name === 'out' || name === 'err') return true;
  const only = to === from + 1 ? s.id(from) : undefined;
  const given = only === undefined ? undefined : s.assigns.get(only);
  return given?.length === 1 && given[0] !== undefined && given[0].to > given[0].from + 1
    ? streams(env, [given[0].from, given[0].to])
    : false;
}

/** The two everyday calls among the names nobody can follow. */
function harmless(s: Script, i: number, name: string): boolean {
  // DocumentBuilderFactory.newInstance()
  if (name === 'newInstance') {
    const holder = s.is(i - 1, '.') ? s.id(i - 2) : undefined;
    if (holder !== undefined) return /(?:Factory|Builder)$/.test(holder.slice(-16));
    // Class.forName('driver').newInstance()
    const open = s.is(i - 2, ')') ? (s.match[i - 2] ?? -1) : -1;
    return s.id(open - 1) === 'forName' && harmless(s, open - 1, 'forName');
  }
  // java.lang.Class.forName('driver'); as a statement: it loads a database driver.
  if (name === 'forName') {
    const open = i + 1;
    let end = s.match[open] ?? -1;
    if (!s.is(open, '(') || end !== open + 2 || s.toks[open + 1]?.t !== 'str') return false;
    // Any other class can do anything when it is loaded.
    if (!/(?:^|[.$'"])\w*Driver\w*['"]?$/.test(s.toks[open + 1]?.v ?? '')) return false;
    if (s.is(end + 1, '.') && s.id(end + 2) === 'newInstance') end = s.match[end + 3] ?? -1;
    let start = i;
    while (s.is(start - 1, '.') && s.id(start - 2) !== undefined) start -= 2;
    const before = s.toks[start - 1];
    const next = s.toks[end + 1];
    const begins =
      before === undefined ||
      (before.t === 'p' && [';', '{', '}'].includes(before.v)) ||
      s.toks[start]?.nl === true;
    return (
      end > 0 &&
      begins &&
      !(before?.t === 'p' && ['=', '(', ',', '+'].includes(before.v)) &&
      (next === undefined || next.nl || (next.t === 'p' && [';', '}'].includes(next.v)))
    );
  }
  // value.getClass().getName()
  if (name === 'getClass') {
    return s.is(i + 3, '.') && ['getName', 'getSimpleName'].includes(s.id(i + 4) ?? '');
  }
  return false;
}

const placeKey = (place: ScriptPlace): string =>
  `${place.kind}:${place.connector ?? ''}:${place.step?.join('-') ?? ''}`;

/** The expressions of an iterator are one place. */
function merged(scripts: ScriptRead[]): ScriptRead[] {
  const out: ScriptRead[] = [];
  const steps = new Map<string, ScriptRead>();
  const weight = { not_read: 2, uses: 1, no_use: 0 };
  for (const script of scripts) {
    const key = placeKey(script.place);
    const known = script.place.step === undefined ? undefined : steps.get(key);
    if (known === undefined) {
      out.push(script);
      steps.set(key, script);
    } else if (weight[script.state] > weight[known.state]) {
      known.state = script.state;
      if (script.reason !== undefined) known.reason = script.reason;
    }
  }
  return out;
}

/** Every place of the input, for the answer to a fault nobody foresaw. */
function placesOf(input: CodeUsesInput): ScriptRead[] {
  const out: ScriptRead[] = [];
  const add = (place: ScriptPlace, on: boolean): void => {
    out.push({ place, on, state: 'not_read', reason: 'not_readable' });
  };
  for (const { kind } of input.scripts) add({ kind }, true);
  for (const connector of input.connectors) {
    const at = { connector: connector.number };
    for (const [kind, list] of [
      ['filter', connector.rules],
      ['transformer', connector.steps],
      ['response_transformer', connector.responseSteps],
    ] as const) {
      const steps = (some: readonly StepInput[], outside: number[], outsideOn: boolean): void => {
        for (const one of some) {
          const step = [...outside, one.number];
          const on = outsideOn && one.on;
          add({ kind, ...at, step }, on);
          if (step.length < RESULT_LIMITS.maxStepDepth) steps(one.steps ?? [], step, on);
        }
      };
      steps(list, [], connector.on);
    }
    for (const { kind, on } of connector.scripts)
      add({ kind, ...at }, connector.on && on !== false);
    const { statement, afterStatement, afterStatementOn = true } = connector.database ?? {};
    if (statement !== undefined) add({ kind: 'statement', ...at }, connector.on);
    if (afterStatement !== undefined) {
      add({ kind: 'after_statement', ...at }, connector.on && afterStatementOn);
    }
  }
  return out;
}

/**
 * What the code of one channel reads and writes, in pieces: at each `yield` the caller can give
 * the event loop back. It never throws.
 */
export function* codeUsesInPieces(input: CodeUsesInput): Generator<void, CodeUses> {
  try {
    return yield* new Reader(input).read();
  } catch {
    // An error's text could hold a piece of a script: it ends here, and nothing was read.
    return checkedResult({
      scripts: placesOf(input),
      uses: [],
      dropped: { values: 0, uses: 0, tables: 0, alternatives: 0 },
    });
  }
}

/** The same in one go. */
export function readCodeUses(input: CodeUsesInput): CodeUses {
  const work = codeUsesInPieces(input);
  for (;;) {
    const step = work.next();
    if (step.done === true) return step.value;
  }
}
