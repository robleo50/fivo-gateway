/**
 * A fake engine for the inventory sync tests (M11 IS1). It answers the calls of the facts
 * pass in the JSON shapes of Mirth 4.5.2, and every request passes the real runtime
 * allow-list. All data is made up. Every value spelled `FAKE-is1-` is a planted fake secret,
 * a piece of code or a piece of content: none of them may reach a facts frame, a log line,
 * a table or an audit row.
 */
import { RuntimeAllowList } from '@fivo/engine-connector';
import type { EngineSession, RequestSpec } from '@fivo/engine-connector';
import { joinFacts } from '@fivo/protocol';
import type { EngineConfig, EngineFacts, Payload } from '@fivo/protocol';
import { InventorySync } from '../../src/inventory';
import type { Logger } from '../../src/log';
import { channelAnswer } from '../../../../packages/engine-connector/test/helpers/definition-xml';

export const PLANTED = 'FAKE-is1-';

export interface FakeChannel {
  id: string;
  name: string;
  revision: number;
  lastModified: number;
  /** Destinations after the source. Three by default in the size test, four otherwise. */
  destinations?: number;
  /** The engine's own enabled flag. Left out: true. Nothing to do with being deployed. */
  enabled?: boolean;
  /**
   * How the list's channel metadata holds this channel. Left out: an entry, key first.
   * `value-first`: the entry's metadata object is written before its key. `none`: no entry.
   */
  listMetadata?: 'value-first' | 'none';
  /** M29 C3c: the alias the source listener is set to present. Left out: no plugin block. */
  serverCertificateAlias?: string;
  /** M34 T2: the source listener's `pluginProperties`, whole, in place of the above. */
  sourcePlugins?: unknown;
}

export const channelId = (n: number): string =>
  `${n.toString(16).padStart(8, '0')}-2222-4333-8444-555555555555`;

const calendar = (time: number) => ({ time, timezone: 'America/New_York' });

const script = (name: string) =>
  `var password = "${PLANTED}script-${name}";\nlogger.info('${PLANTED}log');`;

function destination(metaDataId: number): Record<string, unknown> {
  const common = {
    '@version': '4.5.2',
    metaDataId,
    transformer: {
      elements: {
        'com.mirth.connect.plugins.javascriptstep.JavaScriptStep': {
          name: 'Shape reply',
          sequenceNumber: '0',
          enabled: true,
          script: script('step'),
        },
      },
      inboundDataType: 'HL7V2',
      outboundDataType: 'XML',
      inboundTemplate: `${PLANTED}inbound-template`,
    },
    responseTransformer: {
      elements: {
        'com.mirth.connect.plugins.mapper.MapperStep': {
          name: 'Map status',
          sequenceNumber: '0',
          enabled: false,
          variable: 'status',
          mapping: `msg['${PLANTED}mapping']`,
        },
      },
      inboundDataType: 'XML',
      outboundDataType: 'XML',
    },
    filter: { elements: null },
    mode: 'DESTINATION',
    enabled: true,
    waitForPrevious: true,
  };
  const queue = {
    queueEnabled: true,
    sendFirst: false,
    retryIntervalMillis: 10000,
    regenerateTemplate: false,
    retryCount: 3,
    rotate: false,
    includeFilterTransformer: false,
    threadCount: 2,
    threadAssignmentVariable: 'none',
    validateResponse: true,
    queueBufferSize: 1000,
    reattachAttachments: true,
  };
  switch (metaDataId % 4) {
    case 1:
      return {
        ...common,
        name: 'To file server',
        transportName: 'File Writer',
        properties: {
          '@class': 'com.mirth.connect.connectors.file.FileDispatcherProperties',
          pluginProperties: null,
          destinationConnectorProperties: queue,
          scheme: 'sftp',
          host: `sftp://${PLANTED}sftp-user:${PLANTED}sftp-pass@files.example.test:22/outbound`,
          outputPattern: 'result.hl7',
          anonymous: false,
          username: `${PLANTED}username`,
          password: `${PLANTED}password`,
          timeout: '10000',
          passive: true,
          binary: false,
          charsetEncoding: 'UTF-8',
          template: `${PLANTED}template`,
          longNote: `${PLANTED}long-${'x'.repeat(2000)}`,
          schemeProperties: { hostChecking: 'ask', knownHostsFile: '/opt/known_hosts' },
        },
      };
    case 2:
      return {
        ...common,
        name: 'To database',
        transportName: 'Database Writer',
        properties: {
          '@class': 'com.mirth.connect.connectors.jdbc.DatabaseDispatcherProperties',
          destinationConnectorProperties: { ...queue, queueEnabled: false },
          driver: 'org.postgresql.Driver',
          url: `jdbc:postgresql://db.example.test:5432/fake;password=${PLANTED}jdbc-pw`,
          username: `${PLANTED}db-user`,
          password: `${PLANTED}db-password`,
          query: `SELECT '${PLANTED}query'`,
          useScript: false,
        },
      };
    case 3:
      return {
        ...common,
        name: 'To partner',
        transportName: 'HTTP Sender',
        properties: {
          '@class': 'com.mirth.connect.connectors.http.HttpDispatcherProperties',
          destinationConnectorProperties: queue,
          host: `https://api.example.test:8443/results?token=${PLANTED}query-token`,
          method: 'post',
          useAuthentication: true,
          authenticationType: 'Basic',
          usePreemptiveAuthentication: false,
          username: `${PLANTED}http-user`,
          password: `${PLANTED}http-password`,
          headers: { entry: [{ string: ['Authorization', `Bearer ${PLANTED}header`] }] },
          parameters: { entry: [{ string: ['apiToken', `${PLANTED}parameter`] }] },
          content: `${PLANTED}content`,
          contentType: 'text/plain',
          socketTimeout: '30000',
          multipart: false,
        },
      };
    default:
      return {
        ...common,
        name: 'Script writer',
        transportName: 'JavaScript Writer',
        properties: {
          '@class': 'com.mirth.connect.connectors.js.JavaScriptDispatcherProperties',
          destinationConnectorProperties: { ...queue, queueEnabled: false },
          script: script('writer'),
        },
      };
  }
}

/** One channel definition as `GET /channels/{id}` answers it. */
export function definition(channel: FakeChannel): unknown {
  const count = channel.destinations ?? 4;
  return {
    channel: {
      '@version': '4.5.2',
      id: channel.id,
      nextMetaDataId: count + 1,
      name: channel.name,
      description: `Made-up feed. password=${PLANTED}description`,
      revision: channel.revision,
      sourceConnector: {
        '@version': '4.5.2',
        metaDataId: 0,
        name: 'sourceConnector',
        properties: {
          '@class': 'com.mirth.connect.connectors.tcp.TcpReceiverProperties',
          pluginProperties:
            channel.sourcePlugins !== undefined
              ? channel.sourcePlugins
              : channel.serverCertificateAlias === undefined
                ? null
                : {
                    'org.openintegrationengine.tlsmanager.shared.properties.TLSConnectorProperties':
                      {
                        '@version': '1.0.0',
                        isTlsManagerEnabled: true,
                        trustSystemTruststore: true,
                        crlMode: 'HARD_FAIL',
                        ocspMode: 'HARD_FAIL',
                        isHostnameVerificationEnabled: true,
                        serverCertificateAlias: channel.serverCertificateAlias,
                      },
                  },
          listenerConnectorProperties: { host: '0.0.0.0', port: '6661' },
          sourceConnectorProperties: {
            responseVariable: 'None',
            respondAfterProcessing: true,
            processBatch: false,
            firstResponse: false,
            processingThreads: 1,
            queueBufferSize: 1000,
          },
          serverMode: true,
          keepConnectionOpen: false,
          dataTypeBinary: false,
        },
        transformer: {
          elements: {
            'com.mirth.connect.plugins.javascriptstep.JavaScriptStep': [
              { name: 'Set fields', sequenceNumber: '0', enabled: true, script: script('source') },
            ],
          },
          inboundDataType: 'HL7V2',
          outboundDataType: 'HL7V2',
        },
        filter: {
          elements: {
            'com.mirth.connect.plugins.rulebuilder.RuleBuilderRule': {
              name: 'Only results',
              sequenceNumber: '0',
              enabled: true,
              operator: 'NONE',
              field: `msg['${PLANTED}field']`,
              condition: 'EQUALS',
              values: { string: `${PLANTED}rule-value` },
            },
          },
        },
        transportName: 'TCP Listener',
        mode: 'SOURCE',
        enabled: true,
        waitForPrevious: true,
      },
      destinationConnectors: {
        connector: Array.from({ length: count }, (_unused, index) => destination(index + 1)),
      },
      preprocessingScript: script('pre'),
      postprocessingScript: script('post'),
      deployScript: script('deploy'),
      undeployScript: script('undeploy'),
      properties: {
        clearGlobalChannelMap: true,
        messageStorageMode: 'PRODUCTION',
        encryptAttachments: false,
        encryptCustomMetaData: false,
        encryptMessageContent: true,
        removeContentOnCompletion: false,
        removeOnlyFilteredOnCompletion: false,
        removeAttachmentsOnCompletion: false,
        initialState: 'STARTED',
        storeAttachments: true,
        metaDataColumns: {
          metaDataColumn: [
            { name: 'SOURCE', type: 'STRING', mappingName: 'mirth_source' },
            { name: 'TYPE', type: 'STRING', mappingName: 'mirth_type' },
          ],
        },
        attachmentProperties: { type: 'None', properties: null },
      },
      exportData: {
        metadata: {
          enabled: channel.enabled ?? true,
          lastModified: calendar(channel.lastModified),
        },
      },
    },
  };
}

const GROUP_ID = '0aaaaaaa-1bbb-4ccc-8ddd-2eeeeeeeeeee';

export class FakeInventoryEngine {
  readonly channels = new Map<string, FakeChannel>();
  /** Allow-list entry ids, in the order they were called. */
  readonly calls: string[] = [];
  /** Bodies that replace the built ones, by allow-list entry id. */
  readonly overrides = new Map<string, unknown>();
  /** Entry ids that answer 500. */
  readonly failing = new Set<string>();
  /** Channel ids whose definition read answers 500. */
  readonly failingChannels = new Set<string>();
  /** Channel ids whose definition was asked for, in order. */
  readonly detailIds: string[] = [];
  readonly #allowList = new RuntimeAllowList({ sensitiveReads: () => [] });

  constructor(count = 2, destinations?: number) {
    for (let n = 1; n <= count; n++) {
      const id = channelId(n);
      this.channels.set(id, {
        id,
        name: `Made-up feed ${n}`,
        revision: 3,
        lastModified: 1_765_300_000_000 + n,
        ...(destinations === undefined ? {} : { destinations }),
      });
    }
  }

  get detailCalls(): number {
    return this.calls.filter((id) => id === 'read-channel').length;
  }

  /** Saves a channel on the fake engine: a new revision and a new last-modified time. */
  save(id: string): void {
    const channel = this.channels.get(id);
    if (channel === undefined) throw new Error('no such fake channel');
    channel.revision += 1;
    channel.lastModified += 60_000;
  }

  get session(): EngineSession {
    return {
      call: async (spec: RequestSpec) => {
        // Throws for a call that is not on the runtime allow-list.
        const entry = this.#allowList.check(spec);
        this.calls.push(entry.id);
        if (entry.id === 'read-channel') {
          const asked = [...this.channels.keys()].find((id) => spec.path.includes(id));
          if (asked !== undefined) {
            this.detailIds.push(asked);
            if (this.failingChannels.has(asked)) return { call: entry, status: 500, body: '' };
          }
        }
        if (this.failing.has(entry.id)) return { call: entry, status: 500, body: '' };
        const body = this.overrides.get(entry.id) ?? this.#body(entry.id, spec.path);
        if (body === undefined) return { call: entry, status: 404, body: '' };
        const text = typeof body === 'string' ? body : JSON.stringify(body);
        // M20: a channel is read as XML; the fixtures here are its JSON form.
        return {
          call: entry,
          status: 200,
          body: entry.accept === 'application/xml' ? channelAnswer(text) : text,
        };
      },
    } as unknown as EngineSession;
  }

  #body(id: string, path: string): unknown {
    const all = [...this.channels.values()];
    const first = all[0]?.id;
    switch (id) {
      case 'read-channel-ids-and-names':
        // A real engine without a channel writes the wrapper alone (4.5.2 and OIE 4.7.0).
        if (all.length === 0) return { map: null };
        return { map: { entry: all.map((channel) => ({ string: [channel.id, channel.name] })) } };
      case 'read-channel-metadata':
        if (all.length === 0) return { map: null };
        return {
          map: {
            entry: all
              .filter((channel) => channel.listMetadata !== 'none')
              .map((channel) => {
                const channelMetadata = {
                  enabled: channel.enabled ?? true,
                  lastModified: calendar(channel.lastModified),
                  pruningSettings: {
                    pruneMetaDataDays: 30,
                    pruneContentDays: 7,
                    archiveEnabled: false,
                    pruneErroredMessages: false,
                  },
                  userId: 1,
                };
                return channel.listMetadata === 'value-first'
                  ? { channelMetadata, string: channel.id }
                  : { string: channel.id, channelMetadata };
              }),
          },
        };
      case 'read-channel-groups':
        return {
          list: {
            channelGroup: {
              '@version': '4.5.2',
              id: GROUP_ID,
              name: 'Made-up group',
              revision: 1,
              lastModified: calendar(1_765_000_000_000),
              description: 'Feeds of the made-up lab',
              channels: { channel: first === undefined ? [] : [{ id: first, revision: 0 }] },
            },
          },
        };
      case 'read-channel-tags':
        return {
          set: {
            channelTag: {
              id: '1ccccccc-2ddd-4eee-8fff-3aaaaaaaaaaa',
              name: 'inbound',
              channelIds: { string: first === undefined ? [] : [first] },
              backgroundColor: { red: 0, green: 0, blue: 255, alpha: 255 },
            },
          },
        };
      case 'read-code-template-libraries':
        return {
          list: {
            codeTemplateLibrary: {
              '@version': '4.5.2',
              id: '2ddddddd-3eee-4fff-8aaa-4bbbbbbbbbbb',
              name: 'Shared helpers',
              revision: 2,
              lastModified: calendar(1_765_100_000_000),
              description: 'Made-up helpers',
              includeNewChannels: true,
              enabledChannelIds: { string: first === undefined ? [] : [first] },
              disabledChannelIds: null,
              codeTemplates: {
                codeTemplate: { '@version': '4.5.2', id: '0bbbbbbb-cccc-4ddd-8eee-ffffffffffff' },
              },
            },
          },
        };
      case 'read-code-templates':
        return {
          list: {
            codeTemplate: {
              '@version': '4.5.2',
              id: '0bbbbbbb-cccc-4ddd-8eee-ffffffffffff',
              name: 'lookupThing',
              revision: 3,
              lastModified: calendar(1_765_100_000_000),
              contextSet: { delegate: { contextType: ['SOURCE_FILTER_TRANSFORMER'] } },
              properties: {
                '@class': 'com.mirth.connect.model.codetemplates.BasicCodeTemplateProperties',
                type: 'FUNCTION',
                code: `function lookupThing() { return '${PLANTED}template-code'; }`,
              },
            },
          },
        };
      case 'read-alerts':
        return {
          list: {
            alertModel: {
              id: '3eeeeeee-4fff-4aaa-8bbb-5ccccccccccc',
              name: 'Feed errors',
              enabled: true,
              trigger: {
                '@class': 'com.mirth.connect.model.alert.DefaultTrigger',
                alertChannels: { newChannelSource: false, newChannelDestination: true },
                errorEventTypes: { errorEventType: ['ANY'] },
                regex: `${PLANTED}regex`,
              },
              actionGroups: {
                alertActionGroup: {
                  actions: {
                    alertAction: {
                      protocol: 'Email',
                      recipient: `${PLANTED}recipient@example.test`,
                    },
                  },
                  subject: `${PLANTED}subject`,
                  template: `${PLANTED}alert-template`,
                },
              },
            },
          },
        };
      case 'read-server-about':
        return {
          map: {
            entry: [
              { string: ['name', 'Mirth Connect Server'] },
              { string: ['version', '4.5.2'] },
              { string: ['date', '2024-07-11'] },
              { string: ['database', 'postgres'] },
              { string: 'channelCount', int: all.length },
            ],
          },
        };
      case 'read-system-info':
        return {
          'com.mirth.connect.model.SystemInfo': {
            jvmVersion: '17.0.9',
            osName: 'Linux',
            osVersion: '6.1',
            osArchitecture: 'amd64',
            dbName: 'PostgreSQL',
            dbVersion: '15.4',
          },
        };
      case 'read-server-settings':
        return {
          serverSettings: {
            environmentName: 'test',
            serverName: 'made-up-engine',
            clearGlobalMap: true,
            queueBufferSize: 1000,
            smtpHost: 'smtp.example.test',
            smtpPort: '587',
            smtpTimeout: '5000',
            smtpFrom: 'engine@example.test',
            smtpSecure: 'tls',
            smtpAuth: true,
            smtpUsername: `${PLANTED}smtp-user`,
            smtpPassword: `${PLANTED}smtp-password`,
            loginNotificationEnabled: false,
            loginNotificationMessage: `${PLANTED}banner`,
            administratorAutoLogoutIntervalEnabled: true,
            administratorAutoLogoutIntervalField: 5,
            properties: { anything: `${PLANTED}settings-property` },
          },
        };
      case 'server-version':
        return '4.5.2';
      case 'read-server-time':
        return { 'gregorian-calendar': calendar(1_765_400_000_000) };
      case 'read-server-timezone':
        return 'America/New_York';
      case 'read-server-encryption':
        return {
          'com.mirth.connect.model.EncryptionSettings': {
            encryptExport: false,
            encryptProperties: false,
            encryptionAlgorithm: 'AES/CBC/PKCS5Padding',
            encryptionFallbackAlgorithm: 'AES',
            encryptionBaseAlgorithm: 'AES',
            encryptionKeyLength: 128,
            digestAlgorithm: 'PBKDF2WithHmacSHA256',
            digestFallbackAlgorithm: 'SHA256',
            securityProvider: 'org.bouncycastle.jce.provider.BouncyCastleProvider',
            secretKey: { byte: `${PLANTED}secret-key` },
          },
        };
      case 'system-stats':
        return {
          'com.mirth.connect.model.SystemStats': {
            timestamp: calendar(1_765_400_000_000),
            cpuUsagePct: 0.25,
            allocatedMemoryBytes: 1_000_000,
            freeMemoryBytes: 400_000,
            maxMemoryBytes: 2_000_000,
            diskFreeBytes: 50_000_000_000,
            diskTotalBytes: 100_000_000_000,
          },
        };
      case 'read-channel': {
        const channel = this.channels.get(path.split('/').pop() ?? '');
        return channel === undefined ? undefined : definition(channel);
      }
      default:
        return undefined;
    }
  }
}

export interface PassResult {
  frames: Payload<'facts'>[];
  facts: EngineFacts | undefined;
}

/** A facts pass wired to a fake engine: frames and log lines are kept for the asserts. */
export function inventoryOf(engine: FakeInventoryEngine, engineId: string, clock = { now: 1 }) {
  const link = { up: true };
  const frames: Payload<'facts'>[] = [];
  const logs: string[] = [];
  const log = {
    info: (event: string, fields?: unknown) => logs.push(JSON.stringify({ event, fields })),
    warn: (event: string, fields?: unknown) => logs.push(JSON.stringify({ event, fields })),
    error: (event: string, fields?: unknown) => logs.push(JSON.stringify({ event, fields })),
  } as unknown as Logger;
  const sync = new InventorySync({
    session: () => engine.session,
    send: async (payload) => {
      if (!link.up) return false;
      frames.push(payload);
      return true;
    },
    now: () => clock.now,
    log,
    intervalMs: 3_600_000,
  });
  sync.configure([{ engine_id: engineId } as EngineConfig]);
  return {
    sync,
    logs,
    clock,
    link,
    /** Runs one pass and gives the frames it sent and the facts they join to. */
    async pass(): Promise<PassResult> {
      const from = frames.length;
      await sync.run(engineId);
      const sent = frames.slice(from);
      return {
        frames: sent,
        facts: sent.length === 0 ? undefined : joinFacts(sent.map((frame) => frame.data)),
      };
    },
    stop: () => sync.stop(),
  };
}
