/**
 * A fake engine for the code pass (M35 O2): channels, code templates, global scripts and the
 * configuration map in the engine's own XML form. Every request passes the real runtime
 * allow-list, so a call the engine session would refuse fails here too. All data is made up.
 */
import { RuntimeAllowList } from '@fivo/engine-connector';
import type { EngineSession, RequestSpec } from '@fivo/engine-connector';
import type { CodeItem, EngineConfig, Payload } from '@fivo/protocol';
import { CodeUsesSync } from '../../src/code-uses';
import type { Logger } from '../../src/log';

export const codeChannelId = (n: number): string =>
  `${n.toString(16).padStart(8, '0')}-3333-4333-8444-555555555555`;
export const xml = (text: string): string =>
  text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

const PLUGINS = 'com.mirth.connect.plugins';
const CONNECTORS = 'com.mirth.connect.connectors';
export const jsStep = (n: number, script: string, on = true): string =>
  `<${PLUGINS}.javascriptstep.JavaScriptStep version="4.5.2"><name>Step ${n}</name>` +
  `<sequenceNumber>${n}</sequenceNumber><enabled>${on}</enabled><script>${xml(script)}</script>` +
  `</${PLUGINS}.javascriptstep.JavaScriptStep>`;

export interface MadeConnector {
  properties: string;
  steps?: string;
  rules?: string;
  /** Steps of the response transformer. */
  response?: string;
  /** Beside the steps: sample messages, for the leak test. */
  transformer?: string;
}
/** A JavaScript Writer. */
export const writer = (script: string, more: Partial<MadeConnector> = {}): MadeConnector => ({
  properties: `<properties class="${CONNECTORS}.js.JavaScriptDispatcherProperties" version="4.5.2"><script>${xml(script)}</script></properties>`,
  ...more,
});
const connector = (tag: string, n: number, mode: string, made: MadeConnector): string =>
  `<${tag} version="4.5.2"><metaDataId>${n}</metaDataId><name>Made-up ${n}</name>${made.properties}` +
  `<transformer version="4.5.2"><elements>${made.steps ?? ''}</elements>${made.transformer ?? ''}</transformer>` +
  `<filter version="4.5.2"><elements>${made.rules ?? ''}</elements></filter>` +
  (made.response === undefined
    ? ''
    : `<responseTransformer version="4.5.2"><elements>${made.response}</elements></responseTransformer>`) +
  `<mode>${mode}</mode><enabled>true</enabled></${tag}>`;

export interface MadeCodeChannel {
  revision?: number;
  source?: MadeConnector;
  destinations?: readonly MadeConnector[];
  /** Whole elements at the end of the channel. */
  scripts?: string;
}
export function channelXml(id: string, made: MadeCodeChannel): string {
  const source = made.source ?? {
    properties: `<properties class="${CONNECTORS}.vm.VmReceiverProperties" version="4.5.2"/>`,
  };
  return (
    `<channel version="4.5.2"><id>${id}</id><name>Made-up channel</name><revision>${made.revision ?? 1}</revision>` +
    connector('sourceConnector', 0, 'SOURCE', source) +
    `<destinationConnectors>${(made.destinations ?? [])
      .map((one, index) => connector('connector', index + 1, 'DESTINATION', one))
      .join('')}</destinationConnectors>${made.scripts ?? ''}</channel>`
  );
}

interface MadeTemplate {
  id: string;
  name: string;
  code: string;
  revision: number;
  /** The channels it is linked to. */
  channels: readonly string[];
}

export class CodeEngine {
  readonly channels = new Map<string, MadeCodeChannel>();
  readonly templates: MadeTemplate[] = [];
  readonly globals: Record<string, string> = {};
  readonly configuration = new Map<string, string>();
  /** Allow-list entry ids, in the order they were called. */
  readonly calls: string[] = [];
  /** The channels whose definition was asked for, in order. */
  readonly asked: string[] = [];
  /** An answer in place of the made one, by allow-list entry id or channel id. */
  readonly answers = new Map<string, { status: number; body: string }>();
  running = 0;
  mostRunning = 0;
  readonly #allowList = new RuntimeAllowList({ sensitiveReads: () => [] });

  readonly session = {
    call: async (spec: RequestSpec) => {
      const entry = this.#allowList.check(spec);
      this.mostRunning = Math.max(this.mostRunning, ++this.running);
      await Promise.resolve();
      this.running--;
      this.calls.push(entry.id);
      const id = spec.path.split('/').pop() ?? '';
      if (entry.id === 'read-channel') this.asked.push(id);
      return { call: entry, ...this.#answer(entry.id, id) };
    },
  } as unknown as EngineSession;

  #answer(call: string, id: string): { status: number; body: string } {
    const given = this.answers.get(id) ?? this.answers.get(call);
    if (given !== undefined) return given;
    const ok = (body: string) => ({ status: 200, body });
    const strings = (ids: readonly string[]) =>
      ids.map((one) => `<string>${one}</string>`).join('');
    switch (call) {
      case 'read-channel': {
        const made = this.channels.get(id);
        return made === undefined ? { status: 404, body: '' } : ok(channelXml(id, made));
      }
      case 'read-code-template-libraries':
        return ok(
          `<list>${this.templates
            .map(
              (one) =>
                `<codeTemplateLibrary version="4.5.2"><id>lib-${one.id}</id><name>Made-up</name><includeNewChannels>false</includeNewChannels>` +
                `<enabledChannelIds>${strings(one.channels)}</enabledChannelIds><disabledChannelIds/>` +
                `<codeTemplates><codeTemplate version="4.5.2"><id>${one.id}</id></codeTemplate></codeTemplates></codeTemplateLibrary>`,
            )
            .join('')}</list>`,
        );
      case 'read-code-templates':
        return ok(
          `<list>${this.templates
            .map(
              (one) =>
                `<codeTemplate version="4.5.2"><id>${one.id}</id><name>${one.name}</name><revision>${one.revision}</revision>` +
                `<contextSet><delegate><contextType>DESTINATION_DISPATCHER</contextType></delegate></contextSet>` +
                `<properties class="com.mirth.connect.model.codetemplates.BasicCodeTemplateProperties"><type>FUNCTION</type><code>${xml(one.code)}</code></properties></codeTemplate>`,
            )
            .join('')}</list>`,
        );
      case 'read-global-scripts':
        return ok(
          `<map>${Object.entries(this.globals)
            .map(
              ([key, text]) =>
                `<entry><string>${key}</string><string>${xml(text)}</string></entry>`,
            )
            .join('')}</map>`,
        );
      case 'read-configuration-map':
        return ok(
          `<map>${[...this.configuration]
            .map(
              ([key, value]) =>
                `<entry><string>${key}</string><com.mirth.connect.util.ConfigurationProperty><value>${xml(value)}</value></com.mirth.connect.util.ConfigurationProperty></entry>`,
            )
            .join('')}</map>`,
        );
      default:
        return { status: 500, body: '' };
    }
  }

  /** What a facts pass would hand over. */
  get list() {
    return {
      changeKeys: new Map(
        [...this.channels].map(([id, made]) => [id, JSON.stringify([id, made.revision ?? 1])]),
      ),
      libraries: this.templates.map(({ id, channels }) => ({ id, channels })),
      templates: this.templates.map(({ id, revision }) => ({ id, revision })),
    };
  }
}

/** The code pass wired to a fake engine; frames and log lines are kept for the asserts. */
export function codeUsesOf(
  engine: CodeEngine,
  engineId: string,
  deliver: (frame: Payload<'code_uses'>) => Promise<unknown> = async () => undefined,
) {
  const clock = { now: 1_800_000_000_000 };
  /** How many frames still get through; none after that. */
  const link = { left: Infinity };
  const frames: Payload<'code_uses'>[] = [];
  const logs: string[] = [];
  const line = (event: string, fields?: unknown) => logs.push(JSON.stringify({ event, fields }));
  const sync = new CodeUsesSync({
    send: async (payload) => {
      if (link.left <= 0) return false;
      link.left -= 1;
      frames.push(payload);
      await deliver(payload);
      return true;
    },
    now: () => clock.now,
    log: { debug: line, info: line, warn: line, error: line } as unknown as Logger,
  });
  const configure = (on = true) =>
    sync.configure([{ engine_id: engineId, ...(on ? { code_uses: true } : {}) } as EngineConfig]);
  configure();
  return {
    sync,
    clock,
    link,
    frames,
    logs,
    configure,
    /** One pass, `minutes` after the last: the channels it asked the engine for and the items it sent. */
    async pass(minutes = 5) {
      clock.now += minutes * 60_000;
      const from = {
        asked: engine.asked.length,
        frames: frames.length,
        calls: engine.calls.length,
      };
      await sync.run(engineId, engine.session, engine.list);
      return {
        asked: engine.asked.slice(from.asked),
        calls: engine.calls.slice(from.calls),
        items: frames.slice(from.frames).flatMap((frame) => frame.items as CodeItem[]),
      };
    },
  };
}
