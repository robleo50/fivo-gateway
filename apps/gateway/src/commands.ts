/**
 * The command runner. A command runs only if every check of the design note passes, in this
 * order: signature under the pinned key; own organization and gateway, engine in the config
 * (engine tools only); deadline not passed in hub time; id not seen before; tool on the local
 * allowlist and, for controls, controls turned on for that engine. A gateway tool
 * (`gateway.update`, M8f; `gateway.discover_engine`, M8g) names no engine and has its own
 * checks after the first four (see update.ts and discover.ts). Anything else is reported as `refused` with the reason. A control is sent once and never retried; afterwards the channel's status is
 * re-read every 2 s until the expected state or the deadline, with a `progress` each time.
 */
import { codeViewOf, hiddenTextIn } from '@fivo/protocol';
import type { KeyObject } from 'node:crypto';
import {
  ChannelCreateError,
  ChannelSaveError,
  ImportError,
  RollbackError,
  runChannelCreate,
  runChannelSave,
  runChannelImport,
  runChannelRollback,
  runPruningLimits,
  runDefinitionUpdate,
  EngineAlertError,
  runEngineAlertCreate,
  runEngineAlertRollback,
  runEngineAlertSetEnabled,
  runEngineAlertUpdate,
  runServerSettingsRollback,
  runServerSettingsUpdate,
  runSettingsRollback,
  ServerSettingsError,
  runSettingsUpdate,
  SettingsError,
  wireFailureCode,
} from '@fivo/engine-connector';
import type {
  EngineAlertValue,
  EngineAlertWriteAnswer,
  ServerSettingsValues,
  ServerSettingsWriteAnswer,
  UpdateTarget,
} from '@fivo/engine-connector';
import type { ControlAction, EngineSession } from '@fivo/engine-connector';
import {
  BACKUP_LIMITS,
  BACKUP_FIRST_TOOLS,
  CHANNEL_SAVE_TOOL,
  channelCreateArgsSchema,
  channelSaveArgsSchema,
  fromWireLimits,
  pruningLimitArgsSchema,
  SAVE_UNVERIFIED,
  toWireLimits,
  CODE_TEMPLATE_ROLLBACK_TOOL,
  codeTemplateRollbackArgsSchema,
  CHANGE_TIME_SENTENCES,
  REVISION_MOVED,
  SECRET_DESTINATION_CHANGED,
  SECRET_ROUTE_MAX_CONNECTORS,
  CONTROL_TOOLS,
  changeArgsSchemas,
  isChangeTool,
  isUpdateTool,
  IMPORT_NOT_TAKEN,
  IMPORT_TOOL,
  importArgsSchema,
  UPDATE_CONFLICT,
  UPDATE_CONFLICT_SENTENCE,
  updateArgsSchemas,
  ROLLBACK_CONFLICT,
  ROLLBACK_CONFLICT_SENTENCE,
  ROLLBACK_TOOL,
  rollbackArgsSchema,
  engineRollbackArgsSchema,
  engineRollbackKindOf,
  isEngineRollbackTool,
  isEngineUpdateTool,
  runTlsProbeArgsSchema,
  HALT_TOOL,
  RUN_TLS_PROBE_TOOL,
  isConnectorTool,
  metaDataIdSchema,
  channelIdSchema,
  commandBodySchema,
  aiChannelRefusal,
  engineLevelAllows,
  isAiChannelChange,
  isBackupCommand,
  ENGINE_ALERT_CREATE_TOOL,
  ENGINE_ALERT_ROLLBACK_TOOL,
  ENGINE_ALERT_SET_ENABLED_TOOL,
  ENGINE_ALERT_UPDATE_TOOL,
  engineAlertArgsSchemas,
  isEngineAlertWriteTool,
  SERVER_SETTINGS_ROLLBACK_TOOL,
  SERVER_SETTINGS_UPDATE_TOOL,
  serverSettingsRollbackArgsSchema,
  serverSettingsUpdateArgsSchema,
  isCertificateToolName,
  isGatewayToolName,
  isMessageWriteCommand,
  isReadCommand,
} from '@fivo/protocol';
import type {
  ChangeTool,
  CommandBody,
  ConnectorTool,
  ControlTool,
  EngineConfig,
  Payload,
  ReadRefusalReason,
  RefusalReason,
} from '@fivo/protocol';
import { openSigned } from '@fivo/protocol/signing';
import type { Logger } from './log';
import type { BackupRunner } from './backups';
import type { MessageWriteRunner } from './message-writes';
import type { ReadRunner } from './reads';
import type { RenewalRunner } from './renewals';
import { FILES } from './state';
import type { StateDir } from './state';

const UNDEPLOYED = 'UNDEPLOYED';

/** For each control: the Mirth call and the state that means it is done. */
type ChannelControl = ControlTool | typeof HALT_TOOL;
const CONTROLS: Record<
  ChannelControl,
  { action: ControlAction; done: (state: string) => boolean }
> = {
  // M10 AC6a: halt stops at once and drops the messages in flight (agents, hard-confirmed).
  'channel.halt': { action: 'halt', done: (state) => state === 'STOPPED' },
  'channel.start': { action: 'start', done: (state) => state === 'STARTED' },
  'channel.resume': { action: 'resume', done: (state) => state === 'STARTED' },
  'channel.stop': { action: 'stop', done: (state) => state === 'STOPPED' },
  'channel.pause': { action: 'pause', done: (state) => state === 'PAUSED' },
  // A channel deploys into the initial state set in the channel, so any deployed state counts.
  'channel.deploy': { action: 'deploy', done: (state) => state !== UNDEPLOYED },
  'channel.redeploy': { action: 'deploy', done: (state) => state !== UNDEPLOYED },
  'channel.undeploy': { action: 'undeploy', done: (state) => state === UNDEPLOYED },
};

export interface RunnerDeps {
  orgId: string;
  gatewayId: string;
  commandKey: KeyObject;
  state: StateDir;
  engine: (engineId: string) => EngineConfig | undefined;
  session: (engineId: string) => EngineSession | undefined;
  hubNow: () => number;
  progress: (payload: Payload<'progress'>) => void;
  /** Sent now, or kept on disk until the link is back. */
  result: (payload: Payload<'result'>) => void;
  /** Reads the engine for `engine.read_status` and sends a fresh snapshot. */
  readStatus: (engineId: string) => Promise<Record<string, unknown>>;
  /** Called after a control so the poller reports the new state. */
  afterControl: (engineId: string) => void;
  /** `gateway.update`. Without it the tool is not on the allowlist. */
  update?: {
    check: (args: Record<string, unknown>) => RefusalReason | undefined;
    run: (args: Record<string, unknown>) => Promise<Omit<Payload<'result'>, 'command_id' | 'at'>>;
  };
  /**
   * `gateway.discover_engine` (M8g). Without it the tool is not on the allowlist. It needs
   * no engine in the config: it is how an engine gets there.
   */
  discover?: {
    check: (args: Record<string, unknown>) => RefusalReason | undefined;
    run: (
      args: Record<string, unknown>,
      commandId: string,
    ) => Promise<Omit<Payload<'result'>, 'command_id' | 'at'>>;
  };
  /**
   * `gateway.run_tls_probe` (M14 CC7): runs the existing TLS probe pass again for engines
   * of this gateway. Without it the tool is not on the allowlist. It is handed engine ids
   * that are in this gateway's config, and nothing else.
   */
  tlsProbe?: (engineIds: string[]) => Record<string, unknown>;
  /** M10 AC2a: the live read commands (`read.*`). Without it they are not on the allowlist. */
  reads?: ReadRunner;
  /** M20 U7b: a person's message writes (`messages.*`). Without it they are not on the allowlist. */
  messageWrites?: MessageWriteRunner;
  /** M10 AC5: the backup commands (`backup.*`). Without it they are not on the allowlist. */
  backups?: BackupRunner;
  /**
   * M15 R2: the renewal commands that change nothing on the engine (`certificate.prepare_renewal`,
   * `certificate.export_public`, `certificate.discard_renewal`). Without it no `certificate.*`
   * tool is on the allowlist.
   */
  renewals?: RenewalRunner;
  /**
   * M15 R3: true while an install or roll back of a certificate runs or is unfinished on
   * the engine. Nothing else that changes the engine runs then; reads may.
   */
  engineBusy?: (engineId: string) => boolean;
  log: Logger;
  repollMs?: number;
}

/** M20 U8c: the two commands that write the named server settings. */
const isServerSettingsWrite = (tool: string): boolean =>
  tool === SERVER_SETTINGS_UPDATE_TOOL || tool === SERVER_SETTINGS_ROLLBACK_TOOL;

/**
 * M40 slice 4: the third form of `channel.update`, a change of the pruning limits. The key alone
 * decides, so a frame that mixes two forms meets one strict schema and is refused.
 */
const isLimitsChange = (command: Pick<CommandBody, 'tool' | 'args'>): boolean =>
  command.tool === CHANNEL_SAVE_TOOL && Object.hasOwn(command.args, 'limits');

export class CommandRunner {
  readonly #deps: RunnerDeps;
  /** Command id -> deadline. Kept on disk so a restart cannot replay a command. */
  readonly #seen: Map<string, number>;
  readonly #cancelled = new Set<string>();
  readonly #waits = new Map<string, () => void>();

  constructor(deps: RunnerDeps) {
    this.#deps = deps;
    this.#seen = new Map(
      Object.entries(deps.state.readJson<Record<string, number>>(FILES.seen) ?? {}),
    );
  }

  cancel(commandId: string): void {
    this.#cancelled.add(commandId);
    this.#waits.get(commandId)?.();
  }

  async handle(payload: unknown): Promise<void> {
    const { log, hubNow } = this.#deps;
    const checked = this.#check(payload);
    if ('refused' in checked) {
      log.warn('command.refused', { command_id: checked.id, reason: checked.refused });
      this.#deps.result({
        command_id: checked.id,
        status: 'refused',
        reason: checked.refused,
        at: hubNow(),
      });
      return;
    }
    const { command } = checked;
    log.info('command.accepted', {
      command_id: command.id,
      engine_id: command.engine_id,
      tool: command.tool,
      channel_id: channelIdSchema.safeParse(command.args.channel_id).data,
    });
    let outcome: Omit<Payload<'result'>, 'command_id' | 'at'>;
    try {
      if (command.tool === 'gateway.update' && this.#deps.update !== undefined) {
        outcome = await this.#deps.update.run(command.args);
      } else if (command.tool === 'gateway.discover_engine' && this.#deps.discover !== undefined) {
        outcome = await this.#deps.discover.run(command.args, command.id);
      } else if (command.tool === RUN_TLS_PROBE_TOOL && this.#deps.tlsProbe !== undefined) {
        // The answer (accepted ids and fixed codes) goes out before the handshakes run.
        outcome = {
          status: 'ok',
          data: this.#deps.tlsProbe(runTlsProbeArgsSchema.parse(command.args).engine_ids),
        };
      } else if (command.engine_id === undefined) {
        outcome = { status: 'failed', reason: 'engine_error' };
      } else if (isCertificateToolName(command.tool)) {
        // Checked in #check: only a tool the renewal runner runs gets here.
        outcome =
          this.#deps.renewals === undefined
            ? { status: 'refused', reason: 'tool_not_allowed' }
            : await this.#deps.renewals.run(command.engine_id, command.tool, command.args, {
                id: command.id,
                deadline: command.deadline,
              });
      } else if (isBackupCommand(command.tool) && this.#deps.backups !== undefined) {
        outcome = await this.#deps.backups.run(command.engine_id, command.tool, command.args);
      } else if (isReadCommand(command.tool) && this.#deps.reads !== undefined) {
        outcome = await this.#deps.reads.run(
          command.engine_id,
          command.tool,
          command.args,
          command.issued_by,
          command.code_view,
        );
      } else if (isMessageWriteCommand(command.tool) && this.#deps.messageWrites !== undefined) {
        // Commands that change an engine never run late.
        outcome =
          command.deadline <= hubNow()
            ? { status: 'refused', reason: 'deadline_passed' }
            : await this.#deps.messageWrites.run(
                command.engine_id,
                command.tool,
                command.args,
                command.id,
              );
      } else if (command.tool === 'engine.read_status') {
        outcome = { status: 'ok', data: await this.#deps.readStatus(command.engine_id) };
      } else if (command.tool === ROLLBACK_TOOL) {
        outcome = await this.#rollback(command, command.engine_id);
      } else if (isServerSettingsWrite(command.tool)) {
        outcome = await this.#serverSettings(command, command.engine_id);
      } else if (isEngineAlertWriteTool(command.tool)) {
        outcome = await this.#engineAlert(command, command.tool, command.engine_id);
      } else if (isEngineRollbackTool(command.tool) || isEngineUpdateTool(command.tool)) {
        outcome = await this.#settings(command, command.engine_id);
      } else if (isLimitsChange(command)) {
        outcome = await this.#pruningLimits(command, command.engine_id);
      } else if (command.tool === CHANNEL_SAVE_TOOL && command.issued_by === undefined) {
        outcome = await this.#save(command, command.engine_id);
      } else if (isUpdateTool(command.tool) || command.tool === CODE_TEMPLATE_ROLLBACK_TOOL) {
        outcome = await this.#update(command, command.engine_id);
      } else if (command.tool === IMPORT_TOOL && command.issued_by === undefined) {
        outcome = await this.#create(command, command.engine_id);
      } else if (command.tool === IMPORT_TOOL) {
        outcome = await this.#import(command, command.engine_id);
      } else if (isChangeTool(command.tool)) {
        outcome = await this.#change(command, command.engine_id, command.tool);
      } else if (isConnectorTool(command.tool)) {
        outcome = await this.#connector(command, command.engine_id, command.tool);
      } else {
        outcome = await this.#control(command, command.engine_id, command.tool as ChannelControl);
      }
    } catch (error) {
      const code = (error as { code?: unknown }).code;
      outcome = { status: 'failed', reason: typeof code === 'string' ? code : 'engine_error' };
    }
    this.#cancelled.delete(command.id);
    log.info('command.finished', {
      command_id: command.id,
      status: outcome.status,
      reason: outcome.reason,
    });
    this.#deps.result({ command_id: command.id, ...outcome, at: hubNow() });
    // M15 R3: the result is in the disk queue now. Only then does the journal of an install
    // or roll back go: a crash between the two repeats the answer, which the hub settles once.
    if (command.engine_id !== undefined && isCertificateToolName(command.tool)) {
      this.#deps.renewals?.settled(command.engine_id, command.id);
    }
  }

  #check(
    payload: unknown,
  ): { command: CommandBody } | { refused: RefusalReason | ReadRefusalReason; id: string } {
    const deps = this.#deps;
    const claimed = (payload as { body?: { id?: unknown } } | null)?.body?.id;
    const id = typeof claimed === 'string' ? claimed.slice(0, 128) : '';
    const refuse = (refused: RefusalReason | ReadRefusalReason) => ({ refused, id });
    // 1. Signature, over the body exactly as it arrived.
    const opened = openSigned('command', payload, deps.commandKey);
    if (opened === undefined) return refuse('bad_signature');
    const parsed = commandBodySchema.safeParse(opened.body);
    if (!parsed.success) return refuse('malformed');
    const command = parsed.data;
    // 2. Addressed to this gateway and, for an engine tool, for an engine in its config.
    if (command.org_id !== deps.orgId) return refuse('wrong_org');
    if (command.gateway_id !== deps.gatewayId) return refuse('wrong_gateway');
    const gatewayTool = isGatewayToolName(command.tool);
    const engine = command.engine_id === undefined ? undefined : deps.engine(command.engine_id);
    if (!gatewayTool && engine === undefined) return refuse('unknown_engine');
    // 3. Not late, by the hub's clock.
    const now = deps.hubNow();
    if (command.deadline <= now) return refuse('deadline_passed');
    // 4. Not seen before.
    for (const [seen, deadline] of this.#seen) if (deadline <= now) this.#seen.delete(seen);
    if (this.#seen.has(command.id)) return refuse('replayed');
    this.#seen.set(command.id, command.deadline);
    deps.state.write(FILES.seen, JSON.stringify(Object.fromEntries(this.#seen)), 0o600);
    // 5. On the allowlist. A gateway tool: its own checks, in their order.
    if (gatewayTool) {
      // M14 CC7: read-only, and its arguments are strict: engine ids, every one of them an
      // engine in this gateway's config. Any other key (a host, a port, a flag), another
      // gateway's engine or an unknown one refuses the whole command.
      if (command.tool === RUN_TLS_PROBE_TOOL) {
        if (deps.tlsProbe === undefined) return refuse('tool_not_allowed');
        const args = runTlsProbeArgsSchema.safeParse(command.args);
        if (!args.success) return refuse('bad_args');
        if (!args.data.engine_ids.every((one) => deps.engine(one) !== undefined)) {
          return refuse('unknown_engine');
        }
        return { command };
      }
      const handler =
        command.tool === 'gateway.update'
          ? deps.update
          : command.tool === 'gateway.discover_engine'
            ? deps.discover
            : undefined;
      if (handler === undefined) return refuse('tool_not_allowed');
      const refused = handler.check(command.args);
      return refused === undefined ? { command } : refuse(refused);
    }
    if (engine === undefined) return refuse('unknown_engine');
    // M15: a certificate command. Its own checks, in their order (renewals.ts): a tool this
    // gateway runs, then the issuer mark (prepare and discard only as `system`, export only
    // with no mark), then the arguments. Every other `certificate.*` name is refused here,
    // so none can fall through to the channel controls below.
    if (isCertificateToolName(command.tool)) {
      if (deps.renewals === undefined) return refuse('tool_not_allowed');
      const refused = deps.renewals.check(command.tool, command.args, command.issued_by, engine);
      return refused === undefined ? { command } : refuse(refused);
    }
    // M11 IS1b: the inventory sync issues one tool only, the backup of a channel.
    if (command.issued_by === 'system' && command.tool !== 'backup.channel') {
      return refuse('tool_not_allowed');
    }
    // M10 AC2a: a live read. Its own checks: agent level, sensitive switch, arguments.
    if (isReadCommand(command.tool)) {
      if (deps.reads === undefined) return refuse('tool_not_allowed');
      const refused = deps.reads.check(engine, command.tool, command.args, command.issued_by);
      return refused === undefined ? { command } : refuse(refused);
    }
    // M10 AC5: a backup. An agent's: the checks of a read (agent level above off, arguments).
    // A person's (AC6a): controls on, no agent level.
    if (isBackupCommand(command.tool)) {
      if (deps.backups === undefined) return refuse('tool_not_allowed');
      const refused = deps.backups.check(engine, command.tool, command.args, command.issued_by);
      return refused === undefined ? { command } : refuse(refused);
    }
    // M15 R3: while an install or roll back of a certificate runs or is unfinished on this
    // engine (a journal is there), nothing else changes the engine. The reads above may run.
    if (command.tool !== 'engine.read_status' && deps.engineBusy?.(engine.engine_id) === true) {
      return refuse('renewal_running');
    }
    // M20 U7b: a person's message write. Its own checks: never an agent's or the system's,
    // controls on, message content on, strict arguments (message-writes.ts).
    if (isMessageWriteCommand(command.tool)) {
      if (deps.messageWrites === undefined) return refuse('tool_not_allowed');
      const refused = deps.messageWrites.check(
        engine,
        command.tool,
        command.args,
        command.issued_by,
      );
      return refused === undefined ? { command } : refuse(refused);
    }
    // M40 slice 4: a change of the pruning limits is a person's alone. Any other issuer's command
    // that names `limits` is refused whole, before the checks of an update look at it.
    if (isLimitsChange(command) && command.issued_by !== undefined) {
      return refuse('tool_not_allowed');
    }
    // M38 C1a: an agent's change of a channel, or of the code channels share, only while this
    // engine's signed configuration says `open`: not while the organization's switch is at No,
    // and not on an engine whose channels are locked to AI. A missing word counts as locked.
    // The branches below check controls and the level again. A person's command and Fivo's own
    // certificate renewals never get here with this marker.
    if (command.issued_by === 'agent' && isAiChannelChange(command.tool)) {
      if (!engine.controls_enabled) return refuse('controls_disabled');
      if (!engineLevelAllows(engine.agent_control_level, command.tool))
        return refuse('agent_level');
      const closed = aiChannelRefusal(engine.ai_channel_changes, command.tool);
      if (closed !== null) return refuse(closed);
    }
    // M10 AC6a: a person's rollback from a stored backup. Never an agent's (D-81), whatever
    // the engine's level; only where controls are on; the frame's arguments are strict.
    if (command.tool === ROLLBACK_TOOL) {
      if (command.issued_by === 'agent') return refuse('tool_not_allowed');
      if (!engine.controls_enabled) return refuse('controls_disabled');
      if (!rollbackArgsSchema.safeParse(command.args).success) return refuse('bad_args');
      return { command };
    }
    // M20 U8a: a person's rollback of an engine's global scripts or configuration map. The
    // checks of `channel.rollback`: never an agent's, controls on, strict arguments.
    if (isEngineRollbackTool(command.tool)) {
      if (command.issued_by !== undefined) return refuse('tool_not_allowed');
      if (!engine.controls_enabled) return refuse('controls_disabled');
      if (!engineRollbackArgsSchema.safeParse(command.args).success) return refuse('bad_args');
      return { command };
    }
    // M20 U8c: a person's save or rollback of the named server settings. Never an agent's and
    // never the system's; only where controls are on; the frame is strict: the six names and
    // no other, so a frame that names a mail field is refused here, before any engine call.
    if (isServerSettingsWrite(command.tool)) {
      if (command.issued_by !== undefined) return refuse('tool_not_allowed');
      if (!engine.controls_enabled) return refuse('controls_disabled');
      const schema =
        command.tool === SERVER_SETTINGS_UPDATE_TOOL
          ? serverSettingsUpdateArgsSchema
          : serverSettingsRollbackArgsSchema;
      if (!schema.safeParse(command.args).success) return refuse('bad_args');
      return { command };
    }
    // M20 U8c: a person's change, switch, create or rollback of one engine alert. The same
    // rule: never an agent's, never the system's, controls on, a strict frame (a frame that
    // names `enabled` on a create or an update, or `properties`, is refused here).
    if (isEngineAlertWriteTool(command.tool)) {
      if (command.issued_by !== undefined) return refuse('tool_not_allowed');
      if (!engine.controls_enabled) return refuse('controls_disabled');
      if (!engineAlertArgsSchemas[command.tool].safeParse(command.args).success) {
        return refuse('bad_args');
      }
      return { command };
    }
    // M20 U8b: a person's rollback of one code template: the same checks.
    if (command.tool === CODE_TEMPLATE_ROLLBACK_TOOL) {
      if (command.issued_by !== undefined) return refuse('tool_not_allowed');
      if (!engine.controls_enabled) return refuse('controls_disabled');
      if (!codeTemplateRollbackArgsSchema.safeParse(command.args).success) {
        return refuse('bad_args');
      }
      return { command };
    }
    // M20 U5a: a person's save of a channel from the editor: `channel.update` with no issuer
    // marker. Only where controls are on (a person needs no agent level), and only as the
    // save's own strict frame (`restore_masks: true`): the frame of an agent's update, which
    // is written as it is, is never taken from a person.
    if (command.tool === CHANNEL_SAVE_TOOL && command.issued_by === undefined) {
      if (!engine.controls_enabled) return refuse('controls_disabled');
      const schema = isLimitsChange(command) ? pruningLimitArgsSchema : channelSaveArgsSchema;
      if (!schema.safeParse(command.args).success) return refuse('bad_args');
      return { command };
    }
    // M10 AC6b2a: an agent's update of a channel's code, of a code template or (M20 U8a) of
    // the engine's scripts or map: only where controls are on, only at or under the engine's
    // level in the signed config (tier 3: change or full), and the frame's arguments are
    // strict (a rollback's frame). M20 U8b: the last three also from a person, saved from
    // the engine's own tabs: controls on, no agent level, the same strict frame. A person's
    // save of a channel is the branch above and never gets here.
    if (isUpdateTool(command.tool)) {
      if (command.issued_by !== 'agent' && command.issued_by !== undefined) {
        return refuse('tool_not_allowed');
      }
      if (!engine.controls_enabled) return refuse('controls_disabled');
      if (
        command.issued_by === 'agent' &&
        !engineLevelAllows(engine.agent_control_level, command.tool)
      ) {
        return refuse('agent_level');
      }
      if (!updateArgsSchemas[command.tool].safeParse(command.args).success) {
        return refuse('bad_args');
      }
      return { command };
    }
    // M20 U5c: a person's create of a channel (new, a clone, an import): `channel.import` with
    // no issuer marker. Only where controls are on (a person needs no agent level), and only as
    // the create's own strict frame (`stopped: true`): an agent's frame is never taken from a
    // person, nor a person's from an agent.
    if (command.tool === IMPORT_TOOL && command.issued_by === undefined) {
      if (!engine.controls_enabled) return refuse('controls_disabled');
      if (!channelCreateArgsSchema.safeParse(command.args).success) return refuse('bad_args');
      return { command };
    }
    // M10 AC6b2b: an agent's import of a new channel. The checks of an update: never a
    // person's (the branch above), only where controls are on, only at or under the engine's level in the signed
    // config (tier 3: change or full), and the frame's arguments are strict.
    if (command.tool === IMPORT_TOOL) {
      if (command.issued_by !== 'agent') return refuse('tool_not_allowed');
      if (!engine.controls_enabled) return refuse('controls_disabled');
      if (!engineLevelAllows(engine.agent_control_level, command.tool)) {
        return refuse('agent_level');
      }
      if (!importArgsSchema.safeParse(command.args).success) return refuse('bad_args');
      return { command };
    }
    // M10 AC6b1: an agent's enable, initial state, reprocess and clear statistics. Never a
    // person's (no person has a path to them): only a command marked as an agent's, only
    // where controls are on, only at or under the engine's level in the signed config (tier 3
    // needs change or full, tier 4 needs full), and every argument is checked before any
    // call. The strict schemas of the two definition changes require `backupId`.
    if (isChangeTool(command.tool)) {
      if (command.issued_by !== 'agent') return refuse('tool_not_allowed');
      if (!engine.controls_enabled) return refuse('controls_disabled');
      if (!engineLevelAllows(engine.agent_control_level, command.tool)) {
        return refuse('agent_level');
      }
      if (!changeArgsSchemas[command.tool].safeParse(command.args).success) {
        return refuse('bad_args');
      }
      return { command };
    }
    // Controls only where they are turned on.
    // The seven channel controls, halt, and the two connector controls (M10 AC6a).
    const isConnector = isConnectorTool(command.tool);
    const isControl =
      (CONTROL_TOOLS as readonly string[]).includes(command.tool) ||
      command.tool === HALT_TOOL ||
      isConnector;
    if (!isControl && command.tool !== 'engine.read_status') return refuse('tool_not_allowed');
    if (isControl && !engine.controls_enabled) return refuse('controls_disabled');
    // An agent's command (M10): the engine's agent control level from the signed config
    // must allow the tool's tier, whatever the api decided. A person's command has no marker.
    if (
      command.issued_by === 'agent' &&
      !engineLevelAllows(engine.agent_control_level, command.tool)
    ) {
      return refuse('agent_level');
    }
    if (isControl && !channelIdSchema.safeParse(command.args.channel_id).success) {
      return refuse('bad_args');
    }
    // A connector's metaDataId: a non-negative integer, checked before anything is sent.
    if (isConnector && !metaDataIdSchema.safeParse(command.args.meta_data_id).success) {
      return refuse('bad_args');
    }
    return { command };
  }

  /**
   * A person's rollback (M10 AC6a; D-81, D-86): the channel's current revision is read, written
   * into the stored definition, and the definition is PUT once with the time of the change that
   * was read (`startEdit`; never `override`), never retried. A channel whose revision is not the one of the backup made
   * just before the rollback (`expected_revision`, M10 AC6b1) gets no PUT at all; that, and an
   * engine that did not take the definition (the channel changed in between), end `failed
   * revision_conflict`. M35: a channel whose stored time says nothing about that ends `failed
   * change_time_missing` or `change_time_ahead`. The definition is in the signed frame only: it
   * is never logged, never in a result, never on disk.
   */
  async #rollback(
    command: CommandBody,
    engineId: string,
  ): Promise<Omit<Payload<'result'>, 'command_id' | 'at'>> {
    const { hubNow, log } = this.#deps;
    const session = this.#deps.session(engineId);
    if (session === undefined) return { status: 'failed', reason: 'engine_not_ready' };
    const args = rollbackArgsSchema.safeParse(command.args);
    if (!args.success) return { status: 'refused', reason: 'bad_args' };
    if (this.#cancelled.has(command.id)) return { status: 'cancelled' };
    // Commands that change an engine never run late.
    if (command.deadline <= hubNow()) return { status: 'refused', reason: 'deadline_passed' };
    let answer;
    try {
      answer = await runChannelRollback(
        session,
        args.data.channel_id,
        args.data.definition,
        { maxDefinitionBytes: BACKUP_LIMITS.maxDefinitionBytes },
        // M10 AC6b1: the revision of the backup made just before. Another revision on the
        // engine: nothing is sent, and the answer below is `failed revision_conflict`.
        args.data.expected_revision,
      );
    } catch (error) {
      // A fixed code only: an error here could otherwise carry engine text.
      const code = error instanceof RollbackError ? error.code : 'engine_error';
      log.warn('rollback.failed', { command_id: command.id, code });
      // A person's only, so the exact code: the screen says that nothing was changed only when
      // nothing was sent (`stored_differs` and `save_unverified` say the engine may have).
      return { status: 'failed', reason: code };
    } finally {
      this.#deps.afterControl(engineId);
    }
    if (!answer.updated) {
      const code = answer.notTaken ?? ROLLBACK_CONFLICT;
      log.warn('rollback.failed', {
        command_id: command.id,
        code,
        message: CHANGE_TIME_SENTENCES[code] ?? ROLLBACK_CONFLICT_SENTENCE,
      });
      return { status: 'failed', reason: code };
    }
    return { status: 'ok' };
  }

  /**
   * An agent's update (M10 AC6b2a): the definition the hub built from the backup made just
   * before and the agent's code edits. The engine-side path is the rollback's, through the
   * same runner: the current revision is read, another one than the backup's
   * (`expected_revision`) gets no PUT at all, and the PUT is sent once (never `override`),
   * never retried. That, and an engine that did not take the definition, end `failed
   * revision_conflict`, or the rollback's two other reasons. The definition is in the signed frame only: it is never
   * logged, never in a result, never on disk.
   *
   * M20 U8b: also a person's save of a code template and their rollback of one: the same
   * frame and runner. Only a person's result carries the exact code (`stored_differs`,
   * `save_unverified`, `forbidden_character`).
   */
  async #update(
    command: CommandBody,
    engineId: string,
  ): Promise<Omit<Payload<'result'>, 'command_id' | 'at'>> {
    const person = command.issued_by === undefined;
    const rollback = command.tool === CODE_TEMPLATE_ROLLBACK_TOOL;
    if (
      person
        ? !rollback && command.tool !== 'code_template.update'
        : rollback || command.issued_by !== 'agent'
    ) {
      return { status: 'refused', reason: 'tool_not_allowed' };
    }
    const { hubNow, log } = this.#deps;
    const session = this.#deps.session(engineId);
    if (session === undefined) return { status: 'failed', reason: 'engine_not_ready' };
    let target: UpdateTarget;
    let definition: string;
    let expectedRevision: number;
    if (command.tool === 'channel.update') {
      const args = updateArgsSchemas['channel.update'].safeParse(command.args);
      if (!args.success) return { status: 'refused', reason: 'bad_args' };
      target = { kind: 'channel', id: args.data.channel_id };
      ({ definition, expected_revision: expectedRevision } = args.data);
    } else {
      const schema = rollback
        ? codeTemplateRollbackArgsSchema
        : updateArgsSchemas['code_template.update'];
      const args = schema.safeParse(command.args);
      if (!args.success) return { status: 'refused', reason: 'bad_args' };
      target = { kind: 'code_template', id: args.data.code_template_id };
      ({ definition, expected_revision: expectedRevision } = args.data);
    }
    if (this.#cancelled.has(command.id)) return { status: 'cancelled' };
    // Commands that change an engine never run late.
    if (command.deadline <= hubNow()) return { status: 'refused', reason: 'deadline_passed' };
    let answer;
    try {
      answer = await runDefinitionUpdate(
        session,
        target,
        definition,
        { maxDefinitionBytes: BACKUP_LIMITS.maxDefinitionBytes },
        expectedRevision,
      );
    } catch (error) {
      // A fixed code only: an error here could otherwise carry engine text.
      const code = error instanceof RollbackError ? error.code : 'engine_error';
      log.warn('update.failed', { command_id: command.id, code });
      return { status: 'failed', reason: person ? code : wireFailureCode(code) };
    } finally {
      this.#deps.afterControl(engineId);
    }
    if (!answer.updated) {
      const code = answer.notTaken ?? UPDATE_CONFLICT;
      log.warn('update.failed', {
        command_id: command.id,
        code,
        message: CHANGE_TIME_SENTENCES[code] ?? UPDATE_CONFLICT_SENTENCE,
      });
      return { status: 'failed', reason: code };
    }
    return { status: 'ok' };
  }

  /**
   * M20 U5a: a person's save of a channel from the editor (engine-connector channel-save.ts).
   * The frame's definition is the editor's: masked as `read.channel_definition` masked it. The
   * engine's current definition is read here; another revision than the one the person edited
   * ends `failed revision_moved` and nothing is sent; every value that still holds the mask
   * word is put back from the engine's definition; a mask word with no source ends
   * `failed mask_without_source` before any write. The PUT is sent once, with `startEdit`
   * only (never `override`), never retried. Neither definition is logged, put in a result or on disk:
   * the result carries the two revisions and a count.
   */
  async #save(
    command: CommandBody,
    engineId: string,
  ): Promise<Omit<Payload<'result'>, 'command_id' | 'at'>> {
    // The check again, where the call is made: never an agent's, never the sync's.
    if (command.issued_by !== undefined) return { status: 'refused', reason: 'tool_not_allowed' };
    const { hubNow, log } = this.#deps;
    const session = this.#deps.session(engineId);
    if (session === undefined) return { status: 'failed', reason: 'engine_not_ready' };
    const args = channelSaveArgsSchema.safeParse(command.args);
    if (!args.success) return { status: 'refused', reason: 'bad_args' };
    if (this.#cancelled.has(command.id)) return { status: 'cancelled' };
    // Commands that change an engine never run late.
    if (command.deadline <= hubNow()) return { status: 'refused', reason: 'deadline_passed' };
    let answer;
    try {
      answer = await runChannelSave(
        session,
        args.data.channel_id,
        args.data.definition,
        { maxDefinitionBytes: BACKUP_LIMITS.maxDefinitionBytes },
        args.data.expected_revision,
      );
    } catch (error) {
      // A fixed code only: an error here could otherwise carry engine text.
      const code = error instanceof ChannelSaveError ? error.code : 'engine_error';
      log.warn('save.failed', { command_id: command.id, code });
      // The route rule names the connectors whose secrets must be typed again: their
      // `metaDataId` only, never a property's value.
      if (error instanceof ChannelSaveError && code === SECRET_DESTINATION_CHANGED) {
        return {
          status: 'failed',
          reason: code,
          data: { connectors: error.connectors.slice(0, SECRET_ROUTE_MAX_CONNECTORS) },
        };
      }
      return { status: 'failed', reason: code };
    } finally {
      this.#deps.afterControl(engineId);
    }
    if (!answer.updated) {
      const code = answer.notTaken ?? REVISION_MOVED;
      log.warn('save.failed', { command_id: command.id, code });
      return { status: 'failed', reason: code };
    }
    return {
      status: 'ok',
      data: {
        revision_before: answer.revision,
        revision_after: answer.revisionAfter,
        restored: answer.restored,
      },
    };
  }

  /**
   * M40 slice 4: a person's change of a channel's pruning limits (engine-connector
   * pruning-limits.ts). The frame holds numbers; the definition is read, edited and written here
   * and leaves the gateway in no form. The result carries the limits the engine holds at the end,
   * when they were read, and the two revisions, also when it failed.
   */
  async #pruningLimits(
    command: CommandBody,
    engineId: string,
  ): Promise<Omit<Payload<'result'>, 'command_id' | 'at'>> {
    // The check again, where the call is made: never an agent's, never the system's.
    if (command.issued_by !== undefined) return { status: 'refused', reason: 'tool_not_allowed' };
    const { hubNow, log } = this.#deps;
    const session = this.#deps.session(engineId);
    if (session === undefined) return { status: 'failed', reason: 'engine_not_ready' };
    const args = pruningLimitArgsSchema.safeParse(command.args);
    if (!args.success) return { status: 'refused', reason: 'bad_args' };
    if (this.#cancelled.has(command.id)) return { status: 'cancelled' };
    // Commands that change an engine never run late.
    if (command.deadline <= hubNow()) return { status: 'refused', reason: 'deadline_passed' };
    const {
      expected_revision: expectedRevision,
      was,
      prune_errored: pruneErrored,
      set,
    } = args.data.limits;
    let answer;
    try {
      answer = await runPruningLimits(
        session,
        args.data.channel_id,
        { expectedRevision, was: fromWireLimits(was), pruneErrored, set: fromWireLimits(set) },
        { maxDefinitionBytes: BACKUP_LIMITS.maxDefinitionBytes },
      );
    } catch {
      // Not one of the known ends, so nobody knows how far it came. Never the error's text.
      log.warn('pruning_limits.failed', { command_id: command.id, code: SAVE_UNVERIFIED });
      return { status: 'failed', reason: SAVE_UNVERIFIED };
    } finally {
      this.#deps.afterControl(engineId);
    }
    const data = {
      pruning_limits: {
        held: answer.held === null ? null : toWireLimits(answer.held),
        revision_before: answer.revisionBefore,
        revision_after: answer.revisionAfter,
      },
    };
    if (answer.failed !== null) {
      log.warn('pruning_limits.failed', { command_id: command.id, code: answer.failed });
      return { status: 'failed', reason: answer.failed, data };
    }
    return { status: 'ok', data };
  }

  /**
   * M20 U8a: an agent's (M20 U8b: or a person's) write of an engine's global scripts or
   * configuration map, or a person's rollback of either (engine-connector engine-settings.ts). Mirth keeps no
   * revision for these: the engine is read first and nothing is sent when its digest is not
   * the expected one (`failed revision_conflict`). An agent's placeholders are restored from
   * that read; one the engine has nothing for ends `failed placeholder_unknown`. The PUT is
   * sent once, never retried. No script, no value and no answer of the engine is logged or
   * put in the result: the result carries only the new view digest (what the next read shows).
   */
  async #settings(
    command: CommandBody,
    engineId: string,
  ): Promise<Omit<Payload<'result'>, 'command_id' | 'at'>> {
    const { hubNow, log } = this.#deps;
    const rollback = isEngineRollbackTool(command.tool);
    // The check again, where the call is made: a rollback never as an agent's, nothing as
    // the system's.
    const person = command.issued_by === undefined;
    if (!person && (rollback || command.issued_by !== 'agent')) {
      return { status: 'refused', reason: 'tool_not_allowed' };
    }
    const session = this.#deps.session(engineId);
    if (session === undefined) return { status: 'failed', reason: 'engine_not_ready' };
    const limits = { maxDefinitionBytes: BACKUP_LIMITS.maxDefinitionBytes };
    // M30 L1, M38 C1b: hidden text is put back in the view the agent read it in.
    const hidden = hiddenTextIn(codeViewOf(command.code_view));
    // M38 C1b: an agent names the digest as its read gave it, keyed by this gateway.
    const givenAs =
      (read: 'read.global_scripts' | 'read.configuration_map') =>
      (viewSha256: string): string =>
        person ? viewSha256 : (this.#deps.reads?.agentDigest(read, engineId, {}, viewSha256) ?? '');
    let run: () => Promise<{ updated: boolean; viewSha256?: string }>;
    if (isEngineRollbackTool(command.tool)) {
      const args = engineRollbackArgsSchema.safeParse(command.args);
      if (!args.success) return { status: 'refused', reason: 'bad_args' };
      const kind = engineRollbackKindOf(command.tool);
      run = () =>
        runSettingsRollback(session, kind, args.data.definition, args.data.expected_sha256, limits);
    } else if (command.tool === 'global_scripts.update') {
      const args = updateArgsSchemas['global_scripts.update'].safeParse(command.args);
      if (!args.success) return { status: 'refused', reason: 'bad_args' };
      run = () =>
        runSettingsUpdate(
          session,
          { kind: 'global_scripts', scripts: args.data.scripts },
          {
            sha256: args.data.expected_sha256,
            viewSha256: args.data.expected_view_sha256,
            given: givenAs('read.global_scripts'),
          },
          limits,
          hidden,
        );
    } else {
      const args = updateArgsSchemas['configuration_map.update'].safeParse(command.args);
      if (!args.success) return { status: 'refused', reason: 'bad_args' };
      run = () =>
        runSettingsUpdate(
          session,
          { kind: 'configuration_map', entries: args.data.entries },
          {
            sha256: args.data.expected_sha256,
            viewSha256: args.data.expected_view_sha256,
            given: givenAs('read.configuration_map'),
          },
          limits,
          hidden,
        );
    }
    if (this.#cancelled.has(command.id)) return { status: 'cancelled' };
    // Commands that change an engine never run late.
    if (command.deadline <= hubNow()) return { status: 'refused', reason: 'deadline_passed' };
    const event = rollback ? 'rollback.failed' : 'update.failed';
    let answer: { updated: boolean; viewSha256?: string };
    try {
      answer = await run();
    } catch (error) {
      // A fixed code only: an error here could otherwise carry engine text.
      const code =
        error instanceof SettingsError
          ? error.code === 'bad_definition'
            ? 'bad_definition'
            : error.code
          : 'engine_error';
      log.warn(event, { command_id: command.id, code });
      return { status: 'failed', reason: person ? code : wireFailureCode(code) };
    } finally {
      this.#deps.afterControl(engineId);
    }
    if (!answer.updated) {
      log.warn(event, { command_id: command.id, code: UPDATE_CONFLICT });
      return { status: 'failed', reason: UPDATE_CONFLICT };
    }
    return answer.viewSha256 === undefined
      ? { status: 'ok' }
      : {
          status: 'ok',
          data: {
            digest: person
              ? answer.viewSha256
              : givenAs(
                  command.tool === 'global_scripts.update'
                    ? 'read.global_scripts'
                    : 'read.configuration_map',
                )(answer.viewSha256),
          },
        };
  }

  /**
   * M20 U8c: a person's save or rollback of the engine's named server settings
   * (engine-connector server-settings.ts). The engine is read first; another state than the
   * backup's or than the one the person edited from ends `failed revision_conflict` and
   * nothing is sent. Then one PUT with the changed fields only, as XML, never retried, and a
   * read back. No value and no answer of the engine is logged or put in a result: a result
   * carries the new view digest and field names.
   */
  async #serverSettings(
    command: CommandBody,
    engineId: string,
  ): Promise<Omit<Payload<'result'>, 'command_id' | 'at'>> {
    const { hubNow, log } = this.#deps;
    // The check again, where the call is made: never an agent's, never the system's.
    if (command.issued_by !== undefined) return { status: 'refused', reason: 'tool_not_allowed' };
    const session = this.#deps.session(engineId);
    if (session === undefined) return { status: 'failed', reason: 'engine_not_ready' };
    const limits = { maxAnswerBytes: BACKUP_LIMITS.maxDefinitionBytes };
    const rollback = command.tool === SERVER_SETTINGS_ROLLBACK_TOOL;
    let run: () => Promise<ServerSettingsWriteAnswer>;
    if (rollback) {
      const args = serverSettingsRollbackArgsSchema.safeParse(command.args);
      if (!args.success) return { status: 'refused', reason: 'bad_args' };
      run = () =>
        runServerSettingsRollback(session, args.data.definition, args.data.expected_sha256, limits);
    } else {
      const args = serverSettingsUpdateArgsSchema.safeParse(command.args);
      if (!args.success) return { status: 'refused', reason: 'bad_args' };
      run = () =>
        runServerSettingsUpdate(
          session,
          args.data.fields as ServerSettingsValues,
          { sha256: args.data.expected_sha256, viewSha256: args.data.expected_view_sha256 },
          limits,
        );
    }
    if (this.#cancelled.has(command.id)) return { status: 'cancelled' };
    // Commands that change an engine never run late.
    if (command.deadline <= hubNow()) return { status: 'refused', reason: 'deadline_passed' };
    const event = rollback ? 'rollback.failed' : 'update.failed';
    let answer: ServerSettingsWriteAnswer;
    try {
      answer = await run();
    } catch (error) {
      // A fixed code and field names only: an error here could otherwise carry engine text.
      const known = error instanceof ServerSettingsError;
      const code = known ? error.code : 'engine_error';
      const fields = known ? [...error.fields] : [];
      log.warn(event, {
        command_id: command.id,
        code,
        ...(fields.length > 0 ? { fields: fields.join(',') } : {}),
      });
      return {
        status: 'failed',
        reason: code,
        ...(fields.length > 0 ? { data: { fields } } : {}),
      };
    } finally {
      this.#deps.afterControl(engineId);
    }
    if (!answer.updated) {
      log.warn(event, { command_id: command.id, code: UPDATE_CONFLICT });
      return { status: 'failed', reason: UPDATE_CONFLICT };
    }
    return {
      status: 'ok',
      data: {
        ...(answer.viewSha256 === undefined ? {} : { digest: answer.viewSha256 }),
        ...(rollback ? { not_restored: answer.notRestored ?? [] } : {}),
      },
    };
  }

  /**
   * M20 U8c: a person's change, switch, create or rollback of one engine alert
   * (engine-connector engine-alerts.ts). The alert is read first; another state than the
   * backup's or than the one the person edited from ends `failed revision_conflict` and
   * nothing is sent. Then one write, never retried, and a read back. No value and no answer of
   * the engine is logged or put in a result: the new view digest, a fixed code, field names.
   */
  async #engineAlert(
    command: CommandBody,
    tool: keyof typeof engineAlertArgsSchemas,
    engineId: string,
  ): Promise<Omit<Payload<'result'>, 'command_id' | 'at'>> {
    const { hubNow, log } = this.#deps;
    // The check again, where the call is made: never an agent's, never the system's.
    if (command.issued_by !== undefined) return { status: 'refused', reason: 'tool_not_allowed' };
    const session = this.#deps.session(engineId);
    if (session === undefined) return { status: 'failed', reason: 'engine_not_ready' };
    const limits = { maxAnswerBytes: BACKUP_LIMITS.maxDefinitionBytes };
    let run: (() => Promise<EngineAlertWriteAnswer>) | undefined;
    if (tool === ENGINE_ALERT_UPDATE_TOOL) {
      const args = engineAlertArgsSchemas[tool].safeParse(command.args);
      if (args.success) {
        const { engine_alert_id: id, content, expected_sha256, expected_view_sha256 } = args.data;
        const expected = { sha256: expected_sha256, viewSha256: expected_view_sha256 };
        run = () =>
          runEngineAlertUpdate(session, id, content as EngineAlertValue, expected, limits);
      }
    } else if (tool === ENGINE_ALERT_SET_ENABLED_TOOL) {
      const args = engineAlertArgsSchemas[tool].safeParse(command.args);
      if (args.success) {
        const { engine_alert_id: id, enabled, expected_sha256, expected_view_sha256 } = args.data;
        const expected = { sha256: expected_sha256, viewSha256: expected_view_sha256 };
        run = () => runEngineAlertSetEnabled(session, id, enabled, expected, limits);
      }
    } else if (tool === ENGINE_ALERT_CREATE_TOOL) {
      const args = engineAlertArgsSchemas[tool].safeParse(command.args);
      if (args.success) {
        const { engine_alert_id: id, content } = args.data;
        run = () => runEngineAlertCreate(session, id, content as EngineAlertValue, limits);
      }
    } else {
      const args = engineAlertArgsSchemas[ENGINE_ALERT_ROLLBACK_TOOL].safeParse(command.args);
      if (args.success) {
        const { engine_alert_id: id, definition, expected_sha256 } = args.data;
        run = () => runEngineAlertRollback(session, id, definition, expected_sha256, limits);
      }
    }
    if (run === undefined) return { status: 'refused', reason: 'bad_args' };
    if (this.#cancelled.has(command.id)) return { status: 'cancelled' };
    // Commands that change an engine never run late.
    if (command.deadline <= hubNow()) return { status: 'refused', reason: 'deadline_passed' };
    const event = tool === ENGINE_ALERT_ROLLBACK_TOOL ? 'rollback.failed' : 'update.failed';
    let answer: EngineAlertWriteAnswer;
    try {
      answer = await run();
    } catch (error) {
      // A fixed code and field names only: an error here could otherwise carry engine text.
      const known = error instanceof EngineAlertError;
      const code = known ? error.code : 'engine_error';
      const fields = known ? [...error.fields] : [];
      log.warn(event, {
        command_id: command.id,
        code,
        ...(fields.length > 0 ? { fields: fields.join(',') } : {}),
      });
      return {
        status: 'failed',
        reason: code,
        ...(fields.length > 0 ? { data: { fields } } : {}),
      };
    } finally {
      this.#deps.afterControl(engineId);
    }
    if (!answer.updated) {
      log.warn(event, { command_id: command.id, code: UPDATE_CONFLICT });
      return { status: 'failed', reason: UPDATE_CONFLICT };
    }
    return {
      status: 'ok',
      data: answer.viewSha256 === undefined ? {} : { digest: answer.viewSha256 },
    };
  }

  /**
   * An agent's import of a new channel (M10 AC6b2b). The channel's id is read first (the
   * backup's GET): only "no such channel" (404, or Mirth 4.5.2's empty 204) lets the one POST go, so an import can never overwrite a
   * channel; any other answer ends `failed channel_exists` and nothing is posted. The POST
   * has no query and is sent once, never retried. Nothing here deploys or starts the channel.
   * The definition is in the signed frame only: it is never logged, never in a result, never
   * on disk.
   */
  async #import(
    command: CommandBody,
    engineId: string,
  ): Promise<Omit<Payload<'result'>, 'command_id' | 'at'>> {
    if (command.issued_by !== 'agent') return { status: 'refused', reason: 'tool_not_allowed' };
    const { hubNow, log } = this.#deps;
    const session = this.#deps.session(engineId);
    if (session === undefined) return { status: 'failed', reason: 'engine_not_ready' };
    const args = importArgsSchema.safeParse(command.args);
    if (!args.success) return { status: 'refused', reason: 'bad_args' };
    if (this.#cancelled.has(command.id)) return { status: 'cancelled' };
    // Commands that change an engine never run late.
    if (command.deadline <= hubNow()) return { status: 'refused', reason: 'deadline_passed' };
    let created: boolean;
    try {
      ({ created } = await runChannelImport(session, args.data.channel_id, args.data.definition));
    } catch (error) {
      // A fixed code only: an error here could otherwise carry engine text.
      const code = error instanceof ImportError ? error.code : 'engine_error';
      log.warn('import.failed', { command_id: command.id, code });
      return { status: 'failed', reason: wireFailureCode(code) };
    } finally {
      this.#deps.afterControl(engineId);
    }
    if (!created) {
      log.warn('import.failed', { command_id: command.id, code: IMPORT_NOT_TAKEN });
      return { status: 'failed', reason: IMPORT_NOT_TAKEN };
    }
    return { status: 'ok' };
  }

  /**
   * M20 U5c: a person's create of a channel (engine-connector channel-create.ts). The engine's
   * list must have neither the id nor the name; the definition must be disabled and stopped; a
   * clone's masked values are filled from the source channel here. One POST, never retried;
   * nothing is deployed or started. The definition is never logged, in a result or on disk:
   * the result says whether the engine shows the channel enabled, and a count.
   */
  async #create(
    command: CommandBody,
    engineId: string,
  ): Promise<Omit<Payload<'result'>, 'command_id' | 'at'>> {
    // The check again, where the call is made: never an agent's, never the sync's.
    if (command.issued_by !== undefined) return { status: 'refused', reason: 'tool_not_allowed' };
    const { hubNow, log } = this.#deps;
    const session = this.#deps.session(engineId);
    if (session === undefined) return { status: 'failed', reason: 'engine_not_ready' };
    const args = channelCreateArgsSchema.safeParse(command.args);
    if (!args.success) return { status: 'refused', reason: 'bad_args' };
    if (this.#cancelled.has(command.id)) return { status: 'cancelled' };
    // Commands that change an engine never run late.
    if (command.deadline <= hubNow()) return { status: 'refused', reason: 'deadline_passed' };
    const from = args.data.restore_from;
    try {
      const made = await runChannelCreate(
        session,
        {
          channelId: args.data.channel_id,
          name: args.data.name,
          definition: args.data.definition,
          ...(from === undefined
            ? {}
            : {
                restoreFrom: {
                  channelId: from.channel_id,
                  expectedRevision: from.expected_revision,
                },
              }),
        },
        { maxDefinitionBytes: BACKUP_LIMITS.maxDefinitionBytes },
      );
      return { status: 'ok', data: { enabled: made.enabled, filled: made.filled } };
    } catch (error) {
      // A fixed code only: an error here could otherwise carry engine text. What is not a
      // create's own error was thrown before the POST (the runner wraps everything after).
      const code = error instanceof ChannelCreateError ? error.code : 'engine_error';
      log.warn('create.failed', { command_id: command.id, code });
      if (error instanceof ChannelCreateError && code === SECRET_DESTINATION_CHANGED) {
        return {
          status: 'failed',
          reason: code,
          data: { connectors: error.connectors.slice(0, SECRET_ROUTE_MAX_CONNECTORS) },
        };
      }
      return { status: 'failed', reason: code };
    } finally {
      this.#deps.afterControl(engineId);
    }
  }

  /**
   * An agent's change (M10 AC6b1): enable or disable a channel, set its initial state,
   * reprocess one message (never with `replace`) or clear the statistics of one channel. The
   * arguments are parsed again here, strictly; the call is sent once and never retried;
   * success is the engine's 204. Nothing of the engine's answer is returned or logged.
   */
  async #change(
    command: CommandBody,
    engineId: string,
    tool: ChangeTool,
  ): Promise<Omit<Payload<'result'>, 'command_id' | 'at'>> {
    const { hubNow } = this.#deps;
    const session = this.#deps.session(engineId);
    if (session === undefined) return { status: 'failed', reason: 'engine_not_ready' };
    // The check again, where the call is made: never an unmarked command, never one of the
    // definition changes without its backup.
    if (command.issued_by !== 'agent') return { status: 'refused', reason: 'tool_not_allowed' };
    if (BACKUP_FIRST_TOOLS.includes(tool) && typeof command.args.backupId !== 'string') {
      return { status: 'refused', reason: 'bad_args' };
    }
    if (this.#cancelled.has(command.id)) return { status: 'cancelled' };
    // Commands that change an engine never run late.
    if (command.deadline <= hubNow()) return { status: 'refused', reason: 'deadline_passed' };
    try {
      switch (tool) {
        case 'channel.set_enabled': {
          const args = changeArgsSchemas[tool].safeParse(command.args);
          if (!args.success) return { status: 'refused', reason: 'bad_args' };
          await session.setChannelEnabled(args.data.channel_id.toLowerCase(), args.data.enabled);
          break;
        }
        case 'channel.set_initial_state': {
          const args = changeArgsSchemas[tool].safeParse(command.args);
          if (!args.success) return { status: 'refused', reason: 'bad_args' };
          await session.setInitialState(args.data.channel_id.toLowerCase(), args.data.state);
          break;
        }
        case 'message.reprocess': {
          const args = changeArgsSchemas[tool].safeParse(command.args);
          if (!args.success) return { status: 'refused', reason: 'bad_args' };
          await session.reprocessMessage(args.data.channel_id.toLowerCase(), args.data.message_id);
          break;
        }
        case 'channel.clear_statistics': {
          const args = changeArgsSchemas[tool].safeParse(command.args);
          if (!args.success) return { status: 'refused', reason: 'bad_args' };
          // One channel id: the only form of this call the connector has.
          await session.clearStatistics(args.data.channel_id.toLowerCase());
          break;
        }
      }
    } finally {
      this.#deps.afterControl(engineId);
    }
    return { status: 'ok' };
  }

  /**
   * One connector control (M10 AC6a): sent once, never retried. Success is the engine's 204;
   * the channel's state is read once afterwards for the result (a connector has no state of
   * its own in the channel status this gateway reads).
   */
  async #connector(
    command: CommandBody,
    engineId: string,
    tool: ConnectorTool,
  ): Promise<Omit<Payload<'result'>, 'command_id' | 'at'>> {
    const { hubNow } = this.#deps;
    const session = this.#deps.session(engineId);
    if (session === undefined) return { status: 'failed', reason: 'engine_not_ready' };
    const channelId = String(command.args.channel_id).toLowerCase();
    const metaDataId = metaDataIdSchema.safeParse(command.args.meta_data_id);
    if (!metaDataId.success) return { status: 'refused', reason: 'bad_args' };
    const read = async (): Promise<string> =>
      (await session.channelStatus(channelId))?.state ?? UNDEPLOYED;
    const before = await read();
    if (before === UNDEPLOYED) {
      return { status: 'failed', reason: 'not_deployed', final_state: before };
    }
    if (this.#cancelled.has(command.id)) return { status: 'cancelled', final_state: before };
    if (command.deadline <= hubNow()) return { status: 'refused', reason: 'deadline_passed' };
    try {
      await session.connectorControl(
        tool === 'connector.start' ? 'start' : 'stop',
        channelId,
        metaDataId.data,
      );
    } finally {
      this.#deps.afterControl(engineId);
    }
    return { status: 'ok', final_state: await read() };
  }

  async #control(
    command: CommandBody,
    engineId: string,
    tool: ChannelControl,
  ): Promise<Omit<Payload<'result'>, 'command_id' | 'at'>> {
    const { hubNow, repollMs = 2000 } = this.#deps;
    const session = this.#deps.session(engineId);
    if (session === undefined) return { status: 'failed', reason: 'engine_not_ready' };
    const channelId = String(command.args.channel_id).toLowerCase();
    const read = async (): Promise<string> =>
      (await session.channelStatus(channelId))?.state ?? UNDEPLOYED;
    // Log in and look first, so the control itself is the last thing before the deadline check.
    const before = await read();
    if (tool === 'channel.redeploy' && before === UNDEPLOYED) {
      return { status: 'failed', reason: 'not_deployed', final_state: before };
    }
    // M35 F2a: a fix job pauses a sender only when it runs. A channel a person paused,
    // stopped or left undeployed is not touched, and the answer says so: nothing was sent.
    if (tool === 'channel.pause' && command.args.only_if_started === true && before !== 'STARTED') {
      return { status: 'ok', reason: 'not_started', final_state: before };
    }
    if (this.#cancelled.has(command.id)) return { status: 'cancelled', final_state: before };
    // Commands that change an engine never run late.
    if (command.deadline <= hubNow()) return { status: 'refused', reason: 'deadline_passed' };
    try {
      await session.control(CONTROLS[tool].action, channelId);
    } finally {
      this.#deps.afterControl(engineId);
    }
    for (let attempt = 1; ; attempt++) {
      const state = await read();
      this.#deps.progress({
        command_id: command.id,
        engine_id: engineId,
        state,
        attempt,
        at: hubNow(),
      });
      if (CONTROLS[tool].done(state)) {
        this.#deps.afterControl(engineId);
        return { status: 'ok', final_state: state };
      }
      if (this.#cancelled.has(command.id)) return { status: 'cancelled', final_state: state };
      const left = command.deadline - hubNow();
      if (left <= 0) return { status: 'timeout', reason: 'state_not_reached', final_state: state };
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, Math.min(repollMs, left));
        this.#waits.set(command.id, () => {
          clearTimeout(timer);
          resolve();
        });
      });
      this.#waits.delete(command.id);
    }
  }
}
