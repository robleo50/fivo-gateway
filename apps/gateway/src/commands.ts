/**
 * The command runner. A command runs only if every check of the design note passes, in this
 * order: signature under the pinned key; own organization and gateway, engine in the config
 * (engine tools only); deadline not passed in hub time; id not seen before; tool on the local
 * allowlist and, for controls, controls turned on for that engine. A gateway tool
 * (`gateway.update`, M8f; `gateway.discover_engine`, M8g) names no engine and has its own
 * checks after the first four (see update.ts and discover.ts). Anything else is reported as `refused` with the reason. A control is sent once and never retried; afterwards the channel's status is
 * re-read every 2 s until the expected state or the deadline, with a `progress` each time.
 */
import type { KeyObject } from 'node:crypto';
import type { ControlAction, EngineSession } from '@fivo/engine-connector';
import {
  CONTROL_TOOLS,
  channelIdSchema,
  commandBodySchema,
  isGatewayToolName,
} from '@fivo/protocol';
import type {
  CommandBody,
  ControlTool,
  EngineConfig,
  Payload,
  RefusalReason,
} from '@fivo/protocol';
import { openSigned } from '@fivo/protocol/signing';
import type { Logger } from './log';
import { FILES } from './state';
import type { StateDir } from './state';

const UNDEPLOYED = 'UNDEPLOYED';

/** For each control: the Mirth call and the state that means it is done. */
const CONTROLS: Record<ControlTool, { action: ControlAction; done: (state: string) => boolean }> = {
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
  log: Logger;
  repollMs?: number;
}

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
      } else if (command.engine_id === undefined) {
        outcome = { status: 'failed', reason: 'engine_error' };
      } else if (command.tool === 'engine.read_status') {
        outcome = { status: 'ok', data: await this.#deps.readStatus(command.engine_id) };
      } else {
        outcome = await this.#control(command, command.engine_id, command.tool as ControlTool);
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
  }

  #check(payload: unknown): { command: CommandBody } | { refused: RefusalReason; id: string } {
    const deps = this.#deps;
    const claimed = (payload as { body?: { id?: unknown } } | null)?.body?.id;
    const id = typeof claimed === 'string' ? claimed.slice(0, 128) : '';
    const refuse = (refused: RefusalReason) => ({ refused, id });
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
    // Controls only where they are turned on.
    const isControl = (CONTROL_TOOLS as readonly string[]).includes(command.tool);
    if (!isControl && command.tool !== 'engine.read_status') return refuse('tool_not_allowed');
    if (isControl && !engine.controls_enabled) return refuse('controls_disabled');
    if (isControl && !channelIdSchema.safeParse(command.args.channel_id).success) {
      return refuse('bad_args');
    }
    return { command };
  }

  async #control(
    command: CommandBody,
    engineId: string,
    tool: ControlTool,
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
