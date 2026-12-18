/**
 * M17 F1, gateway half (openspec/changes/gateway-deployment-facts): the `deployments` frame.
 *
 * What a gateway saw of an engine's deployments: for each channel when the engine deployed it
 * (the engine's own time), which saved revision that was when the gateway could prove it, how
 * many saves came since, and when the gateway stopped seeing it. Ids, times and numbers only:
 * no name, and nothing of a channel's definition.
 *
 * A frame of its own, and not fields of the channel state: the gateway's queue keeps only the
 * newest state per channel while the link is down, and two deployments must stay two.
 *
 * Off unless the signed config turns `deployment_facts` on for the engine (messages.ts).
 */
import { z } from 'zod';

/** Items in one frame; a longer list goes in several frames. */
export const DEPLOYMENTS_MAX_ITEMS = 500;
/** Items that may wait on the gateway's disk while the link is down, over all engines. */
export const DEPLOYMENTS_MAX_WAITING = 5_000;
/** Deployments whose revision is read after one status check of one engine, at most. */
export const DEPLOYMENTS_RESOLVE_PER_CHECK = 20;
/** Tries per deployment; after the last failed one the revision stays unknown. */
export const DEPLOYMENTS_RESOLVE_TRIES = 10;
/** No revision is read while the engine answers slower than this. */
export const DEPLOYMENTS_SLOW_ENGINE_MS = 5_000;
/** `keep_versions`: a facts pass is asked for at most once in this long, per engine. */
export const SAVE_NOTICE_MIN_INTERVAL_MS = 30_000;

const id = z.string().regex(/^[A-Za-z0-9._:-]{1,128}$/);
const time = z.number().int().nonnegative();
const revisionNumber = z.number().int().min(1).max(2_147_483_647);
const deltaNumber = z.number().int().min(-2_147_483_647).max(2_147_483_647);

/** One deployment of one channel, as the gateway knows it now. */
export const deploymentItemSchema = z.strictObject({
  channel_id: z.string().min(1).max(128),
  /** The engine's own deployment time. With `channel_id` it names the deployment. */
  deployed_at: time,
  /**
   * The saved revision that was deployed, or null while it is unknown. Never a guess: it is
   * sent only when the engine gave the same deployment time and the same number of saves
   * before and after the revision was read.
   */
  revision: revisionNumber.nullable(),
  /** Saved revision minus deployed revision, as the engine said at the last check. */
  revision_delta: deltaNumber,
  /** A code template the channel uses was saved after the deployment. */
  code_templates_changed: z.boolean(),
  /** When the gateway first saw this deployment (the gateway's clock, as every `taken_at`). */
  seen_at: time,
  /**
   * Null while deployed. Else the two status checks the end lies between: `still_at` is the
   * last check that found the deployment, `seen_at` the first that did not.
   */
  ended: z.strictObject({ seen_at: time, still_at: time }).nullable(),
});
export type DeploymentItem = z.infer<typeof deploymentItemSchema>;

/**
 * Gateway -> hub. `complete: true` closes a full list: with this frame, every deployment
 * present on the engine at `taken_at` has been sent since this connection began, the parts of
 * the list one after the other with the same `taken_at` and nothing of that engine in
 * between. A deployment of that engine the hub holds as present and that was not among them
 * is gone. `complete: false` is a part of such a list or a change: it only adds or updates.
 */
export const deploymentsPayloadSchema = z.strictObject({
  engine_id: id,
  taken_at: time,
  complete: z.boolean(),
  items: z.array(deploymentItemSchema).max(DEPLOYMENTS_MAX_ITEMS),
  /** Items the gateway's bounded queue lost since the last frame that said so. */
  dropped: z.number().int().positive().optional(),
});
export type DeploymentsPayload = z.infer<typeof deploymentsPayloadSchema>;

/** Cuts a list of items into frames of at most `DEPLOYMENTS_MAX_ITEMS`; an empty list is one frame. */
export function splitDeployments(
  engineId: string,
  takenAt: number,
  items: readonly DeploymentItem[],
  complete: boolean,
): DeploymentsPayload[] {
  const frames: DeploymentsPayload[] = [];
  for (let from = 0; from === 0 || from < items.length; from += DEPLOYMENTS_MAX_ITEMS) {
    const part = items.slice(from, from + DEPLOYMENTS_MAX_ITEMS);
    frames.push({
      engine_id: engineId,
      taken_at: takenAt,
      complete: complete && from + DEPLOYMENTS_MAX_ITEMS >= items.length,
      items: part,
    });
  }
  return frames;
}
