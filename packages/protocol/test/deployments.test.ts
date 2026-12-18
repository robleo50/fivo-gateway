import { describe, expect, it } from 'vitest';
import {
  DEPLOYMENTS_MAX_ITEMS,
  configBodySchema,
  deploymentItemSchema,
  deploymentsPayloadSchema,
  engineConfigSchema,
  makeEnvelope,
  parseEnvelope,
  splitDeployments,
} from '../src/index';
import type { DeploymentItem } from '../src/index';

// M17 F1 (gateway-deployment-facts): the two config switches and the `deployments` frame.
// Made-up values.

const engine = {
  engine_id: 'eng-1',
  base_url: 'https://engine.example.invalid:8443',
  fingerprint: Array.from({ length: 32 }, () => 'AB').join(':'),
  server_id: 'made-up-server',
};
const CHANNEL = '11111111-2222-4333-8444-555555555555';
const item = (over: Partial<DeploymentItem> = {}): DeploymentItem => ({
  channel_id: CHANNEL,
  deployed_at: 1_765_000_000_000,
  revision: 5,
  revision_delta: 2,
  code_templates_changed: false,
  seen_at: 1_765_000_060_000,
  ended: null,
  ...over,
});

describe('the engine config switches', () => {
  it('are optional booleans per engine; absent stays absent', () => {
    expect(engineConfigSchema.parse(engine)).not.toHaveProperty('deployment_facts');
    expect(engineConfigSchema.parse(engine)).not.toHaveProperty('keep_versions');
    const on = engineConfigSchema.parse({ ...engine, deployment_facts: true, keep_versions: true });
    expect(on).toMatchObject({ deployment_facts: true, keep_versions: true });
    expect(engineConfigSchema.safeParse({ ...engine, deployment_facts: 'yes' }).success).toBe(
      false,
    );
    expect(engineConfigSchema.safeParse({ ...engine, keep_versions: 1 }).success).toBe(false);
  });

  it('are per engine: one engine of two', () => {
    const config = configBodySchema.parse({
      org_id: 'org-1',
      gateway_id: 'gw-1',
      seq: 1,
      issued_at: 1,
      engines: [
        { ...engine, deployment_facts: true },
        { ...engine, engine_id: 'eng-2' },
      ],
    });
    expect(config.engines.map((one) => one.deployment_facts)).toEqual([true, undefined]);
  });

  it('the config stays strict: another unknown field is still refused', () => {
    expect(engineConfigSchema.safeParse({ ...engine, deployment_fact: true }).success).toBe(false);
  });
});

describe('the deployments frame', () => {
  it('takes a present, an unknown-revision and an ended deployment, and round-trips', () => {
    const payload = {
      engine_id: 'eng-1',
      taken_at: 1_765_000_100_000,
      complete: false,
      items: [
        item(),
        item({ revision: null, revision_delta: -3, code_templates_changed: true }),
        item({ ended: { seen_at: 1_765_000_120_000, still_at: 1_765_000_060_000 } }),
      ],
      dropped: 4,
    };
    expect(deploymentsPayloadSchema.parse(payload)).toEqual(payload);
    const envelope = makeEnvelope('deployments', payload, 1000);
    expect(parseEnvelope(JSON.parse(JSON.stringify(envelope)))).toEqual(envelope);
  });

  it('is strict: no name, no definition, no extra field; a revision is 1 or more, or null', () => {
    expect(deploymentItemSchema.safeParse({ ...item(), name: 'Made-up feed' }).success).toBe(false);
    expect(deploymentItemSchema.safeParse({ ...item(), definition: '<x/>' }).success).toBe(false);
    expect(deploymentItemSchema.safeParse(item({ revision: 0 })).success).toBe(false);
    expect(deploymentItemSchema.safeParse(item({ revision: -1 })).success).toBe(false);
    expect(deploymentItemSchema.safeParse(item({ revision: 1.5 })).success).toBe(false);
    expect(deploymentItemSchema.safeParse(item({ revision: null })).success).toBe(true);
    const base = { engine_id: 'eng-1', taken_at: 1, complete: true, items: [] };
    expect(deploymentsPayloadSchema.safeParse({ ...base, extra: 1 }).success).toBe(false);
    expect(deploymentsPayloadSchema.safeParse({ ...base, dropped: 0 }).success).toBe(false);
    expect(deploymentsPayloadSchema.safeParse(base).success).toBe(true);
  });

  it('holds at most 500 items; a longer list goes in several frames, only the last complete', () => {
    const many = Array.from({ length: 1201 }, (_unused, n) => item({ deployed_at: n }));
    expect(
      deploymentsPayloadSchema.safeParse({
        engine_id: 'eng-1',
        taken_at: 1,
        complete: true,
        items: many.slice(0, DEPLOYMENTS_MAX_ITEMS + 1),
      }).success,
    ).toBe(false);
    const frames = splitDeployments('eng-1', 9, many, true);
    expect(frames.map((frame) => frame.items.length)).toEqual([500, 500, 201]);
    expect(frames.map((frame) => frame.complete)).toEqual([false, false, true]);
    expect(new Set(frames.map((frame) => frame.taken_at))).toEqual(new Set([9]));
    expect(frames.flatMap((frame) => frame.items)).toEqual(many);
    for (const frame of frames)
      expect(deploymentsPayloadSchema.safeParse(frame).success).toBe(true);
    // Exactly 500 and exactly 1000: no empty trailing frame.
    expect(splitDeployments('eng-1', 9, many.slice(0, 500), true).map((f) => f.complete)).toEqual([
      true,
    ]);
    expect(splitDeployments('eng-1', 9, many.slice(0, 1000), true).map((f) => f.complete)).toEqual([
      false,
      true,
    ]);
    // No deployment at all is still a complete list: one empty frame.
    expect(splitDeployments('eng-1', 9, [], true)).toEqual([
      { engine_id: 'eng-1', taken_at: 9, complete: true, items: [] },
    ]);
    expect(splitDeployments('eng-1', 9, many.slice(0, 3), false)[0]?.complete).toBe(false);
  });
});
