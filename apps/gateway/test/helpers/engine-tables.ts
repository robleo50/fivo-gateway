/** The tables of an engine that Fivo reads, made up for a test: the engine's own keys and indexes. */
import { databaseProfileSchema, engineConfigSchema } from '@fivo/protocol';
import type { DatabaseProfile, EngineConfig } from '@fivo/protocol';

export const channelUuid = (n: number): string =>
  `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;

export const CHANNELS_DDL =
  'CREATE TABLE d_channels (local_channel_id bigint PRIMARY KEY, channel_id varchar(36) NOT NULL);';

export const channelTables = (n: number): string => `
CREATE TABLE d_m${n} (id bigint PRIMARY KEY, server_id varchar(36) NOT NULL DEFAULT 'srv',
  received_date timestamptz, processed boolean NOT NULL DEFAULT false);
CREATE TABLE d_mm${n} (id integer NOT NULL, message_id bigint NOT NULL REFERENCES d_m${n} (id) ON DELETE CASCADE,
  server_id varchar(36) NOT NULL DEFAULT 'srv', received_date timestamptz, status char(1) NOT NULL,
  connector_name text, PRIMARY KEY (message_id, id));
CREATE INDEX d_mm${n}_index1 ON d_mm${n} (id, status, server_id);
CREATE TABLE d_ms${n} (metadata_id integer, received bigint NOT NULL DEFAULT 0,
  received_lifetime bigint NOT NULL DEFAULT 0, filtered bigint NOT NULL DEFAULT 0,
  filtered_lifetime bigint NOT NULL DEFAULT 0, sent bigint NOT NULL DEFAULT 0,
  sent_lifetime bigint NOT NULL DEFAULT 0, error bigint NOT NULL DEFAULT 0,
  error_lifetime bigint NOT NULL DEFAULT 0);
INSERT INTO d_channels (local_channel_id, channel_id) VALUES (${n}, '${channelUuid(n)}');
INSERT INTO d_ms${n} (metadata_id) VALUES (NULL), (0), (1);`;

export const profileAt = (
  at: { host: string; port: number; database: string },
  over: Record<string, unknown> = {},
): DatabaseProfile =>
  databaseProfileSchema.parse({
    kind: 'engine',
    system: 'postgres',
    ...at,
    tls: { mode: 'loopback_clear' },
    credentials: { enc: 'AA', ct: 'AA' },
    ...over,
  });

export const engineWith = (engineId: string, database: DatabaseProfile): EngineConfig =>
  engineConfigSchema.parse({
    engine_id: engineId,
    base_url: 'https://engine.example.test:8443',
    fingerprint: Array.from({ length: 32 }, () => 'AB').join(':'),
    server_id: 'made-up-server',
    agent_control_level: 'operate',
    database,
  });
