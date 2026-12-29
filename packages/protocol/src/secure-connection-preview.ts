/**
 * M35 F2a (openspec/changes/topology-secure-connection, task 4.1): the answer of
 * POST /orgs/:orgId/fix-jobs/secure-connection/preview. The route parses its answer with this
 * schema, the panel of the Topology map takes its type from here, and the panel's browser
 * test parses what its stand-in api answers with it: a field nobody sends fails there.
 *
 * Ids, names a reader may read, aliases, fingerprints, fixed words and digests: no field for
 * a definition, a key or a certificate body.
 */
import { z } from 'zod';
import { CertAssignPreviewSchema } from './certificate-assign-person';
import { FIX_STEP_TOOLS, FixStepLaterSchema, SecureConnectionMapFactsSchema } from './fix-jobs';

const Uuid = z.string().uuid();
const Digest = z.string().regex(/^[0-9a-f]{64}$/);

export const SecureConnectionPreviewSchema = z.strictObject({
  receiver: CertAssignPreviewSchema,
  sender: CertAssignPreviewSchema,
  /** The public part of the certificate is brought to the sender's engine first. */
  needsImport: z.boolean(),
  trustedAlias: z.string().min(1).max(255),
  /** The sender's queue is off: its channel is paused meanwhile, when it runs. */
  pausesSender: z.boolean(),
  pausedChannelRowId: Uuid.nullable(),
  /** A customer engine is among the two: the written approval's reference is needed. */
  approvalNeeded: z.boolean(),
  steps: z
    .array(
      z.strictObject({
        number: z.number().int().min(1).max(200),
        kind: z.string().regex(/^[a-z][a-z0-9_]{0,63}$/),
        engineId: Uuid,
        channelRowId: Uuid.nullable(),
        tool: z.enum(FIX_STEP_TOOLS).nullable(),
      }),
    )
    .min(1)
    .max(200),
  /** What the Topology map says about the two ends. */
  map: SecureConnectionMapFactsSchema,
  /** What is not known at the confirmation, and from which step it comes. */
  later: z.array(FixStepLaterSchema).max(200),
  shownDigest: Digest,
  /** What the person confirms. */
  confirmDigest: Digest,
});
export type SecureConnectionPreviewAnswer = z.infer<typeof SecureConnectionPreviewSchema>;
