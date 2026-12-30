/**
 * The real process of the second look with the pins of the made-up model instead of the real
 * ones. The test bundles this file the way the gateway is bundled. The gateway itself has no way
 * to be given other pins.
 */
import { runProcess } from '../../src/second-look/process';
import type { PinnedFile } from '../../src/second-look/files';

declare const TEST_PINS: PinnedFile[];

void runProcess(process.argv[3], TEST_PINS).then((code) => process.exit(code));
