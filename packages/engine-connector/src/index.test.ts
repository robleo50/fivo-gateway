import { describe, expect, it } from 'vitest';
import { PACKAGE_NAME } from './index';

describe('@fivo/engine-connector', () => {
  it('loads', () => {
    expect(PACKAGE_NAME).toBe('@fivo/engine-connector');
  });
});
