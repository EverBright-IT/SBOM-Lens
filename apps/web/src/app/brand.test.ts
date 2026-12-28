import { describe, expect, it } from 'vitest';
import { BRAND } from './brand';

describe('the SBOM Lens texts', () => {
  it('ask for SBOMs in every format SBOM Lens reads, not for SPDX alone', () => {
    expect(BRAND.emptyStateHint).toContain('CycloneDX');
    for (const text of [BRAND.emptyStateHint, BRAND.dropHint, BRAND.urlDialogLabel]) {
      expect(text).not.toMatch(/SPDX (files|document)/);
    }
  });
});
