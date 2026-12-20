import { describe, expect, it } from 'vitest';
import { bundleFromDescriptor, bundleFromDescriptors, readOcmBundle } from './bundle';
import { ctfOf, sortedCd } from './test-ctf';

/**
 * Descriptors whose `meta:` comes after the 64 KiB detect() reads first,
 * as the legacy ocm CLI and Gardener's release tooling write them. Before
 * the fix, gardener/gardener v1.156.0 opened without its root, so none of
 * its 23 references had anything to hang from.
 */
describe('OCM Lens: a sorted descriptor larger than 64 KiB', () => {
  const root = sortedCd('acme.org/root', '1.0.0', [['acme.org/dep', '2.0.0']], { resources: 300 });
  const dep = sortedCd('acme.org/dep', '2.0.0', []);

  it('opens as a file', async () => {
    expect(root.indexOf('\nmeta:')).toBeGreaterThan(64 * 1024);
    const result = await bundleFromDescriptor('component-descriptor.yaml', root);
    expect(result.diagnostics.filter((d) => d.severity === 'error')).toEqual([]);
    const bundle = result.bundle!;
    expect(bundle.layout).toBe('descriptor');
    expect(bundle.componentVersions.map((cv) => cv.id)).toEqual(['acme.org/root@1.0.0']);
    expect(bundle.componentVersions[0]!.resources).toHaveLength(300);
    expect(bundle.completeness.unresolvedRefs).toBe(1);
  });

  it('stays the root of a folder of descriptors, its reference attached', async () => {
    const result = await bundleFromDescriptors('2 component descriptors', [
      { fileName: 'root/component-descriptor.yaml', text: root },
      { fileName: 'dep/component-descriptor.yaml', text: dep },
    ]);
    expect(result.diagnostics.filter((d) => d.code === 'OCM_NOT_A_DESCRIPTOR')).toEqual([]);
    const bundle = result.bundle!;
    expect(bundle.roots).toEqual(['acme.org/root@1.0.0']);
    const cv = bundle.componentVersions.find((c) => c.name === 'acme.org/root')!;
    expect(cv.references[0]!.target).toBe('acme.org/dep@2.0.0');
    expect(bundle.completeness.unresolvedRefs).toBe(0);
  });

  it('is read from a CTF instead of being skipped', async () => {
    const result = await readOcmBundle('delivery.ctf.tar', ctfOf([root, dep]));
    expect(result.diagnostics.filter((d) => d.code === 'CTF_ARTIFACT_UNREADABLE')).toEqual([]);
    const bundle = result.bundle!;
    expect(bundle.componentVersions.map((cv) => cv.id).sort()).toEqual([
      'acme.org/dep@2.0.0',
      'acme.org/root@1.0.0',
    ]);
    expect(bundle.roots).toEqual(['acme.org/root@1.0.0']);
    expect(bundle.completeness.unresolvedRefs).toBe(0);
  });
});
