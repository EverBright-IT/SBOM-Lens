/**
 * Product seam: every product-specific string, pref key, and asset choice
 * of SBOM Lens lives here; nothing else in the app hardcodes the product
 * name. OCM Lens is its own app (apps/ocm-lens) and shares only the core.
 */

export const IS_VSCODE = import.meta.env.MODE === 'vscode';

interface Branding {
  /** Full product name, e.g. "SBOM Lens". */
  name: string;
  /** Topbar rendering: plain prefix + accent-colored suffix. */
  namePrefix: string;
  nameAccent: string;
  /** One-liner for the help-dialog footer. */
  tagline: string;
  /** Empty-state paragraph under the product name. */
  emptyStateHint: string;
  /** Empty-state small print about supported inputs. */
  formatsNote: string;
  /** Heading over catalog sources when the catalog has no own title. */
  catalogHeading: string;
  /** Full-window drop-overlay label. */
  dropHint: string;
  /** Label above the URL input in the Open-from-URL dialog. */
  urlDialogLabel: string;
  changelogUrl: string;
  /** Pref/secret key namespace (`sbomlens.`, kept from the first release). */
  prefPrefix: string;
  /** Same-origin deployment-catalog filename. */
  catalogPath: string;
  /** Files loaded by the "Load example" button (relative to base). */
  exampleFiles: readonly string[];
}

const SBOM: Branding = {
  name: 'SBOM Lens',
  namePrefix: 'SBOM',
  nameAccent: 'Lens',
  tagline: 'a fast, minimal viewer for SPDX and CycloneDX SBOMs and CBOMs',
  emptyStateHint:
    'Drop SPDX or CycloneDX files, or whole folders, anywhere in this window: cascading ' +
    'documents link up automatically.',
  formatsNote: 'Supports SPDX 2.x (tag-value, JSON, YAML), SPDX 3.0.x and CycloneDX 1.x as JSON or XML.',
  catalogHeading: 'Preconfigured SBOMs',
  dropHint: 'Drop SBOMs or folders',
  urlDialogLabel: 'URL of an SBOM, a VEX document or a profile',
  changelogUrl: 'https://gitlab.com/everbrightit-group/sbom-lens/-/blob/main/CHANGELOG.md',
  prefPrefix: 'sbomlens.',
  catalogPath: 'sbomlens.catalog.json',
  exampleFiles: [
    'examples/acme-platform-1.0.spdx',
    'examples/acme-webstack-2.1.spdx.json',
    'examples/acme-runtime-image-3.0.spdx',
    'examples/acme-advisories.openvex.json',
    'examples/acme-advisories.csaf.json',
  ],
};

export const BRAND: Branding = SBOM;

/** Namespaced pref/secret key: pref('theme') → "sbomlens.theme". */
export function pref(name: string): string {
  return BRAND.prefPrefix + name;
}
