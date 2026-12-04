import type { ComplianceProfile } from './model';
import { PROFILE_SCHEMA_V6 } from './model';

/**
 * Field-level approximation of BSI TR-03183-2 v2.1.0 (2025-08-20), mapped as
 * the TR's appendix 8.2 maps its fields onto SPDX 3.0.1 and CycloneDX 1.6,
 * expressed as profile data (schema v6). The TR accepts only SPDX >= 3.0.1
 * or CycloneDX >= 1.6, and only released versions (section 4); `requires`
 * turns that into a leading GATED check, so an older format or a
 * pre-release visibly fails the baseline instead of rendering an all-green
 * report that overstates conformance.
 *
 * Gated, because the TR states them without condition: the format, the SBOM
 * creator with contact, the timestamp, that the SBOM carries no
 * vulnerability information (3.1), per component the version and the
 * creator with contact (required of identified and referenced components
 * too, 3.2.4, 3.2.5), and on the primary component, which every SBOM level
 * describes in full (8.3): the dependencies, the completeness of their
 * enumeration, and the distribution licence. Those three are also meters
 * over all components, because the TR does not require them of identified
 * and referenced components and this engine cannot tell those classes
 * apart. Meters as well: the filename and the SHA-512 hash (3.2.1 and 3.2.2
 * exempt what an assembly cannot provide and logical components), the
 * executable, archive and structured properties, unique identifiers, the
 * source code URI and the URI of the deployable form (5.2.4, where they
 * exist), the security.txt (5.2.5, optional), and the SBOM-URI (5.2.3, if it
 * exists).
 */
export const BSI_TR_03183_PROFILE: ComplianceProfile = {
  schema: PROFILE_SCHEMA_V6,
  name: 'BSI TR-03183-2 field coverage (approximation)',
  specUrl: 'https://www.bsi.bund.de/dok/TR-03183',
  description:
    'Approximates BSI TR-03183-2 v2.1.0, mapped as its appendix 8.2 maps the fields onto SPDX 3.0.1+ and ' +
    'CycloneDX 1.6+. The TR accepts only those formats, in released versions; this profile enforces that ' +
    'baseline as a gated check, so an SPDX 2.x document, CycloneDX 1.5 or a pre-release version reports the ' +
    'format mismatch instead of looking conformant. Gated: SBOM creator with email or URL, timestamp, no ' +
    'vulnerability information in the SBOM (3.1), per component the version and the creator with email or URL ' +
    '(originatedBy or manufacturer, not the supplier), and on the primary component (what the document ' +
    'describes, 8.3) the dependencies, the completeness of their enumeration and the distribution licence (the ' +
    'concluded licence). Those three are meters over all components as well, because the TR does not require ' +
    'them of identified and referenced components (3.2.4, 3.2.5) and this profile cannot tell those apart. ' +
    'Meters: the filename, the SHA-512 hash of the deployable form (on the distribution artifact or reference, ' +
    'or on the component), the executable, archive and structured properties (both formats), unique ' +
    'identifiers, the source code URI, the URI of the deployable form, the security.txt, and the SBOM-URI. ' +
    'Not measured: the hash of the source code and the effective licence (both optional, 5.2.5; the licence ' +
    'preset measures the effective licence), and whether a numeric format version has been published. A ' +
    'CycloneDX component of type file is not counted as a component. Licence identifier validity (6.1) is the ' +
    'licence preset.',
  requires: { spec: ['spdx-3', 'cdx-1.6'] },
  checks: [
    {
      id: 'creators',
      type: 'document-field',
      field: 'creators',
      // The contact must sit on a human/organisational creator: a plain
      // "Tool: npm@10" must not satisfy this via its version's "@". The
      // parsers put the contact in parentheses after the name.
      pattern: '^(Person|Organization):.*(@|https?://)',
      label:
        'SBOM creator with email or URL (5.2.1, 8.1.8; SPDX 3 createdBy agent with an email or urlScheme ' +
        'externalIdentifier, CycloneDX metadata.manufacturer contact email or url)',
    },
    {
      id: 'created',
      type: 'document-field',
      field: 'created',
      label: 'Timestamp (5.2.1; SPDX 3 CreationInfo created, CycloneDX metadata.timestamp)',
    },
    {
      id: 'no-vulnerabilities',
      type: 'document-field',
      field: 'vulnerabilityData',
      absent: true,
      label:
        'No vulnerability information in the SBOM (3.1, 8.1.14; CycloneDX vulnerabilities[], SPDX 3 Security ' +
        'profile elements; advisory references do not count)',
    },
    {
      id: 'pkg-version',
      type: 'package-coverage',
      field: 'version',
      threshold: 100,
      label: 'Component version on every component (5.2.2)',
    },
    {
      id: 'pkg-creator',
      type: 'package-coverage',
      field: 'originator',
      threshold: 100,
      pattern: '(@|https?://)',
      label:
        'Component creator with email or URL on every component (5.2.2, 8.1.8; SPDX 3 originatedBy agent ' +
        'with an email or URL externalIdentifier, CycloneDX manufacturer contact email or url)',
    },
    {
      id: 'primary-dependencies',
      type: 'package-coverage',
      field: 'dependencies',
      subject: 'described',
      threshold: 100,
      label:
        'Dependencies of the primary component enumerated, an explicit "none" included (5.2.2, 8.3; SPDX 3 ' +
        'contains or dependsOn, CycloneDX an entry in dependencies[] or nested components)',
    },
    {
      id: 'primary-completeness',
      type: 'package-coverage',
      field: 'dependencyCompleteness',
      subject: 'described',
      threshold: 100,
      label:
        'Completeness of that enumeration indicated (5.2.2, 8.3; SPDX 3 completeness on every contains or ' +
        'dependsOn relationship, CycloneDX a composition naming the component, any aggregate but not_specified)',
    },
    {
      id: 'primary-license',
      type: 'package-coverage',
      field: 'licenseConcluded',
      subject: 'described',
      threshold: 100,
      label:
        'Distribution licence of the primary component (5.2.2, 8.3; SPDX 3 hasConcludedLicense, CycloneDX ' +
        'licence acknowledged as concluded; identifier validity per 6.1 is the licence preset)',
    },
    {
      id: 'pkg-dependencies',
      type: 'package-coverage',
      field: 'dependencies',
      label: 'Dependencies enumerated, all components (5.2.2; not required of identified and referenced components, 3.2.4, 3.2.5)',
    },
    {
      id: 'pkg-completeness',
      type: 'package-coverage',
      field: 'dependencyCompleteness',
      label: 'Completeness of the enumeration indicated, all components (5.2.2; not required of identified and referenced components)',
    },
    {
      id: 'pkg-license',
      type: 'package-coverage',
      field: 'licenseConcluded',
      label: 'Distribution licence, all components (5.2.2; not required of identified and referenced components)',
    },
    {
      id: 'pkg-filename',
      type: 'package-coverage',
      field: 'fileName',
      label:
        'Filename of the component (5.2.2, not required for logical components per 3.2.2; SPDX 3 ' +
        'hasDistributionArtifact file name, CycloneDX property bsi:component:filename)',
    },
    {
      id: 'pkg-checksum',
      type: 'package-coverage',
      field: 'deployableChecksum',
      algorithms: ['SHA512'],
      label:
        'SHA-512 hash of the deployable component (5.2.2, not required for logical components per 3.2.2; ' +
        'SPDX 3 distribution artifact, CycloneDX distribution reference, or the component itself)',
    },
    {
      id: 'pkg-executable',
      type: 'package-coverage',
      field: 'executableProperty',
      values: ['executable', 'non-executable'],
      label:
        'Executable property (5.2.2; CycloneDX property bsi:component:executable, SPDX 3 ' +
        'software_additionalPurpose on the distribution artifact)',
    },
    {
      id: 'pkg-archive',
      type: 'package-coverage',
      field: 'archiveProperty',
      values: ['archive', 'no archive'],
      label:
        'Archive property (5.2.2; CycloneDX property bsi:component:archive, SPDX 3 software_additionalPurpose ' +
        'on the distribution artifact)',
    },
    {
      id: 'pkg-structured',
      type: 'package-coverage',
      field: 'structuredProperty',
      values: ['structured', 'unstructured'],
      label:
        'Structured property (5.2.2; CycloneDX property bsi:component:structured, SPDX 3 ' +
        'software_additionalPurpose container or firmware on the distribution artifact)',
    },
    {
      id: 'pkg-unique-id',
      type: 'package-coverage',
      field: 'uniqueId',
      label:
        'Other unique identifiers where they exist (5.2.4; CPE, purl or SWID: SPDX 3 externalIdentifier, ' +
        'CycloneDX cpe, purl, swid tagId)',
    },
    {
      id: 'pkg-source-uri',
      type: 'package-coverage',
      field: 'sourceUri',
      label:
        'Source code URI where it exists (5.2.4; CycloneDX source-distribution reference, SPDX 3 sourceArtifact ' +
        'reference of the artifact that generates the component)',
    },
    {
      id: 'pkg-deployable-uri',
      type: 'package-coverage',
      field: 'deployableUri',
      label:
        'URI of the deployable form where it exists (5.2.4; CycloneDX distribution reference, SPDX 3 ' +
        'binaryArtifact reference of the distribution artifact)',
    },
    {
      id: 'pkg-security-txt',
      type: 'package-coverage',
      field: 'securityTxt',
      label: 'URL of the security.txt (5.2.5, optional; CycloneDX rfc-9116 reference, SPDX 3 securityOther reference)',
    },
    {
      id: 'sbom-uri',
      type: 'document-field',
      field: 'namespace',
      informational: true,
      label: 'SBOM-URI where it exists (5.2.3; SPDX document spdxId, CycloneDX serialNumber and version)',
    },
  ],
};
