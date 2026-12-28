import type { LicenseClass } from '../spec/license-classes';

/**
 * Compliance profiles: declarative, enterprise-authored minimum requirements
 * for SBOM documents — pure data, no code execution. The built-in NTIA
 * report is expressed in this same format (see ntia.ts), which keeps the
 * engine honest: one evaluator serves every profile.
 */

export const PROFILE_SCHEMA_V1 = 'sbomlens-profile/v1';
/**
 * v2 = v1 plus the `algorithms` modifier on checksum coverage. A separate
 * schema id on purpose: this validator silently ignores unknown keys, so an
 * older engine would evaluate an `algorithms` profile as a weaker
 * presence-check and report pass — the schema gate turns that into a clean
 * rejection instead.
 */
export const PROFILE_SCHEMA_V2 = 'sbomlens-profile/v2';
/**
 * v3 = v2 plus the profile-level `requires` precondition. Separate id for
 * the same fail-closed reason: an older engine would silently ignore
 * `requires` and evaluate a format-gated profile as if the format did not
 * matter — exactly the overstatement the field exists to prevent.
 */
export const PROFILE_SCHEMA_V3 = 'sbomlens-profile/v3';
/**
 * v4 = v3 plus the lifecycle and licensing fields the 2026 requirement
 * sources ask for (FDA 524B support level and end-of-support date, the
 * OpenChain Automotive file name and concluded licence, BSI TR-03183-2 §6.1
 * declared/original licences), the `informational` flag on boolean checks,
 * and the `licenseIds` / `allowDeprecated` modifiers on licence coverage.
 * New field tokens are already fail-closed through the whitelist; the id
 * exists for the two modifiers, which an older engine would silently drop.
 */
export const PROFILE_SCHEMA_V4 = 'sbomlens-profile/v4';
/**
 * v5 = v4 plus the `purposes` filter on package coverage, the `description`
 * package field, and the `crypto-coverage` check over CycloneDX
 * cryptographic assets (CBOM). The filter scopes a meter to packages of a
 * given purpose (the G7 SBOM-for-AI profile measures models and datasets,
 * not every library next to them). An older engine would drop the filter
 * and measure every package, which misstates a subset meter, hence the id;
 * the new check type is rejected outright by older engines.
 */
export const PROFILE_SCHEMA_V5 = 'sbomlens-profile/v5';
/**
 * v6 = v5 plus checks on the primary component (`subject: "described"` on
 * package coverage), the absence check on vulnerability data (`absent` on a
 * document field), and the fields BSI TR-03183-2 places per component:
 * dependency statement and completeness, the hash and URI of the
 * deployable form, the BSI properties, the source code URI and the
 * security.txt. An older engine would ignore `subject` and measure every
 * package, and would read an absence check as a presence check, hence the
 * id; this engine rejects both keys below v6.
 */
export const PROFILE_SCHEMA_V6 = 'sbomlens-profile/v6';
/**
 * v7 = v6 plus crypto meters that read what a CycloneDX 1.6 CBOM can say:
 * the `identifiedAs` scope (the class identified from a stated family, the
 * OID or the name, analysis/crypto-identity.ts), the `inCipherSuites` scope
 * (the algorithms a protocol's cipher suites use), and the crypto fields
 * identifiedFamily, occurrences and linked. An older engine would ignore a
 * scope and measure every asset, hence the id; this engine refuses the keys
 * below v7.
 */
export const PROFILE_SCHEMA_V7 = 'sbomlens-profile/v7';
/**
 * v8 = v7 plus `licensePolicy`: decisions per licence class and per licence
 * identifier that the licence review applies (analysis/license-review.ts).
 * A profile may carry checks, a policy, or both; with a policy its `checks`
 * may be absent or empty. An older engine would ignore the policy and reject
 * a profile without checks anyway, hence the id; this engine refuses
 * `licensePolicy` below v8.
 */
export const PROFILE_SCHEMA_V8 = 'sbomlens-profile/v8';

/**
 * v8: what a licence policy decides for a package. `review` is also what
 * everything the policy does not name gets: nothing is allowed by omission.
 */
export type LicensePolicyLevel = 'allow' | 'review' | 'deny';

export const LICENSE_POLICY_LEVELS: readonly LicensePolicyLevel[] = ['allow', 'review', 'deny'];

/** A decision with the reason its author gives, shown next to the packages it decides. */
export interface LicensePolicyEntry {
  level: LicensePolicyLevel;
  /** At most 200 characters. */
  note?: string;
}

/**
 * v8: a licence policy. Per identifier the most specific rule wins: the exact
 * identifier WITH its exception, the exact identifier, the longest prefix
 * ending in `*` (three characters at least before it), the class, and
 * otherwise `review`. Identifiers match case-insensitively with the or-later
 * `+` stripped; a rule for an identifier also holds with an exception, and an
 * exception the list does not know makes the term at least as strict as the
 * level of the class `unclear`. OR takes the best level of its operands, AND
 * the worst, whatever their classes. Decisions, not interpretation: the
 * policy says what its author wants looked at, not what a licence obliges.
 */
export interface LicensePolicy {
  /** A level per class; a class left out is `review`. */
  classes?: Partial<Record<LicenseClass, LicensePolicyLevel>>;
  /**
   * Keyed by an identifier (`MPL-2.0`), an identifier with its exception
   * (`GPL-2.0-only WITH Classpath-exception-2.0`) or a prefix (`LicenseRef-acme-*`).
   * At most 2,000 entries. Built without a prototype, so a key such as
   * `constructor` reads only what the policy states.
   */
  licenses?: Record<string, LicensePolicyLevel | LicensePolicyEntry>;
}

/** Profiles larger than this are never sniffed or imported. */
export const MAX_PROFILE_BYTES = 65536;

export type DocumentField =
  | 'name'
  | 'namespace'
  | 'created'
  | 'creators'
  | 'dataLicense'
  | 'comment'
  // v4
  | 'sbomType'
  | 'describes'
  | 'externalDocumentRefs'
  // v6, with `absent: true` only
  | 'vulnerabilityData';

export type PackageField =
  | 'version'
  | 'supplier'
  | 'purl'
  | 'uniqueId'
  | 'checksum'
  | 'license'
  | 'downloadLocation'
  | 'purpose'
  | 'copyright'
  | 'originator'
  // v4
  | 'fileName'
  | 'supportLevel'
  | 'validUntil'
  | 'licenseDeclared'
  | 'licenseConcluded'
  | 'properties'
  // v5
  | 'description'
  // v6
  | 'dependencies'
  | 'dependencyCompleteness'
  | 'deployableChecksum'
  | 'executableProperty'
  | 'archiveProperty'
  | 'structuredProperty'
  | 'sourceUri'
  | 'deployableUri'
  | 'securityTxt';

/** Fields that exist only from schema v4 on; the validator rejects them below it. */
export const V4_DOCUMENT_FIELDS: readonly DocumentField[] = ['sbomType', 'describes', 'externalDocumentRefs'];
export const V4_PACKAGE_FIELDS: readonly PackageField[] = [
  'fileName',
  'supportLevel',
  'validUntil',
  'licenseDeclared',
  'licenseConcluded',
  'properties',
];
/** Fields that exist only from schema v6 on. */
export const V6_DOCUMENT_FIELDS: readonly DocumentField[] = ['vulnerabilityData'];
export const V6_PACKAGE_FIELDS: readonly PackageField[] = [
  'dependencies',
  'dependencyCompleteness',
  'deployableChecksum',
  'executableProperty',
  'archiveProperty',
  'structuredProperty',
  'sourceUri',
  'deployableUri',
  'securityTxt',
];
/** Fields that exist only from schema v5 on. */
export const V5_PACKAGE_FIELDS: readonly PackageField[] = ['description'];

/** Package fields whose extracted value is a string (pattern/values apply). */
export const STRING_PACKAGE_FIELDS: readonly PackageField[] = [
  'version',
  'supplier',
  'purl',
  'license',
  'downloadLocation',
  'purpose',
  'copyright',
  'originator',
  'fileName',
  'supportLevel',
  'validUntil',
  'licenseDeclared',
  'licenseConcluded',
  'properties',
  'description',
  'dependencyCompleteness',
  'executableProperty',
  'archiveProperty',
  'structuredProperty',
  'sourceUri',
  'deployableUri',
  'securityTxt',
];

/** Licence fields that accept the v4 `licenseIds` / `allowDeprecated` modifiers. */
export const LICENSE_PACKAGE_FIELDS: readonly PackageField[] = ['license', 'licenseDeclared', 'licenseConcluded'];

/**
 * v5: what a `crypto-coverage` check reads off a cryptographic asset
 * (CycloneDX cryptoProperties). Boolean-valued fields answer "is it stated";
 * string-valued ones carry the value so `pattern` / `values` can narrow it.
 * `name` is the component name: the one place a 1.6 CBOM names its
 * algorithm (algorithmFamily arrived in 1.7), and the only way to name a
 * scheme the registry does not list (FrodoKEM, Classic McEliece).
 */
export type CryptoField =
  | 'name'
  | 'assetType'
  | 'primitive'
  | 'family'
  | 'parameterSet'
  | 'curve'
  | 'mode'
  | 'padding'
  | 'executionEnvironment'
  | 'securityLevel'
  | 'certificateSubject'
  | 'certificateIssuer'
  | 'certificateValidity'
  | 'certificateState'
  | 'certificateSignature'
  | 'materialState'
  | 'materialExpiration'
  | 'materialSecuredBy'
  | 'protocolVersion'
  | 'cipherSuites'
  | 'related'
  | 'oid'
  // v7
  | 'identifiedFamily'
  | 'occurrences'
  | 'linked';

/** Crypto fields that exist only from schema v7 on. */
export const V7_CRYPTO_FIELDS: readonly CryptoField[] = ['identifiedFamily', 'occurrences', 'linked'];

export const CRYPTO_FIELDS: readonly CryptoField[] = [
  'name',
  'assetType',
  'primitive',
  'family',
  'parameterSet',
  'curve',
  'mode',
  'padding',
  'executionEnvironment',
  'securityLevel',
  'certificateSubject',
  'certificateIssuer',
  'certificateValidity',
  'certificateState',
  'certificateSignature',
  'materialState',
  'materialExpiration',
  'materialSecuredBy',
  'protocolVersion',
  'cipherSuites',
  'related',
  'oid',
  ...V7_CRYPTO_FIELDS,
];

/** Crypto fields whose extracted value is a string (pattern/values apply). */
export const STRING_CRYPTO_FIELDS: readonly CryptoField[] = [
  'identifiedFamily',
  'name',
  'assetType',
  'primitive',
  'family',
  'parameterSet',
  'curve',
  'mode',
  'padding',
  'executionEnvironment',
  'certificateSubject',
  'certificateIssuer',
  'certificateState',
  'materialState',
  'materialSecuredBy',
  'protocolVersion',
  'oid',
];

interface CheckBase {
  /** Stable id for reports; defaults to `${type}-${index}`. Unique when present. */
  id?: string;
  /** Display label; a default is derived from type + field. */
  label?: string;
}

/**
 * v4: a boolean check that reports pass/fail but never gates. Guidance
 * documents describe facts worth showing without turning them into a
 * verdict; before v4 every boolean check gated by construction.
 */
interface Informational {
  informational?: boolean;
}

export type ProfileCheck =
  | (CheckBase &
      Informational & {
        type: 'document-field';
        field: DocumentField;
        /** Regex the value must match (RegExp.test — anchor with ^…$ for full match). */
        pattern?: string;
        /** Exact-match allow-list; combined with pattern via AND. */
        values?: string[];
        /**
         * v6, with `field: 'vulnerabilityData'` only: the check passes when
         * the document carries none (TR-03183-2 3.1). Vulnerability data the
         * parser could not read, or a document type it has no reader for,
         * fails as not evaluated: absence is never assumed.
         */
        absent?: true;
      })
  | (CheckBase & Informational & { type: 'relationships'; minCount?: number })
  | (CheckBase & Informational & { type: 'created-recency'; maxAgeDays: number })
  | (CheckBase & {
      type: 'package-coverage';
      field: PackageField;
      /** 0..100. Absent = informational meter, never gates. */
      threshold?: number;
      pattern?: string;
      values?: string[];
      /**
       * v2, `field: 'checksum'` only: a package satisfies the check only
       * with a checksum whose algorithm is in this list (case/dash
       * insensitive, e.g. "SHA512" or "SHA-512").
       */
      algorithms?: string[];
      /**
       * v4, licence fields only: every licence identifier in the expression
       * must be on the SPDX License List ('known'), or on the list OR a
       * `LicenseRef-` ('known-or-ref'). Identifier validity, nothing more:
       * the list carries ids and their deprecation flag, no texts, no
       * obligations, no judgement.
       */
      licenseIds?: 'known' | 'known-or-ref';
      /** v4, with `licenseIds`: whether deprecated identifiers still satisfy the check (default true). */
      allowDeprecated?: boolean;
      /**
       * v5: measure only packages whose purpose is one of these, compared
       * case-insensitively against the model's purpose (MODEL, DATA,
       * LIBRARY, ...). The meter's total is the number of packages in
       * scope; with none in scope it reads 0/0 and passes.
       */
      purposes?: string[];
      /**
       * v6: measure only the primary component, the packages the document
       * describes. A described id that is no element counts as a primary
       * that states nothing; described files are left out and named. With
       * no primary declared the coverage is 0/0, and a gate fails instead
       * of passing by construction. Not combined with `purposes`.
       */
      subject?: 'described';
    })
  | (CheckBase & {
      /**
       * v5: the share of cryptographic assets (CycloneDX cryptoProperties)
       * that state a field, optionally narrowed by `pattern` / `values` on
       * string fields. The scope is every element carrying crypto data,
       * filtered by asset type, primitive and algorithm family (all
       * case-insensitive). 0 in scope reads 0/0 and passes. Measures what
       * a BOM states; nothing here rates an algorithm.
       */
      type: 'crypto-coverage';
      field: CryptoField;
      /** algorithm, certificate, protocol, related-crypto-material */
      assetTypes?: string[];
      /** Algorithm primitives (hash, signature, kem, block-cipher, ...). */
      primitives?: string[];
      /** Registry family names (AES, ML-KEM, RSASSA-PSS, ...), matched case-insensitively against what the BOM states. */
      families?: string[];
      /**
       * v7: classes as analysis/crypto-identity.ts identifies them: a
       * stated algorithmFamily, or the class read from the OID and the name
       * of a 1.6 asset (a registry family, or RSA / EC for the key types).
       * Case-insensitive; an asset that is not identified is never in scope.
       */
      identifiedAs?: string[];
      /** v7: only algorithm assets that a protocol's cipher suite lists by bom-ref. */
      inCipherSuites?: true;
      /** 0..100. Absent = informational meter, never gates. */
      threshold?: number;
      pattern?: string;
      values?: string[];
    });

/**
 * Hard preconditions of the requirement source itself, evaluated as a
 * leading GATED check. A compliance text that only accepts a format is not
 * approximated by field checks alone: without this, an SPDX 2.x document
 * with complete fields would render an all-green report and quietly
 * overstate conformance.
 */
/** A format baseline a requirement source accepts. */
export type ProfileSpecBaseline = 'spdx-3' | 'cdx-1.6';

export interface ProfileRequires {
  /**
   * The document model(s) this profile's requirement source is defined
   * against; a list means any of them satisfies the baseline. Values are a
   * strict whitelist on purpose: an older engine rejects unknown tokens
   * outright (fail-closed) instead of silently under-checking.
   */
  spec: ProfileSpecBaseline | ProfileSpecBaseline[];
}

export interface ComplianceProfile {
  schema:
    | typeof PROFILE_SCHEMA_V1
    | typeof PROFILE_SCHEMA_V2
    | typeof PROFILE_SCHEMA_V3
    | typeof PROFILE_SCHEMA_V4
    | typeof PROFILE_SCHEMA_V5
    | typeof PROFILE_SCHEMA_V6
    | typeof PROFILE_SCHEMA_V7
    | typeof PROFILE_SCHEMA_V8;
  name: string;
  description?: string;
  /**
   * The requirement source itself. A profile that approximates a published
   * standard must let the reader check the mapping against that standard,
   * the same way field tooltips link the SPDX spec. Display only: no schema
   * bump, because an engine that ignores it loses a link, never a check.
   */
  specUrl?: string;
  requires?: ProfileRequires;
  /** Empty only in a v8 profile that carries a licence policy instead. */
  checks: ProfileCheck[];
  /** v8: the decisions the licence review applies. */
  licensePolicy?: LicensePolicy;
}
