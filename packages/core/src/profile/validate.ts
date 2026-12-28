import { parsePolicyKey } from '../analysis/license-expression';
import type { LicenseClass } from '../spec/license-classes';
import { LICENSE_CLASSES } from '../spec/license-classes';
import { asArray, asString, isRecord } from '../util/narrow';
import { compilePattern } from './pattern-matcher';
import type {
  ComplianceProfile,
  CryptoField,
  DocumentField,
  LicensePolicy,
  LicensePolicyEntry,
  LicensePolicyLevel,
  PackageField,
  ProfileCheck,
  ProfileSpecBaseline,
} from './model';
import {
  CRYPTO_FIELDS,
  LICENSE_POLICY_LEVELS,
  LICENSE_PACKAGE_FIELDS,
  MAX_PROFILE_BYTES,
  PROFILE_SCHEMA_V1,
  PROFILE_SCHEMA_V2,
  PROFILE_SCHEMA_V3,
  PROFILE_SCHEMA_V4,
  PROFILE_SCHEMA_V5,
  PROFILE_SCHEMA_V6,
  PROFILE_SCHEMA_V7,
  PROFILE_SCHEMA_V8,
  STRING_CRYPTO_FIELDS,
  STRING_PACKAGE_FIELDS,
  V4_DOCUMENT_FIELDS,
  V4_PACKAGE_FIELDS,
  V5_PACKAGE_FIELDS,
  V6_DOCUMENT_FIELDS,
  V6_PACKAGE_FIELDS,
  V7_CRYPTO_FIELDS,
} from './model';

/**
 * Fail-closed validation — deliberately NOT the catalog's silent tolerance.
 * A profile is compliance policy: silently dropping an unparseable check
 * would silently weaken a gate, and an old app must never half-evaluate a
 * newer profile and report "pass". Errors are collected, not thrown.
 */

const MAX_CHECKS = 200;
const MAX_NAME = 120;
const MAX_PATTERN = 500;
const MAX_VALUES = 100;
const MAX_VALUE_LENGTH = 200;
const MAX_ID = 64;
const MAX_AGE_DAYS = 36500;

/** Modifiers that belong to one coverage type; on the other one they are a mistake, never silently dropped. */
const CRYPTO_ONLY_KEYS = ['assetTypes', 'primitives', 'families', 'identifiedAs', 'inCipherSuites'] as const;
const PACKAGE_ONLY_KEYS = ['purposes', 'licenseIds', 'allowDeprecated', 'algorithms', 'subject'] as const;

const DOCUMENT_FIELDS: readonly DocumentField[] = [
  'name',
  'namespace',
  'created',
  'creators',
  'dataLicense',
  'comment',
  ...V4_DOCUMENT_FIELDS,
  ...V6_DOCUMENT_FIELDS,
];
const PACKAGE_FIELDS: readonly PackageField[] = [
  'version',
  'supplier',
  'purl',
  'uniqueId',
  'checksum',
  'license',
  'downloadLocation',
  'purpose',
  'copyright',
  'originator',
  ...V4_PACKAGE_FIELDS,
  ...V5_PACKAGE_FIELDS,
  ...V6_PACKAGE_FIELDS,
];

/** Schema generations, ordered; a feature introduced at level n needs schema >= n. */
const SCHEMA_LEVEL: Record<string, number> = {
  [PROFILE_SCHEMA_V1]: 1,
  [PROFILE_SCHEMA_V2]: 2,
  [PROFILE_SCHEMA_V3]: 3,
  [PROFILE_SCHEMA_V4]: 4,
  [PROFILE_SCHEMA_V5]: 5,
  [PROFILE_SCHEMA_V6]: 6,
  [PROFILE_SCHEMA_V7]: 7,
  [PROFILE_SCHEMA_V8]: 8,
};
const KNOWN_SCHEMAS: readonly ComplianceProfile['schema'][] = [
  PROFILE_SCHEMA_V1,
  PROFILE_SCHEMA_V2,
  PROFILE_SCHEMA_V3,
  PROFILE_SCHEMA_V4,
  PROFILE_SCHEMA_V5,
  PROFILE_SCHEMA_V6,
  PROFILE_SCHEMA_V7,
  PROFILE_SCHEMA_V8,
];
const isKnownSchema = (value: unknown): value is ComplianceProfile['schema'] =>
  typeof value === 'string' && (KNOWN_SCHEMAS as readonly string[]).includes(value);

export type ProfileValidation =
  | { ok: true; profile: ComplianceProfile }
  | { ok: false; errors: string[] };

export function validateProfile(raw: unknown): ProfileValidation {
  const errors: string[] = [];
  if (!isRecord(raw)) return { ok: false, errors: ['profile must be a JSON object'] };

  const schema = raw.schema;
  const level = typeof schema === 'string' ? SCHEMA_LEVEL[schema] : undefined;
  if (level === undefined || !isKnownSchema(schema)) {
    const known = `${KNOWN_SCHEMAS.slice(0, -1).join(', ')}, and ${KNOWN_SCHEMAS[KNOWN_SCHEMAS.length - 1]}`;
    return {
      ok: false,
      errors: [
        typeof schema === 'string' && schema.startsWith('sbomlens-profile/')
          ? `unsupported profile schema "${schema}": this build understands ${known}`
          : `missing or invalid "schema": expected one of ${known}`,
      ],
    };
  }

  // `requires` gates the whole profile, so it validates fail-closed: only
  // the shapes this engine can enforce are accepted, and only from v3 on (an
  // older engine would ignore the field and silently under-check).
  let requires: ComplianceProfile['requires'];
  if (raw.requires !== undefined) {
    if (level < 3) {
      errors.push(`"requires" needs schema "${PROFILE_SCHEMA_V3}" or later`);
    } else if (!isRecord(raw.requires)) {
      errors.push('"requires" must be an object');
    } else {
      const keys = Object.keys(raw.requires);
      const value: unknown = raw.requires.spec;
      const tokens = Array.isArray(value) ? value : [value];
      const isBaseline = (t: unknown): t is ProfileSpecBaseline => t === 'spdx-3' || t === 'cdx-1.6';
      const valid =
        keys.length === 1 &&
        keys[0] === 'spec' &&
        tokens.length > 0 &&
        tokens.every(isBaseline) &&
        new Set(tokens).size === tokens.length;
      if (!valid) {
        errors.push('"requires" supports exactly { "spec": "spdx-3" | "cdx-1.6" | [<those>] }');
      } else {
        requires = { spec: Array.isArray(value) ? (value as ProfileSpecBaseline[]) : (value as ProfileSpecBaseline) };
      }
    }
  }

  const name = asString(raw.name)?.trim();
  if (!name) errors.push('missing "name"');
  else if (name.length > MAX_NAME) errors.push(`"name" exceeds ${MAX_NAME} characters`);

  // v8: a licence policy may stand in for the checks. Below v8 the key is
  // refused, and the checks stay required.
  let licensePolicy: LicensePolicy | undefined;
  if (Object.hasOwn(raw, 'licencePolicy')) errors.push('"licencePolicy" is no key of a profile: the policy is spelled "licensePolicy"');
  if (raw.licensePolicy !== undefined) {
    if (level < 8) errors.push(`"licensePolicy" requires schema "${PROFILE_SCHEMA_V8}"`);
    else licensePolicy = validateLicensePolicy(raw.licensePolicy, errors);
  }
  const policyStated = raw.licensePolicy !== undefined && level >= 8;

  if (raw.checks !== undefined && !Array.isArray(raw.checks)) errors.push('"checks" must be an array');
  const checksRaw = asArray(raw.checks);
  if (checksRaw.length === 0 && !policyStated && (raw.checks === undefined || Array.isArray(raw.checks))) {
    errors.push('"checks" must be a non-empty array');
  }
  if (checksRaw.length > MAX_CHECKS) errors.push(`more than ${MAX_CHECKS} checks`);

  const checks: ProfileCheck[] = [];
  const seenIds = new Set<string>();
  checksRaw.slice(0, MAX_CHECKS).forEach((entry, index) => {
    const check = validateCheck(entry, index, errors, seenIds, level);
    if (check) checks.push(check);
  });

  if (errors.length > 0) return { ok: false, errors };
  return {
    ok: true,
    profile: {
      schema,
      name: name!,
      description: asString(raw.description),
      specUrl: asString(raw.specUrl),
      ...(requires ? { requires } : {}),
      checks,
      ...(licensePolicy ? { licensePolicy } : {}),
    },
  };
}

const MAX_POLICY_ENTRIES = 2000;
const MAX_POLICY_NOTE = 200;
/** Characters of a rule's key. The longest identifier of the SPDX list with its longest exception has 80; a reference with a document prefix stays far below this. */
const MAX_POLICY_KEY = 200;
/** Entry errors listed one by one; the rest are counted in one line. */
const MAX_POLICY_ENTRY_ERRORS = 20;
const POLICY_KEYS = new Set(['classes', 'licenses']);
const ENTRY_KEYS = new Set(['level', 'note']);

const isLevel = (value: unknown): value is LicensePolicyLevel =>
  typeof value === 'string' && (LICENSE_POLICY_LEVELS as readonly string[]).includes(value);

/** A key or value from the profile, short enough for a message. */
function shown(text: string): string {
  return text.length > 80 ? `${text.slice(0, 80)}...` : text;
}

/**
 * v8 `licensePolicy`, fail-closed: an unknown key, class or level rejects
 * the profile, since a decision dropped silently would leave packages
 * unreviewed. Object keys are read with Object.keys (own keys only), and
 * the result is built without a prototype.
 */
function validateLicensePolicy(raw: unknown, errors: string[]): LicensePolicy | undefined {
  if (!isRecord(raw)) {
    errors.push('"licensePolicy" must be an object');
    return undefined;
  }
  for (const key of Object.keys(raw)) {
    if (!POLICY_KEYS.has(key)) errors.push(`"licensePolicy": unknown key "${shown(key)}"`);
  }
  const policy: LicensePolicy = {};

  if (raw.classes !== undefined) {
    if (!isRecord(raw.classes)) errors.push('"licensePolicy.classes" must be an object');
    else {
      const classes: Partial<Record<LicenseClass, LicensePolicyLevel>> = Object.create(null) as Partial<Record<LicenseClass, LicensePolicyLevel>>;
      for (const [cls, value] of Object.entries(raw.classes)) {
        if (!(LICENSE_CLASSES as readonly string[]).includes(cls)) {
          errors.push(`"licensePolicy.classes": unknown class "${shown(cls)}" (the classes are ${LICENSE_CLASSES.join(', ')})`);
        } else if (!isLevel(value)) {
          errors.push(`"licensePolicy.classes.${cls}" must be "allow", "review" or "deny"`);
        } else {
          classes[cls as LicenseClass] = value;
        }
      }
      policy.classes = classes;
    }
  }

  if (raw.licenses !== undefined) {
    if (!isRecord(raw.licenses)) errors.push('"licensePolicy.licenses" must be an object');
    else {
      const keys = Object.keys(raw.licenses);
      if (keys.length > MAX_POLICY_ENTRIES) {
        errors.push(`"licensePolicy.licenses" holds more than ${MAX_POLICY_ENTRIES} entries`);
      } else {
        const licenses = Object.create(null) as Record<string, LicensePolicyLevel | LicensePolicyEntry>;
        const seen = new Map<string, string>();
        let invalid = 0;
        const fail = (message: string) => {
          invalid++;
          if (invalid <= MAX_POLICY_ENTRY_ERRORS) errors.push(message);
        };
        for (const key of keys) {
          const value = raw.licenses[key];
          // The rule that decided is named next to every package it decides,
          // so its key is bounded, and kept without surplus blanks.
          if (key.length > MAX_POLICY_KEY) {
            fail(`"licensePolicy.licenses": "${shown(key)}" exceeds ${MAX_POLICY_KEY} characters`);
            continue;
          }
          const parsed = parsePolicyKey(key);
          if (!parsed) {
            fail(
              `"licensePolicy.licenses": "${shown(key)}" is not an identifier, an identifier WITH an exception, or a prefix ending in "*" after at least three characters`,
            );
            continue;
          }
          const id = `${parsed.kind}:${parsed.norm}`;
          const earlier = seen.get(id);
          if (earlier !== undefined) {
            fail(`"licensePolicy.licenses": "${shown(key)}" names the same as "${shown(earlier)}"`);
            continue;
          }
          seen.set(id, key);
          const entry = validatePolicyEntry(value, key);
          if (typeof entry === 'string' && !isLevel(entry)) fail(entry);
          else licenses[key.trim().replace(/\s+/g, ' ')] = entry as LicensePolicyLevel | LicensePolicyEntry;
        }
        if (invalid > MAX_POLICY_ENTRY_ERRORS) {
          errors.push(`"licensePolicy.licenses": ${invalid - MAX_POLICY_ENTRY_ERRORS} more entries are invalid`);
        }
        policy.licenses = licenses;
      }
    }
  }
  return policy;
}

/** A level, or `{ level, note? }`; otherwise the error message (never a level, so the caller can tell). */
function validatePolicyEntry(value: unknown, key: string): LicensePolicyLevel | LicensePolicyEntry | string {
  const at = `"licensePolicy.licenses.${shown(key)}"`;
  if (isLevel(value)) return value;
  const wrong = `${at} must be "allow", "review" or "deny", or an object with "level" and "note"`;
  if (!isRecord(value) || !isLevel(value.level)) return wrong;
  for (const field of Object.keys(value)) {
    if (!ENTRY_KEYS.has(field)) return `"licensePolicy.licenses.${shown(key)}": unknown key "${shown(field)}"`;
  }
  if (value.note === undefined) return { level: value.level };
  if (typeof value.note !== 'string' || value.note.trim() === '' || value.note.length > MAX_POLICY_NOTE) {
    return `"licensePolicy.licenses.${shown(key)}": "note" must be a non-empty string of at most ${MAX_POLICY_NOTE} characters`;
  }
  return { level: value.level, note: value.note };
}

function validateCheck(
  entry: unknown,
  index: number,
  errors: string[],
  seenIds: Set<string>,
  level: number,
): ProfileCheck | null {
  const at = `checks[${index}]`;
  if (!isRecord(entry)) {
    errors.push(`${at}: must be an object`);
    return null;
  }

  const id = asString(entry.id);
  if (id !== undefined) {
    if (id.length > MAX_ID) errors.push(`${at}: "id" exceeds ${MAX_ID} characters`);
    else if (seenIds.has(id)) errors.push(`${at}: duplicate id "${id}"`);
    else seenIds.add(id);
  }
  const label = asString(entry.label);
  const base = { ...(id !== undefined && { id }), ...(label !== undefined && { label }) };

  const pattern = validatePattern(entry.pattern, at, errors);
  const values = validateValues(entry.values, at, errors);
  const informational = validateInformational(entry.informational, entry.type, at, errors, level);
  // v6 keys are refused where they do not apply: an unknown key is otherwise
  // ignored, and a check would silently measure something else.
  if (entry.absent !== undefined && entry.type !== 'document-field') {
    errors.push(`${at}: "absent" only applies to the document field "vulnerabilityData"`);
    return null;
  }
  if (entry.subject !== undefined && entry.type !== 'package-coverage' && entry.type !== 'crypto-coverage') {
    errors.push(`${at}: "subject" only applies to "package-coverage"`);
    return null;
  }

  switch (entry.type) {
    case 'document-field': {
      const field = entry.field as DocumentField;
      if (!DOCUMENT_FIELDS.includes(field)) {
        errors.push(`${at}: unknown document field "${String(entry.field)}"`);
        return null;
      }
      if (level < 4 && V4_DOCUMENT_FIELDS.includes(field)) {
        errors.push(`${at}: document field "${field}" requires schema "${PROFILE_SCHEMA_V4}"`);
        return null;
      }
      if (level < 6 && V6_DOCUMENT_FIELDS.includes(field)) {
        errors.push(`${at}: document field "${field}" requires schema "${PROFILE_SCHEMA_V6}"`);
        return null;
      }
      // v6: vulnerabilityData is checked for absence, and absence only on it.
      if (entry.absent !== undefined || field === 'vulnerabilityData') {
        if (level < 6) {
          errors.push(`${at}: "absent" requires schema "${PROFILE_SCHEMA_V6}"`);
          return null;
        }
        if (field !== 'vulnerabilityData') {
          errors.push(`${at}: "absent" applies only to the field "vulnerabilityData"`);
          return null;
        }
        if (entry.absent !== true) {
          errors.push(`${at}: the field "vulnerabilityData" is checked with "absent": true only`);
          return null;
        }
        if (pattern || values) {
          errors.push(`${at}: pattern/values do not apply next to "absent"`);
          return null;
        }
      }
      return {
        ...base,
        type: 'document-field',
        field,
        ...(pattern && { pattern }),
        ...(values && { values }),
        ...(informational && { informational }),
        ...(entry.absent === true && { absent: true as const }),
      };
    }
    case 'relationships': {
      let minCount: number | undefined;
      if (entry.minCount !== undefined) {
        if (!Number.isInteger(entry.minCount) || (entry.minCount as number) < 1) {
          errors.push(`${at}: "minCount" must be a positive integer`);
          return null;
        }
        minCount = entry.minCount as number;
      }
      if (pattern || values) errors.push(`${at}: pattern/values do not apply to "relationships"`);
      return {
        ...base,
        type: 'relationships',
        ...(minCount !== undefined && { minCount }),
        ...(informational && { informational }),
      };
    }
    case 'created-recency': {
      const days = entry.maxAgeDays;
      if (typeof days !== 'number' || !Number.isFinite(days) || days <= 0 || days > MAX_AGE_DAYS) {
        errors.push(`${at}: "maxAgeDays" must be a number in (0, ${MAX_AGE_DAYS}]`);
        return null;
      }
      if (pattern || values) errors.push(`${at}: pattern/values do not apply to "created-recency"`);
      return { ...base, type: 'created-recency', maxAgeDays: days, ...(informational && { informational }) };
    }
    case 'package-coverage': {
      const field = entry.field as PackageField;
      if (!PACKAGE_FIELDS.includes(field)) {
        errors.push(`${at}: unknown package field "${String(entry.field)}"`);
        return null;
      }
      if (level < 4 && V4_PACKAGE_FIELDS.includes(field)) {
        errors.push(`${at}: package field "${field}" requires schema "${PROFILE_SCHEMA_V4}"`);
        return null;
      }
      if (level < 5 && V5_PACKAGE_FIELDS.includes(field)) {
        errors.push(`${at}: package field "${field}" requires schema "${PROFILE_SCHEMA_V5}"`);
        return null;
      }
      if (level < 6 && V6_PACKAGE_FIELDS.includes(field)) {
        errors.push(`${at}: package field "${field}" requires schema "${PROFILE_SCHEMA_V6}"`);
        return null;
      }
      if ((pattern || values) && !STRING_PACKAGE_FIELDS.includes(field)) {
        errors.push(`${at}: pattern/values do not apply to non-string field "${field}"`);
        return null;
      }
      for (const key of CRYPTO_ONLY_KEYS) {
        if (entry[key] !== undefined) {
          errors.push(`${at}: "${key}" only applies to "crypto-coverage"`);
          return null;
        }
      }
      const threshold = validateThreshold(entry.threshold, at, errors);
      if (threshold === null) return null;
      const algorithms = validateAlgorithms(entry.algorithms, field, at, errors, level);
      const licence = validateLicenseIds(entry.licenseIds, entry.allowDeprecated, field, at, errors, level);
      const purposes = validateStringList(entry.purposes, 'purposes', at, errors, level);
      const subject = validateSubject(entry.subject, purposes, at, errors, level);
      if (subject === null) return null;
      return {
        ...base,
        type: 'package-coverage',
        field,
        ...(threshold !== undefined && { threshold }),
        ...(pattern && { pattern }),
        ...(values && { values }),
        ...(algorithms && { algorithms }),
        ...(licence?.licenseIds && { licenseIds: licence.licenseIds }),
        ...(licence?.allowDeprecated !== undefined && { allowDeprecated: licence.allowDeprecated }),
        ...(purposes && { purposes }),
        ...(subject && { subject }),
      };
    }
    case 'crypto-coverage': {
      if (level < 5) {
        errors.push(`${at}: check type "crypto-coverage" requires schema "${PROFILE_SCHEMA_V5}"`);
        return null;
      }
      const field = entry.field as CryptoField;
      if (!CRYPTO_FIELDS.includes(field)) {
        errors.push(`${at}: unknown crypto field "${String(entry.field)}"`);
        return null;
      }
      if (level < 7 && V7_CRYPTO_FIELDS.includes(field)) {
        errors.push(`${at}: crypto field "${field}" requires schema "${PROFILE_SCHEMA_V7}"`);
        return null;
      }
      if ((pattern || values) && !STRING_CRYPTO_FIELDS.includes(field)) {
        errors.push(`${at}: pattern/values do not apply to non-string crypto field "${field}"`);
        return null;
      }
      for (const key of PACKAGE_ONLY_KEYS) {
        if (entry[key] !== undefined) {
          errors.push(`${at}: "${key}" does not apply to "crypto-coverage"`);
          return null;
        }
      }
      const threshold = validateThreshold(entry.threshold, at, errors);
      if (threshold === null) return null;
      const assetTypes = validateStringList(entry.assetTypes, 'assetTypes', at, errors, level);
      const primitives = validateStringList(entry.primitives, 'primitives', at, errors, level);
      const families = validateStringList(entry.families, 'families', at, errors, level);
      // v7 scopes: an older engine would ignore them and measure every asset.
      for (const key of ['identifiedAs', 'inCipherSuites'] as const) {
        if (entry[key] !== undefined && level < 7) {
          errors.push(`${at}: "${key}" requires schema "${PROFILE_SCHEMA_V7}"`);
          return null;
        }
      }
      const identifiedAs = validateStringList(entry.identifiedAs, 'identifiedAs', at, errors, level);
      if (entry.inCipherSuites !== undefined && entry.inCipherSuites !== true) {
        errors.push(`${at}: "inCipherSuites" must be true`);
        return null;
      }
      return {
        ...base,
        type: 'crypto-coverage',
        field,
        ...(threshold !== undefined && { threshold }),
        ...(pattern && { pattern }),
        ...(values && { values }),
        ...(assetTypes && { assetTypes }),
        ...(primitives && { primitives }),
        ...(families && { families }),
        ...(identifiedAs && { identifiedAs }),
        ...(entry.inCipherSuites === true && { inCipherSuites: true as const }),
      };
    }
    default:
      // Fail closed: an unknown check type rejects the whole profile.
      errors.push(`${at}: unknown check type "${String(entry.type)}"`);
      return null;
  }
}

/** A coverage threshold in [0, 100]; null when invalid (error recorded), undefined when absent. */
function validateThreshold(raw: unknown, at: string, errors: string[]): number | undefined | null {
  if (raw === undefined) return undefined;
  if (typeof raw !== 'number' || !Number.isFinite(raw) || raw < 0 || raw > 100) {
    errors.push(`${at}: "threshold" must be a number in [0, 100]`);
    return null;
  }
  return raw;
}

function validatePattern(raw: unknown, at: string, errors: string[]): string | undefined {
  if (raw === undefined) return undefined;
  const pattern = typeof raw === 'string' ? raw : null;
  if (pattern === null) {
    errors.push(`${at}: "pattern" must be a string`);
    return undefined;
  }
  if (pattern.length > MAX_PATTERN) {
    errors.push(`${at}: "pattern" exceeds ${MAX_PATTERN} characters`);
    return undefined;
  }
  try {
    new RegExp(pattern);
  } catch {
    errors.push(`${at}: "pattern" is not a valid regular expression`);
    return undefined;
  }
  // Patterns are matched by the linear-time matcher, never by RegExp: what
  // it cannot match is refused here rather than failing every value later.
  const compiled = compilePattern(pattern);
  if (!compiled.ok) {
    errors.push(`${at}: "pattern" cannot be matched (${compiled.reason})`);
    return undefined;
  }
  return pattern;
}

const MAX_ALGORITHMS = 8;
const MAX_ALGORITHM_LENGTH = 32;

/**
 * v4: `informational` on a boolean check. Rejected below v4 (an older engine
 * would drop the flag and gate a check the author meant as a meter) and on
 * coverage checks (there, "no threshold" already means informational).
 */
function validateInformational(
  raw: unknown,
  type: unknown,
  at: string,
  errors: string[],
  level: number,
): boolean | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== 'boolean') {
    errors.push(`${at}: "informational" must be a boolean`);
    return undefined;
  }
  if (level < 4) {
    errors.push(`${at}: "informational" requires schema "${PROFILE_SCHEMA_V4}"`);
    return undefined;
  }
  if (type === 'package-coverage' || type === 'crypto-coverage') {
    errors.push(`${at}: "informational" does not apply to "${type}" (omit "threshold" instead)`);
    return undefined;
  }
  return raw ? true : undefined;
}

/** v6, package coverage only: `subject: "described"`; null when invalid (error recorded), undefined when absent. */
function validateSubject(
  raw: unknown,
  purposes: string[] | undefined,
  at: string,
  errors: string[],
  level: number,
): 'described' | undefined | null {
  if (raw === undefined) return undefined;
  if (level < 6) {
    errors.push(`${at}: "subject" requires schema "${PROFILE_SCHEMA_V6}"`);
    return null;
  }
  if (raw !== 'described') {
    errors.push(`${at}: "subject" must be "described"`);
    return null;
  }
  if (purposes !== undefined) {
    errors.push(`${at}: "subject" and "purposes" cannot be combined (the primary component is not narrowed by purpose)`);
    return null;
  }
  return 'described';
}

/** v4, licence fields only: identifier validity against the SPDX License List. */
function validateLicenseIds(
  rawIds: unknown,
  rawDeprecated: unknown,
  field: PackageField,
  at: string,
  errors: string[],
  level: number,
): { licenseIds?: 'known' | 'known-or-ref'; allowDeprecated?: boolean } | undefined {
  if (rawIds === undefined && rawDeprecated === undefined) return undefined;
  if (level < 4) {
    errors.push(`${at}: "licenseIds"/"allowDeprecated" require schema "${PROFILE_SCHEMA_V4}"`);
    return undefined;
  }
  if (!LICENSE_PACKAGE_FIELDS.includes(field)) {
    errors.push(`${at}: "licenseIds"/"allowDeprecated" only apply to licence fields`);
    return undefined;
  }
  if (rawIds === undefined) {
    errors.push(`${at}: "allowDeprecated" needs "licenseIds"`);
    return undefined;
  }
  if (rawIds !== 'known' && rawIds !== 'known-or-ref') {
    errors.push(`${at}: "licenseIds" must be "known" or "known-or-ref"`);
    return undefined;
  }
  if (rawDeprecated !== undefined && typeof rawDeprecated !== 'boolean') {
    errors.push(`${at}: "allowDeprecated" must be a boolean`);
    return undefined;
  }
  return { licenseIds: rawIds, ...(rawDeprecated !== undefined && { allowDeprecated: rawDeprecated }) };
}

const MAX_FILTER_ENTRIES = 16;
const MAX_FILTER_LENGTH = 40;

/**
 * v5: the scope filters (`purposes` on package coverage; `assetTypes`,
 * `primitives`, `families` on crypto coverage). Rejected below v5, because an
 * older engine would drop a filter and measure everything where the author
 * meant a subset.
 */
function validateStringList(raw: unknown, key: string, at: string, errors: string[], level: number): string[] | undefined {
  if (raw === undefined) return undefined;
  if (level < 5) {
    errors.push(`${at}: "${key}" requires schema "${PROFILE_SCHEMA_V5}"`);
    return undefined;
  }
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > MAX_FILTER_ENTRIES) {
    errors.push(`${at}: "${key}" must be a non-empty array of at most ${MAX_FILTER_ENTRIES} strings`);
    return undefined;
  }
  const entries = raw.filter(
    (v): v is string => typeof v === 'string' && v.trim().length > 0 && v.length <= MAX_FILTER_LENGTH,
  );
  if (entries.length !== raw.length) {
    errors.push(`${at}: "${key}" entries must be non-empty strings of at most ${MAX_FILTER_LENGTH} characters`);
    return undefined;
  }
  return entries;
}

/** v2+, checksum-only. Fail closed on anything else — see module header. */
function validateAlgorithms(
  raw: unknown,
  field: PackageField,
  at: string,
  errors: string[],
  level: number,
): string[] | undefined {
  if (raw === undefined) return undefined;
  if (level < 2) {
    errors.push(`${at}: "algorithms" requires schema "sbomlens-profile/v2" or later`);
    return undefined;
  }
  if (field === 'deployableChecksum' && level < 6) return undefined; // the field itself is refused below v6
  if (field !== 'checksum' && field !== 'deployableChecksum') {
    errors.push(`${at}: "algorithms" only applies to the "checksum" and "deployableChecksum" fields`);
    return undefined;
  }
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > MAX_ALGORITHMS) {
    errors.push(`${at}: "algorithms" must be a non-empty array of at most ${MAX_ALGORITHMS} strings`);
    return undefined;
  }
  const algorithms = raw.filter(
    (v): v is string => typeof v === 'string' && v.length > 0 && v.length <= MAX_ALGORITHM_LENGTH,
  );
  if (algorithms.length !== raw.length) {
    errors.push(`${at}: "algorithms" entries must be strings of at most ${MAX_ALGORITHM_LENGTH} characters`);
    return undefined;
  }
  return algorithms;
}

function validateValues(raw: unknown, at: string, errors: string[]): string[] | undefined {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > MAX_VALUES) {
    errors.push(`${at}: "values" must be a non-empty array of at most ${MAX_VALUES} strings`);
    return undefined;
  }
  const values = raw.filter(
    (v): v is string => typeof v === 'string' && v.length > 0 && v.length <= MAX_VALUE_LENGTH,
  );
  if (values.length !== raw.length) {
    errors.push(`${at}: "values" entries must be strings of at most ${MAX_VALUE_LENGTH} characters`);
    return undefined;
  }
  return values;
}

/**
 * Two-stage content sniff (never extension-based): a cheap marker check that
 * false-positives are then killed by an actual parse + schema check. A miss
 * falls through to the normal SBOM pipeline.
 */
export function sniffProfile(text: string): { isProfile: true; raw: unknown } | { isProfile: false } {
  if (text.length > MAX_PROFILE_BYTES) return { isProfile: false };
  const head = text.trimStart();
  if (!head.startsWith('{') || !text.includes('"sbomlens-profile/')) return { isProfile: false };
  try {
    const raw: unknown = JSON.parse(text);
    if (isRecord(raw) && typeof raw.schema === 'string' && raw.schema.startsWith('sbomlens-profile/')) {
      return { isProfile: true, raw };
    }
  } catch {
    // Marker present but not valid JSON — let the SBOM pipeline report it.
  }
  return { isProfile: false };
}
