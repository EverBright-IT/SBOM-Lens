import type { ComplianceProfile, LicenseReviewPolicy, StarterListId } from '@sbomlens/core';
import {
  AUTOMOTIVE_SBOM_PROFILE,
  G7_AI_SBOM_PROFILE,
  CRYPTO_EU_ROADMAP_PROFILE,
  CRYPTO_DORA_PROFILE,
  CRYPTO_PCI_PROFILE,
  CRYPTO_BSI_TR02102_PROFILE,
  BSI_LICENSING_PROFILE,
  BSI_TR_03183_PROFILE,
  CISA_2026_PROFILE,
  FDA_524B_PROFILE,
  MAX_PROFILE_BYTES,
  NTIA_PROFILE,
  STARTER_LISTS,
  validateProfile,
} from '@sbomlens/core';
import { useMemo } from 'react';
import { pref } from './brand';
import { host } from '../host/adapter';
import { useAppStore } from './store';

/**
 * App-side profile management (side effects live here, mirroring catalog.ts
 * and tokens.ts, the store stays host-free). Imported profiles persist via
 * host prefs; profiles that came along with opened files last a session;
 * catalog profiles are re-fetched each start by catalog.ts.
 */

export interface StoredProfile {
  /** Namespaced: `user:<name>` | `opened:<name>` | `catalog:<name>`, so origins never collide. */
  id: string;
  profile: ComplianceProfile;
  /**
   * `imported`: its user loaded it on purpose; it persists and replaces the
   * one of the same name. `opened`: it came along with other files (a mixed
   * drop, the `.sbomlens` folder of a VS Code workspace); it holds for this
   * session, and neither it nor a choice it brings touches what is stored.
   * `catalog`: the deployment offers it, fetched on every start.
   */
  origin: 'imported' | 'opened' | 'catalog';
}

const ID_PREFIX: Record<StoredProfile['origin'], string> = { imported: 'user', opened: 'opened', catalog: 'catalog' };

const PROFILES_KEY = pref('profiles');
const ACTIVE_KEY = pref('activeProfile');
/** The licence policy of the Licenses view, apart from the quality profile: `classes`, `starter:<id>` or a profile id. */
const LICENSE_POLICY_KEY = pref('licensePolicy');
const CLASSES_ONLY = 'classes';
const MAX_STORED_PROFILES = 16;
/**
 * Persisted-size ceiling. Doubly important in VS Code, where every
 * sbomlens.* pref is inlined into the webview HTML (prefsSnapshot).
 */
const MAX_PERSIST_BYTES = 262144;

export function profileId(origin: StoredProfile['origin'], name: string): string {
  return `${ID_PREFIX[origin]}:${name}`;
}

/** The imported profiles as they are stored now, which another tab may have changed since this one started. */
function readStoredProfiles(): StoredProfile[] {
  const stored: StoredProfile[] = [];
  try {
    const raw: unknown = JSON.parse(host().readPref(PROFILES_KEY) ?? '[]');
    if (Array.isArray(raw)) {
      for (const entry of raw.slice(0, MAX_STORED_PROFILES)) {
        // Prefs can be stale or hand-edited, so every entry is validated again.
        const result = validateProfile(entry);
        if (result.ok) {
          stored.push({ id: profileId('imported', result.profile.name), profile: result.profile, origin: 'imported' });
        } else {
          console.warn('sbomlens: dropped invalid persisted profile', result.errors);
        }
      }
    }
  } catch {
    // Corrupt pref: start empty.
  }
  return stored;
}

/** The profiles of this session: what is stored now, and the ones this session alone knows (opened, catalog, or kept only here for want of room). */
function withStored(stored: readonly StoredProfile[], session: readonly StoredProfile[]): StoredProfile[] {
  const ids = new Set(stored.map((p) => p.id));
  return [...stored, ...session.filter((p) => !ids.has(p.id))];
}

/** Restore persisted profiles + selection. Call once at app start. */
export function initProfiles(): void {
  const { actions } = useAppStore.getState();
  const restored = readStoredProfiles();
  actions.setProfiles(restored);

  const active = host().readPref(ACTIVE_KEY);
  if (
    active &&
    (active.startsWith('builtin:') ||
      restored.some((p) => p.id === active) ||
      // Catalog profiles arrive async after this — keep the selection; the
      // UI falls back to NTIA until the profile is (re)loaded.
      active.startsWith('catalog:'))
  ) {
    // `builtin:ntia` is the persisted spelling of "the model's default".
    actions.setActiveProfileId(active === 'builtin:ntia' ? null : active);
  }

  const policy = host().readPref(LICENSE_POLICY_KEY);
  const known =
    policy !== null &&
    (STARTER_LISTS.some((list) => `starter:${list.id}` === policy) ||
      restored.some((p) => p.id === policy && p.profile.licensePolicy !== undefined) ||
      // Catalog profiles arrive after this, as above.
      policy.startsWith('catalog:'));
  actions.setActiveLicensePolicyId(known ? policy : null);
}

export interface ProfileImportResult {
  ok: boolean;
  errors?: string[];
}

/** Parse + validate profile text; upsert by name; persist; toast. */
export function importProfileText(
  fileName: string,
  text: string,
  origin: StoredProfile['origin'],
): ProfileImportResult {
  const { actions } = useAppStore.getState();

  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    return reject(fileName, ['not valid JSON']);
  }
  const result = validateProfile(raw);
  if (!result.ok) return reject(fileName, result.errors);

  const incoming: StoredProfile = { id: profileId(origin, result.profile.name), profile: result.profile, origin };
  const state = useAppStore.getState();
  // An import writes the whole list. It starts from what is stored now, not
  // from what this tab read at its start, so it neither drops what another
  // tab imported nor brings back what another tab removed.
  const known = origin === 'imported' ? withStored(readStoredProfiles(), state.profiles.filter((p) => p.origin !== 'imported' || unsaved.has(p.id))) : state.profiles;
  const existing = known.find((p) => p.id === incoming.id);
  const profiles = existing ? known.map((p) => (p.id === incoming.id ? incoming : p)) : [...known, incoming];
  actions.setProfiles(profiles);

  const hasChecks = result.profile.checks.length > 0;
  const hasPolicy = result.profile.licensePolicy !== undefined;
  if (origin === 'imported') {
    // A profile with checks becomes the quality profile, one with a licence
    // policy the licence policy, one with both both.
    if (hasChecks) setActiveProfile(incoming.id);
    if (hasPolicy) setActiveLicensePolicy(incoming.id);
  } else if (origin === 'opened') {
    // The choice holds for this session and is not stored. A licence policy
    // its user chose stays: files someone sent must not decide by whose
    // rules they are judged.
    if (hasChecks) actions.setActiveProfileId(incoming.id);
    if (hasPolicy && state.activeLicensePolicyId === null) actions.setActiveLicensePolicyId(incoming.id);
  }
  // A replacement that lost its checks or its policy no longer holds the
  // choice it held.
  if (!hasChecks && useAppStore.getState().activeProfileId === incoming.id) setActiveProfile(null);
  if (!hasPolicy && useAppStore.getState().activeLicensePolicyId === incoming.id) setActiveLicensePolicy(null);

  if (origin === 'imported') {
    const persisted = persistProfiles(profiles);
    if (persisted) unsaved.delete(incoming.id);
    else unsaved.add(incoming.id);
    const what = hasChecks && hasPolicy ? 'profile and licence policy' : hasPolicy ? 'licence policy' : 'profile';
    actions.toast(
      `${existing ? 'Replaced' : 'Imported'} ${what} "${result.profile.name}"` + (persisted ? '' : '. Kept for this session only (storage full)'),
      'success',
    );
  } else if (origin === 'opened' && !existing) {
    const active = useAppStore.getState().activeLicensePolicyId === incoming.id;
    actions.toast(
      hasPolicy && !active
        ? `Licence policy "${result.profile.name}" came with these files. Your own stays in use; the Licenses view offers both`
        : `Using "${result.profile.name}", which came with these files, for this session`,
      'info',
    );
  }
  // Catalog profiles reload on every start; a toast for each would be noise.
  return { ok: true };
}

/** Imported profiles that did not fit into storage and live in this session only. */
const unsaved = new Set<string>();

function reject(fileName: string, errors: string[]): ProfileImportResult {
  const { actions } = useAppStore.getState();
  actions.recordFailure({
    fileName,
    diagnostics: errors.map((message) => ({
      severity: 'error' as const,
      code: 'PROFILE_INVALID',
      message,
    })),
  });
  actions.toast(`${fileName}: invalid compliance profile (${errors.length} error${errors.length === 1 ? '' : 's'})`, 'error');
  return { ok: false, errors };
}

export function removeProfile(id: string): void {
  const state = useAppStore.getState();
  const removed = state.profiles.find((p) => p.id === id);
  const known = removed?.origin === 'imported' ? withStored(readStoredProfiles(), state.profiles.filter((p) => p.origin !== 'imported' || unsaved.has(p.id))) : state.profiles;
  const profiles = known.filter((p) => p.id !== id);
  state.actions.setProfiles(profiles);
  if (state.activeProfileId === id) setActiveProfile(null);
  if (state.activeLicensePolicyId === id) setActiveLicensePolicy(null);
  unsaved.delete(id);
  if (removed?.origin === 'imported') persistProfiles(profiles);
}

/** Choose the licence policy of the Licenses view; null is the licence classes only. */
export function setActiveLicensePolicy(id: string | null): void {
  useAppStore.getState().actions.setActiveLicensePolicyId(id);
  // What came with opened files is gone at the next start: no choice to store.
  if (id === null || !id.startsWith(`${ID_PREFIX.opened}:`)) host().persistPref(LICENSE_POLICY_KEY, id ?? CLASSES_ONLY);
}

/** Stored profiles the quality section offers: those with checks. A profile that carries a licence policy only is not one. */
export function qualityProfiles(profiles: readonly StoredProfile[]): StoredProfile[] {
  return profiles.filter((p) => p.profile.checks.length > 0);
}

/**
 * The profile the remove button next to the licence select would remove:
 * a stored profile that carries a licence policy and no checks. One with
 * checks is a quality profile too and is removed in the quality section,
 * where it is listed, so this button never takes a quality profile away.
 */
export function removableLicensePolicy(id: string | null, profiles: readonly StoredProfile[]): string | null {
  if (id === null || id.startsWith('starter:')) return null;
  const stored = profiles.find((p) => p.id === id);
  return stored?.profile.licensePolicy !== undefined && stored.profile.checks.length === 0 ? id : null;
}

/** Stored profiles the Licenses view offers: those with a licence policy. */
export function licensePolicyProfiles(profiles: readonly StoredProfile[]): StoredProfile[] {
  return profiles.filter((p) => p.profile.licensePolicy !== undefined);
}

/** What the review applies for a choice; undefined is the licence classes only (also for a choice that is not loaded). */
export function resolveLicensePolicy(id: string | null, profiles: readonly StoredProfile[]): LicenseReviewPolicy | undefined {
  if (id === null) return undefined;
  if (id.startsWith('starter:')) {
    const list = STARTER_LISTS.find((s) => `starter:${s.id}` === id);
    return list ? { name: list.profile.name, origin: 'starter', policy: list.profile.licensePolicy!, detail: list.detail } : undefined;
  }
  const stored = profiles.find((p) => p.id === id);
  if (!stored?.profile.licensePolicy) return undefined;
  return { name: stored.profile.name, origin: stored.origin === 'imported' ? 'own' : stored.origin, policy: stored.profile.licensePolicy };
}

/** The active licence policy, resolved once per choice and profile list; undefined is the licence classes only. */
export function useActiveLicensePolicy(): LicenseReviewPolicy | undefined {
  const id = useAppStore((s) => s.activeLicensePolicyId);
  const profiles = useAppStore((s) => s.profiles);
  return useMemo(() => resolveLicensePolicy(id, profiles), [id, profiles]);
}

/** The starter list a choice names, for saving it as a file. */
export function starterListOf(id: string | null): StarterListId | undefined {
  return id?.startsWith('starter:') ? STARTER_LISTS.find((s) => `starter:${s.id}` === id)?.id : undefined;
}

export function setActiveProfile(id: string | null): void {
  useAppStore.getState().actions.setActiveProfileId(id);
  persistActive(id);
}

/** What the select shows behind a profile that is not the reader's own. */
export function originNote(origin: StoredProfile['origin']): string {
  return origin === 'catalog' ? ' · catalog' : origin === 'opened' ? ' · came with the files' : '';
}

/** True when the serialized set fit into the persistence budget. */
function persistProfiles(profiles: StoredProfile[]): boolean {
  const imported = profiles.filter((p) => p.origin === 'imported').map((p) => p.profile);
  const json = JSON.stringify(imported);
  if (imported.length > MAX_STORED_PROFILES || json.length > MAX_PERSIST_BYTES) return false;
  host().persistPref(PROFILES_KEY, json);
  return true;
}

function persistActive(id: string | null): void {
  if (id === null || !id.startsWith(`${ID_PREFIX.opened}:`)) host().persistPref(ACTIVE_KEY, id ?? 'builtin:ntia');
}

/** The builtin default: NTIA minimum elements. */
const BUILTIN_PROFILE: ComplianceProfile = NTIA_PROFILE;

export function builtinProfileName(): string {
  return BUILTIN_PROFILE.name;
}

/**
 * Extra selectable builtins beyond the default. Keyed by a stable
 * `builtin:` id — never persisted as profile data, never removable.
 */
export function extraBuiltinProfiles(): { id: string; profile: ComplianceProfile }[] {
  return [
    { id: 'builtin:cisa-2026', profile: CISA_2026_PROFILE },
    { id: 'builtin:bsi-tr-03183', profile: BSI_TR_03183_PROFILE },
    { id: 'builtin:bsi-licensing', profile: BSI_LICENSING_PROFILE },
    { id: 'builtin:fda-524b', profile: FDA_524B_PROFILE },
    { id: 'builtin:automotive-sbom', profile: AUTOMOTIVE_SBOM_PROFILE },
    { id: 'builtin:g7-ai-sbom', profile: G7_AI_SBOM_PROFILE },
    { id: 'builtin:crypto-eu-roadmap', profile: CRYPTO_EU_ROADMAP_PROFILE },
    { id: 'builtin:crypto-dora-7-4', profile: CRYPTO_DORA_PROFILE },
    { id: 'builtin:crypto-pci-12-3-3', profile: CRYPTO_PCI_PROFILE },
    { id: 'builtin:crypto-bsi-tr02102', profile: CRYPTO_BSI_TR02102_PROFILE },
  ];
}

/** Resolves the active profile, falling back to the builtin default. */
export function useActiveProfile(): ComplianceProfile {
  const activeId = useAppStore((s) => s.activeProfileId);
  const profiles = useAppStore((s) => s.profiles);
  if (activeId === null) return BUILTIN_PROFILE;
  if (activeId.startsWith('builtin:')) {
    return extraBuiltinProfiles().find((b) => b.id === activeId)?.profile ?? BUILTIN_PROFILE;
  }
  const stored = profiles.find((p) => p.id === activeId)?.profile;
  // A profile with a licence policy and no checks is no quality profile.
  return stored && stored.checks.length > 0 ? stored : BUILTIN_PROFILE;
}

/** Import candidate size gate shared by every path. */
export function withinProfileSizeCap(byteLength: number): boolean {
  return byteLength <= MAX_PROFILE_BYTES;
}
