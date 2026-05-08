import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { resolveOAuthDir, resolveOAuthPath } from "../../config/paths.js";
import { coerceSecretRef } from "../../config/types.secrets.js";
import { loadJsonFile, saveJsonFile } from "../../infra/json-file.js";
import { normalizeProviderId } from "../provider-id.js";
import { AUTH_STORE_VERSION, log } from "./constants.js";
import {
  hasOAuthIdentity,
  hasUsableOAuthCredential,
  isSafeToAdoptMainStoreOAuthIdentity,
  normalizeAuthEmailToken,
  normalizeAuthIdentityToken,
} from "./oauth-shared.js";
import { resolveAuthStorePath, resolveLegacyAuthStorePath } from "./paths.js";
import {
  coerceAuthProfileState,
  loadPersistedAuthProfileState,
  mergeAuthProfileState,
} from "./state.js";
import type {
  AuthProfileCredential,
  AuthProfileFailureReason,
  AuthProfileSecretsStore,
  AuthProfileStore,
  OAuthCredential,
  OAuthCredentialRef,
  OAuthCredentials,
  ProfileUsageStats,
} from "./types.js";

export type LegacyAuthStore = Record<string, AuthProfileCredential>;

type CredentialRejectReason = "non_object" | "invalid_type" | "missing_provider";
type RejectedCredentialEntry = { key: string; reason: CredentialRejectReason };

const AUTH_PROFILE_TYPES = new Set<AuthProfileCredential["type"]>(["api_key", "oauth", "token"]);
const REDACTED_OAUTH_TOKEN_PROVIDER_IDS = new Set(["openai-codex"]);
const OAUTH_PROFILE_SECRET_REF_SOURCE = "openclaw-credentials" as const;
const OAUTH_PROFILE_SECRET_DIRNAME = "auth-profiles";
const OAUTH_PROFILE_SECRET_VERSION = 1;

type OAuthProfileSecretPayload = {
  version: typeof OAUTH_PROFILE_SECRET_VERSION;
  profileId: string;
  provider: string;
  access?: string;
  refresh?: string;
  idToken?: string;
};

type LoadPersistedAuthProfileStoreOptions = {
  rewriteInlineOAuthSecrets?: boolean;
};

function normalizeSecretBackedField(params: {
  entry: Record<string, unknown>;
  valueField: "key" | "token";
  refField: "keyRef" | "tokenRef";
}): void {
  const value = params.entry[params.valueField];
  if (value == null || typeof value === "string") {
    return;
  }
  const ref = coerceSecretRef(value);
  if (ref && !coerceSecretRef(params.entry[params.refField])) {
    params.entry[params.refField] = ref;
  }
  delete params.entry[params.valueField];
}

function normalizeRawCredentialEntry(raw: Record<string, unknown>): Partial<AuthProfileCredential> {
  const entry = { ...raw } as Record<string, unknown>;
  if (!("type" in entry) && typeof entry["mode"] === "string") {
    entry["type"] = entry["mode"];
  }
  if (!("key" in entry) && typeof entry["apiKey"] === "string") {
    entry["key"] = entry["apiKey"];
  }
  normalizeSecretBackedField({ entry, valueField: "key", refField: "keyRef" });
  normalizeSecretBackedField({ entry, valueField: "token", refField: "tokenRef" });
  return entry as Partial<AuthProfileCredential>;
}

function shouldPersistOAuthWithoutInlineSecrets(
  credential: AuthProfileCredential,
): credential is OAuthCredential {
  return (
    credential.type === "oauth" &&
    REDACTED_OAUTH_TOKEN_PROVIDER_IDS.has(normalizeProviderId(credential.provider))
  );
}

function resolveOAuthProfileSecretId(params: { agentDir?: string; profileId: string }): string {
  return createHash("sha256")
    .update(`${resolveAuthStorePath(params.agentDir)}\0${params.profileId}`)
    .digest("hex")
    .slice(0, 32);
}

function resolveOAuthProfileSecretPath(ref: OAuthCredentialRef): string {
  return path.join(resolveOAuthDir(), OAUTH_PROFILE_SECRET_DIRNAME, `${ref.id}.json`);
}

function isOAuthProfileSecretRef(value: unknown): value is OAuthCredentialRef {
  if (!value || typeof value !== "object") {
    return false;
  }
  const record = value as Partial<OAuthCredentialRef>;
  return (
    record.source === OAUTH_PROFILE_SECRET_REF_SOURCE &&
    record.provider === "openai-codex" &&
    typeof record.id === "string" &&
    /^[a-f0-9]{32}$/.test(record.id)
  );
}

function resolveOAuthProfileSecretRef(params: {
  agentDir?: string;
  profileId: string;
}): OAuthCredentialRef {
  return {
    source: OAUTH_PROFILE_SECRET_REF_SOURCE,
    provider: "openai-codex",
    id: resolveOAuthProfileSecretId(params),
  };
}

function hasInlineOAuthTokenMaterial(credential: OAuthCredential): boolean {
  return [credential.access, credential.refresh, credential.idToken].some(
    (value) => typeof value === "string" && value.trim().length > 0,
  );
}

function persistOAuthProfileSecrets(params: {
  agentDir?: string;
  profileId: string;
  credential: OAuthCredential;
}): OAuthCredentialRef | undefined {
  const expectedRef = resolveOAuthProfileSecretRef({
    agentDir: params.agentDir,
    profileId: params.profileId,
  });
  const existingRef = isOAuthProfileSecretRef(params.credential.oauthRef)
    ? params.credential.oauthRef
    : undefined;
  const targetRef = existingRef?.id === expectedRef.id ? existingRef : expectedRef;
  if (!hasInlineOAuthTokenMaterial(params.credential)) {
    return existingRef?.id === expectedRef.id ? existingRef : undefined;
  }
  const secretPath = resolveOAuthProfileSecretPath(targetRef);
  fs.mkdirSync(path.dirname(secretPath), { recursive: true, mode: 0o700 });
  const payload: OAuthProfileSecretPayload = {
    version: OAUTH_PROFILE_SECRET_VERSION,
    profileId: params.profileId,
    provider: params.credential.provider,
    ...(typeof params.credential.access === "string" && params.credential.access.trim()
      ? { access: params.credential.access }
      : {}),
    ...(typeof params.credential.refresh === "string" && params.credential.refresh.trim()
      ? { refresh: params.credential.refresh }
      : {}),
    ...(typeof params.credential.idToken === "string" && params.credential.idToken
      ? { idToken: params.credential.idToken }
      : {}),
  };
  saveJsonFile(secretPath, payload);
  try {
    fs.chmodSync(secretPath, 0o600);
  } catch {
    // Best effort only; some platforms ignore POSIX modes.
  }
  return targetRef;
}

function omitInlineOAuthSecrets(params: {
  agentDir?: string;
  profileId: string;
  credential: OAuthCredential;
}): AuthProfileCredential {
  const oauthRef = persistOAuthProfileSecrets(params);
  if (!oauthRef) {
    return params.credential;
  }
  const sanitized = { ...params.credential } as Record<string, unknown>;
  delete sanitized.access;
  delete sanitized.refresh;
  delete sanitized.idToken;
  sanitized.oauthRef = oauthRef;
  return sanitized as AuthProfileCredential;
}

function hasInlinePersistableOAuthSecrets(credential: AuthProfileCredential): boolean {
  return (
    shouldPersistOAuthWithoutInlineSecrets(credential) && hasInlineOAuthTokenMaterial(credential)
  );
}

function parseCredentialEntry(
  raw: unknown,
  fallbackProvider?: string,
): { ok: true; credential: AuthProfileCredential } | { ok: false; reason: CredentialRejectReason } {
  if (!raw || typeof raw !== "object") {
    return { ok: false, reason: "non_object" };
  }
  const typed = normalizeRawCredentialEntry(raw as Record<string, unknown>);
  if (!AUTH_PROFILE_TYPES.has(typed.type as AuthProfileCredential["type"])) {
    return { ok: false, reason: "invalid_type" };
  }
  const provider = typed.provider ?? fallbackProvider;
  if (typeof provider !== "string" || provider.trim().length === 0) {
    return { ok: false, reason: "missing_provider" };
  }
  return {
    ok: true,
    credential: {
      ...typed,
      provider,
    } as AuthProfileCredential,
  };
}

function warnRejectedCredentialEntries(source: string, rejected: RejectedCredentialEntry[]): void {
  if (rejected.length === 0) {
    return;
  }
  const reasons = rejected.reduce<Partial<Record<CredentialRejectReason, number>>>(
    (acc, current) => {
      acc[current.reason] = (acc[current.reason] ?? 0) + 1;
      return acc;
    },
    {},
  );
  log.warn("ignored invalid auth profile entries during store load", {
    source,
    dropped: rejected.length,
    reasons,
    keys: rejected.slice(0, 10).map((entry) => entry.key),
  });
}

function coerceLegacyAuthStore(raw: unknown): LegacyAuthStore | null {
  if (!raw || typeof raw !== "object") {
    return null;
  }
  const record = raw as Record<string, unknown>;
  if ("profiles" in record) {
    return null;
  }
  const entries: LegacyAuthStore = {};
  const rejected: RejectedCredentialEntry[] = [];
  for (const [key, value] of Object.entries(record)) {
    const parsed = parseCredentialEntry(value, key);
    if (!parsed.ok) {
      rejected.push({ key, reason: parsed.reason });
      continue;
    }
    entries[key] = parsed.credential;
  }
  warnRejectedCredentialEntries("auth.json", rejected);
  return Object.keys(entries).length > 0 ? entries : null;
}

export function coercePersistedAuthProfileStore(raw: unknown): AuthProfileStore | null {
  if (!raw || typeof raw !== "object") {
    return null;
  }
  const record = raw as Record<string, unknown>;
  if (!record.profiles || typeof record.profiles !== "object") {
    return null;
  }
  const profiles = record.profiles as Record<string, unknown>;
  const normalized: Record<string, AuthProfileCredential> = {};
  const rejected: RejectedCredentialEntry[] = [];
  for (const [key, value] of Object.entries(profiles)) {
    const parsed = parseCredentialEntry(value);
    if (!parsed.ok) {
      rejected.push({ key, reason: parsed.reason });
      continue;
    }
    normalized[key] = parsed.credential;
  }
  warnRejectedCredentialEntries("auth-profiles.json", rejected);
  return {
    version: Number(record.version ?? AUTH_STORE_VERSION),
    profiles: normalized,
    ...coerceAuthProfileState(record),
  };
}

function mergeRecord<T>(
  base?: Record<string, T>,
  override?: Record<string, T>,
): Record<string, T> | undefined {
  if (!base && !override) {
    return undefined;
  }
  if (!base) {
    return { ...override };
  }
  if (!override) {
    return { ...base };
  }
  return { ...base, ...override };
}

function dedupeMergedProfileOrder(profileIds: string[]): string[] {
  return Array.from(new Set(profileIds));
}

function hasComparableOAuthIdentityConflict(
  existing: OAuthCredential,
  candidate: OAuthCredential,
): boolean {
  const existingAccountId = normalizeAuthIdentityToken(existing.accountId);
  const candidateAccountId = normalizeAuthIdentityToken(candidate.accountId);
  if (
    existingAccountId !== undefined &&
    candidateAccountId !== undefined &&
    existingAccountId !== candidateAccountId
  ) {
    return true;
  }

  const existingEmail = normalizeAuthEmailToken(existing.email);
  const candidateEmail = normalizeAuthEmailToken(candidate.email);
  return (
    existingEmail !== undefined && candidateEmail !== undefined && existingEmail !== candidateEmail
  );
}

function isLegacyDefaultOAuthProfile(profileId: string, credential: OAuthCredential): boolean {
  return profileId === `${normalizeProviderId(credential.provider)}:default`;
}

function isNewerUsableOAuthCredential(
  existing: OAuthCredential,
  candidate: OAuthCredential,
): boolean {
  if (!hasUsableOAuthCredential(candidate)) {
    return false;
  }
  if (!hasUsableOAuthCredential(existing)) {
    return true;
  }
  return (
    Number.isFinite(candidate.expires) &&
    (!Number.isFinite(existing.expires) || candidate.expires > existing.expires)
  );
}

const AUTH_INVALIDATION_REASONS = new Set<AuthProfileFailureReason>([
  "auth",
  "auth_permanent",
  "session_expired",
]);

function hasAuthInvalidationSignal(stats: ProfileUsageStats | undefined): boolean {
  if (!stats) {
    return false;
  }
  if (
    (stats.cooldownReason && AUTH_INVALIDATION_REASONS.has(stats.cooldownReason)) ||
    (stats.disabledReason && AUTH_INVALIDATION_REASONS.has(stats.disabledReason))
  ) {
    return true;
  }
  return Object.entries(stats.failureCounts ?? {}).some(
    ([reason, count]) =>
      AUTH_INVALIDATION_REASONS.has(reason as AuthProfileFailureReason) &&
      typeof count === "number" &&
      count > 0,
  );
}

function isProfileReferencedByAuthState(store: AuthProfileStore, profileId: string): boolean {
  if (Object.values(store.order ?? {}).some((profileIds) => profileIds.includes(profileId))) {
    return true;
  }
  return Object.values(store.lastGood ?? {}).some((value) => value === profileId);
}

function resolveProviderAuthStateValue<T>(
  values: Record<string, T> | undefined,
  providerKey: string,
): T | undefined {
  if (!values) {
    return undefined;
  }
  for (const [key, value] of Object.entries(values)) {
    if (normalizeProviderId(key) === providerKey) {
      return value;
    }
  }
  return undefined;
}

function findMainStoreOAuthReplacementForInvalidatedProfile(params: {
  base: AuthProfileStore;
  override: AuthProfileStore;
  profileId: string;
  credential: OAuthCredential;
}): string | undefined {
  const providerKey = normalizeProviderId(params.credential.provider);
  if (
    providerKey !== "openai-codex" ||
    !isProfileReferencedByAuthState(params.override, params.profileId) ||
    !hasAuthInvalidationSignal(params.override.usageStats?.[params.profileId])
  ) {
    return undefined;
  }

  const candidates = Object.entries(params.base.profiles)
    .flatMap(([profileId, credential]): Array<[string, OAuthCredential]> => {
      if (
        profileId === params.profileId ||
        credential.type !== "oauth" ||
        normalizeProviderId(credential.provider) !== providerKey ||
        !hasUsableOAuthCredential(credential)
      ) {
        return [];
      }
      return [[profileId, credential]];
    })
    .toSorted(([leftId, leftCredential], [rightId, rightCredential]) => {
      const leftExpires = Number.isFinite(leftCredential.expires) ? leftCredential.expires : 0;
      const rightExpires = Number.isFinite(rightCredential.expires) ? rightCredential.expires : 0;
      if (rightExpires !== leftExpires) {
        return rightExpires - leftExpires;
      }
      return leftId.localeCompare(rightId);
    });
  if (candidates.length === 0) {
    return undefined;
  }

  const candidateIds = new Set(candidates.map(([profileId]) => profileId));
  const orderedProfileId = resolveProviderAuthStateValue(params.base.order, providerKey)?.find(
    (profileId) => candidateIds.has(profileId),
  );
  if (orderedProfileId) {
    return orderedProfileId;
  }

  const lastGoodProfileId = resolveProviderAuthStateValue(params.base.lastGood, providerKey);
  if (lastGoodProfileId && candidateIds.has(lastGoodProfileId)) {
    return lastGoodProfileId;
  }

  return candidates.length === 1 ? candidates[0]?.[0] : undefined;
}

function findMainStoreOAuthReplacement(params: {
  base: AuthProfileStore;
  legacyProfileId: string;
  legacyCredential: OAuthCredential;
}): string | undefined {
  const providerKey = normalizeProviderId(params.legacyCredential.provider);
  const candidates = Object.entries(params.base.profiles)
    .flatMap(([profileId, credential]): Array<[string, OAuthCredential]> => {
      if (
        profileId === params.legacyProfileId ||
        credential.type !== "oauth" ||
        normalizeProviderId(credential.provider) !== providerKey
      ) {
        return [];
      }
      return [[profileId, credential]];
    })
    .filter(([, credential]) => isNewerUsableOAuthCredential(params.legacyCredential, credential))
    .toSorted(([leftId, leftCredential], [rightId, rightCredential]) => {
      const leftExpires = Number.isFinite(leftCredential.expires) ? leftCredential.expires : 0;
      const rightExpires = Number.isFinite(rightCredential.expires) ? rightCredential.expires : 0;
      if (rightExpires !== leftExpires) {
        return rightExpires - leftExpires;
      }
      return leftId.localeCompare(rightId);
    });

  const exactIdentityCandidates = candidates.filter(([, credential]) =>
    isSafeToAdoptMainStoreOAuthIdentity(params.legacyCredential, credential),
  );
  if (exactIdentityCandidates.length > 0) {
    if (!hasOAuthIdentity(params.legacyCredential) && exactIdentityCandidates.length > 1) {
      return undefined;
    }
    return exactIdentityCandidates[0]?.[0];
  }

  if (hasUsableOAuthCredential(params.legacyCredential)) {
    return undefined;
  }
  const fallbackCandidates = candidates.filter(
    ([, credential]) => !hasComparableOAuthIdentityConflict(params.legacyCredential, credential),
  );
  if (fallbackCandidates.length !== 1) {
    return undefined;
  }
  return fallbackCandidates[0]?.[0];
}

function replaceMergedProfileReferences(params: {
  store: AuthProfileStore;
  base: AuthProfileStore;
  replacements: Map<string, string>;
}): AuthProfileStore {
  const { store, base, replacements } = params;
  if (replacements.size === 0) {
    return store;
  }

  const profiles = { ...store.profiles };
  for (const [legacyProfileId, replacementProfileId] of replacements) {
    const baseCredential = base.profiles[legacyProfileId];
    if (baseCredential) {
      profiles[legacyProfileId] = baseCredential;
    } else {
      delete profiles[legacyProfileId];
    }
    const replacementBaseCredential = base.profiles[replacementProfileId];
    const replacementCredential = profiles[replacementProfileId];
    if (
      replacementBaseCredential &&
      (!replacementCredential ||
        (replacementCredential.type === "oauth" &&
          replacementBaseCredential.type === "oauth" &&
          isNewerUsableOAuthCredential(replacementCredential, replacementBaseCredential)))
    ) {
      profiles[replacementProfileId] = replacementBaseCredential;
    }
  }

  const order = store.order
    ? Object.fromEntries(
        Object.entries(store.order).map(([provider, profileIds]) => [
          provider,
          dedupeMergedProfileOrder(
            profileIds.map((profileId) => replacements.get(profileId) ?? profileId),
          ),
        ]),
      )
    : undefined;

  const lastGood = store.lastGood
    ? Object.fromEntries(
        Object.entries(store.lastGood).map(([provider, profileId]) => [
          provider,
          replacements.get(profileId) ?? profileId,
        ]),
      )
    : undefined;

  const usageStats = store.usageStats ? { ...store.usageStats } : undefined;
  if (usageStats) {
    for (const legacyProfileId of replacements.keys()) {
      const baseStats = base.usageStats?.[legacyProfileId];
      if (baseStats) {
        usageStats[legacyProfileId] = baseStats;
      } else {
        delete usageStats[legacyProfileId];
      }
    }
  }

  return {
    ...store,
    profiles,
    ...(order && Object.keys(order).length > 0 ? { order } : { order: undefined }),
    ...(lastGood && Object.keys(lastGood).length > 0 ? { lastGood } : { lastGood: undefined }),
    ...(usageStats && Object.keys(usageStats).length > 0
      ? { usageStats }
      : { usageStats: undefined }),
  };
}

function reconcileMainStoreOAuthProfileDrift(params: {
  base: AuthProfileStore;
  override: AuthProfileStore;
  merged: AuthProfileStore;
}): AuthProfileStore {
  const replacements = new Map<string, string>();
  for (const [profileId, credential] of Object.entries(params.override.profiles)) {
    if (credential.type !== "oauth") {
      continue;
    }
    const replacementProfileId = isLegacyDefaultOAuthProfile(profileId, credential)
      ? findMainStoreOAuthReplacement({
          base: params.base,
          legacyProfileId: profileId,
          legacyCredential: credential,
        })
      : findMainStoreOAuthReplacementForInvalidatedProfile({
          base: params.base,
          override: params.override,
          profileId,
          credential,
        });
    if (replacementProfileId) {
      replacements.set(profileId, replacementProfileId);
    }
  }
  return replaceMergedProfileReferences({
    store: params.merged,
    base: params.base,
    replacements,
  });
}

export function mergeAuthProfileStores(
  base: AuthProfileStore,
  override: AuthProfileStore,
): AuthProfileStore {
  if (
    Object.keys(override.profiles).length === 0 &&
    !override.order &&
    !override.lastGood &&
    !override.usageStats
  ) {
    return base;
  }
  const merged = {
    version: Math.max(base.version, override.version ?? base.version),
    profiles: { ...base.profiles, ...override.profiles },
    order: mergeRecord(base.order, override.order),
    lastGood: mergeRecord(base.lastGood, override.lastGood),
    usageStats: mergeRecord(base.usageStats, override.usageStats),
  };
  return reconcileMainStoreOAuthProfileDrift({ base, override, merged });
}

export function buildPersistedAuthProfileSecretsStore(
  store: AuthProfileStore,
  shouldPersistProfile?: (params: {
    profileId: string;
    credential: AuthProfileCredential;
  }) => boolean,
  options?: { agentDir?: string },
): AuthProfileSecretsStore {
  const profiles = Object.fromEntries(
    Object.entries(store.profiles).flatMap(([profileId, credential]) => {
      if (shouldPersistProfile && !shouldPersistProfile({ profileId, credential })) {
        return [];
      }
      if (credential.type === "api_key" && credential.keyRef && credential.key !== undefined) {
        const sanitized = { ...credential } as Record<string, unknown>;
        delete sanitized.key;
        return [[profileId, sanitized]];
      }
      if (credential.type === "token" && credential.tokenRef && credential.token !== undefined) {
        const sanitized = { ...credential } as Record<string, unknown>;
        delete sanitized.token;
        return [[profileId, sanitized]];
      }
      if (shouldPersistOAuthWithoutInlineSecrets(credential)) {
        return [
          [
            profileId,
            omitInlineOAuthSecrets({
              agentDir: options?.agentDir,
              profileId,
              credential,
            }),
          ],
        ];
      }
      return [[profileId, credential]];
    }),
  ) as AuthProfileSecretsStore["profiles"];

  return {
    version: AUTH_STORE_VERSION,
    profiles,
  };
}

export function applyLegacyAuthStore(store: AuthProfileStore, legacy: LegacyAuthStore): void {
  for (const [provider, cred] of Object.entries(legacy)) {
    const profileId = `${provider}:default`;
    const credentialProvider = cred.provider ?? provider;
    if (cred.type === "api_key") {
      store.profiles[profileId] = {
        type: "api_key",
        provider: credentialProvider,
        key: cred.key,
        ...(cred.email ? { email: cred.email } : {}),
      };
      continue;
    }
    if (cred.type === "token") {
      store.profiles[profileId] = {
        type: "token",
        provider: credentialProvider,
        token: cred.token,
        ...(typeof cred.expires === "number" ? { expires: cred.expires } : {}),
        ...(cred.email ? { email: cred.email } : {}),
      };
      continue;
    }
    store.profiles[profileId] = {
      type: "oauth",
      provider: credentialProvider,
      access: cred.access,
      refresh: cred.refresh,
      expires: cred.expires,
      ...(cred.enterpriseUrl ? { enterpriseUrl: cred.enterpriseUrl } : {}),
      ...(cred.projectId ? { projectId: cred.projectId } : {}),
      ...(cred.accountId ? { accountId: cred.accountId } : {}),
      ...(cred.email ? { email: cred.email } : {}),
    };
  }
}

export function mergeOAuthFileIntoStore(store: AuthProfileStore): boolean {
  const oauthPath = resolveOAuthPath();
  const oauthRaw = loadJsonFile(oauthPath);
  if (!oauthRaw || typeof oauthRaw !== "object") {
    return false;
  }
  const oauthEntries = oauthRaw as Record<string, OAuthCredentials>;
  let mutated = false;
  for (const [provider, creds] of Object.entries(oauthEntries)) {
    if (!creds || typeof creds !== "object") {
      continue;
    }
    const profileId = `${provider}:default`;
    if (store.profiles[profileId]) {
      continue;
    }
    store.profiles[profileId] = {
      type: "oauth",
      provider,
      ...creds,
    };
    mutated = true;
  }
  return mutated;
}

function coerceOAuthProfileSecretPayload(raw: unknown): OAuthProfileSecretPayload | null {
  if (!raw || typeof raw !== "object") {
    return null;
  }
  const record = raw as Partial<OAuthProfileSecretPayload>;
  if (
    record.version !== OAUTH_PROFILE_SECRET_VERSION ||
    typeof record.profileId !== "string" ||
    typeof record.provider !== "string"
  ) {
    return null;
  }
  const access =
    typeof record.access === "string" && record.access.trim().length > 0
      ? record.access
      : undefined;
  const refresh =
    typeof record.refresh === "string" && record.refresh.trim().length > 0
      ? record.refresh
      : undefined;
  const idToken =
    typeof record.idToken === "string" && record.idToken.trim().length > 0
      ? record.idToken
      : undefined;
  if (!access && !refresh && !idToken) {
    return null;
  }
  return {
    version: OAUTH_PROFILE_SECRET_VERSION,
    profileId: record.profileId,
    provider: record.provider,
    ...(access ? { access } : {}),
    ...(refresh ? { refresh } : {}),
    ...(idToken ? { idToken } : {}),
  };
}

function resolvePersistedOAuthSecrets(
  credential: OAuthCredential,
  profileId: string,
): OAuthCredential {
  if (!isOAuthProfileSecretRef(credential.oauthRef)) {
    return credential;
  }
  const secret = coerceOAuthProfileSecretPayload(
    loadJsonFile(resolveOAuthProfileSecretPath(credential.oauthRef)),
  );
  if (!secret || secret.profileId !== profileId || secret.provider !== credential.provider) {
    return credential;
  }
  return {
    ...credential,
    ...(secret.access ? { access: secret.access } : {}),
    ...(secret.refresh ? { refresh: secret.refresh } : {}),
    ...(secret.idToken ? { idToken: secret.idToken } : {}),
  } as OAuthCredential;
}

function resolvePersistedOAuthProfileSecrets(store: AuthProfileStore): AuthProfileStore {
  const profiles = Object.fromEntries(
    Object.entries(store.profiles).map(([profileId, credential]) => [
      profileId,
      credential.type === "oauth"
        ? resolvePersistedOAuthSecrets(credential, profileId)
        : credential,
    ]),
  ) as AuthProfileStore["profiles"];
  return {
    ...store,
    profiles,
  };
}

function collectPersistedOAuthProfileSecretIds(
  store: AuthProfileStore | AuthProfileSecretsStore,
): Set<string> {
  const ids = new Set<string>();
  for (const credential of Object.values(store.profiles)) {
    if (credential.type === "oauth" && isOAuthProfileSecretRef(credential.oauthRef)) {
      ids.add(credential.oauthRef.id);
    }
  }
  return ids;
}

export function removeDetachedOAuthProfileSecrets(params: {
  previousRaw: unknown;
  nextStore: AuthProfileSecretsStore;
}): void {
  const previousStore = coercePersistedAuthProfileStore(params.previousRaw);
  if (!previousStore) {
    return;
  }
  const previousIds = collectPersistedOAuthProfileSecretIds(previousStore);
  if (previousIds.size === 0) {
    return;
  }
  const nextIds = collectPersistedOAuthProfileSecretIds(params.nextStore);
  for (const id of previousIds) {
    if (nextIds.has(id)) {
      continue;
    }
    fs.rmSync(
      resolveOAuthProfileSecretPath({
        source: OAUTH_PROFILE_SECRET_REF_SOURCE,
        provider: "openai-codex",
        id,
      }),
      { force: true },
    );
  }
}

function buildPersistedAuthProfileFilePayload(params: {
  store: AuthProfileStore;
  raw: unknown;
  agentDir?: string;
}): AuthProfileSecretsStore & Partial<AuthProfileStore> {
  const payload = buildPersistedAuthProfileSecretsStore(params.store, undefined, {
    agentDir: params.agentDir,
  }) as AuthProfileSecretsStore & Partial<AuthProfileStore>;
  const state = coerceAuthProfileState(params.raw);
  return {
    ...payload,
    ...(state.order ? { order: state.order } : {}),
    ...(state.lastGood ? { lastGood: state.lastGood } : {}),
    ...(state.usageStats ? { usageStats: state.usageStats } : {}),
  };
}

function resolveAuthStoreLockPathSync(authPath: string): string {
  const resolved = path.resolve(authPath);
  const dir = path.dirname(resolved);
  fs.mkdirSync(dir, { recursive: true });
  try {
    return `${path.join(fs.realpathSync(dir), path.basename(resolved))}.lock`;
  } catch {
    return `${resolved}.lock`;
  }
}

function withAuthStoreRewriteLockSync(authPath: string, fn: () => void): boolean {
  const lockPath = resolveAuthStoreLockPathSync(authPath);
  let fd: number | undefined;
  try {
    fd = fs.openSync(lockPath, "wx", 0o600);
    fs.writeFileSync(
      fd,
      `${JSON.stringify({ pid: process.pid, createdAt: new Date().toISOString() }, null, 2)}\n`,
      "utf8",
    );
    fn();
    return true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "EEXIST") {
      return false;
    }
    throw err;
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // Best effort only.
      }
      try {
        fs.rmSync(lockPath, { force: true });
      } catch {
        // Best effort only.
      }
    }
  }
}

function rewritePersistedInlineOAuthSecrets(params: { authPath: string; agentDir?: string }): void {
  withAuthStoreRewriteLockSync(params.authPath, () => {
    const raw = loadJsonFile(params.authPath);
    const store = coercePersistedAuthProfileStore(raw);
    if (!store) {
      return;
    }
    const merged = {
      ...store,
      ...mergeAuthProfileState(
        coerceAuthProfileState(raw),
        loadPersistedAuthProfileState(params.agentDir),
      ),
    };
    if (!Object.values(merged.profiles).some(hasInlinePersistableOAuthSecrets)) {
      return;
    }
    saveJsonFile(
      params.authPath,
      buildPersistedAuthProfileFilePayload({ store: merged, raw, agentDir: params.agentDir }),
    );
  });
}

export function loadPersistedAuthProfileStore(
  agentDir?: string,
  options?: LoadPersistedAuthProfileStoreOptions,
): AuthProfileStore | null {
  const authPath = resolveAuthStorePath(agentDir);
  const raw = loadJsonFile(authPath);
  const store = coercePersistedAuthProfileStore(raw);
  if (!store) {
    return null;
  }
  const merged = {
    ...store,
    ...mergeAuthProfileState(coerceAuthProfileState(raw), loadPersistedAuthProfileState(agentDir)),
  };
  if (
    options?.rewriteInlineOAuthSecrets === true &&
    process.env.OPENCLAW_AUTH_STORE_READONLY !== "1" &&
    Object.values(merged.profiles).some(hasInlinePersistableOAuthSecrets)
  ) {
    try {
      rewritePersistedInlineOAuthSecrets({ authPath, agentDir });
    } catch (err) {
      log.warn("failed to rewrite inline oauth auth profile secrets", { err, authPath });
    }
  }
  return resolvePersistedOAuthProfileSecrets(merged);
}

export function loadLegacyAuthProfileStore(agentDir?: string): LegacyAuthStore | null {
  return coerceLegacyAuthStore(loadJsonFile(resolveLegacyAuthStorePath(agentDir)));
}
