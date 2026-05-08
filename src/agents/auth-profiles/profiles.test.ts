import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { resolveOAuthDir } from "../../config/paths.js";
import { AUTH_STORE_VERSION } from "./constants.js";
import { resolveAuthStorePath } from "./paths.js";
import { promoteAuthProfileInOrder } from "./profiles.js";
import {
  clearRuntimeAuthProfileStoreSnapshots,
  findPersistedAuthProfileCredential,
  loadAuthProfileStoreForRuntime,
  loadAuthProfileStoreWithoutExternalProfiles,
  saveAuthProfileStore,
} from "./store.js";
import type { AuthProfileStore } from "./types.js";

function readPersistedAgentTree(agentDir: string): string {
  const chunks: string[] = [];
  const visit = (dir: string): void => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const entryPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        visit(entryPath);
        continue;
      }
      if (entry.isFile()) {
        chunks.push(fs.readFileSync(entryPath, "utf8"));
      }
    }
  };
  visit(agentDir);
  return chunks.join("\n");
}

function readPersistedOAuthRefId(agentDir: string, profileId: string): string {
  const persisted = JSON.parse(fs.readFileSync(resolveAuthStorePath(agentDir), "utf8")) as {
    profiles: Record<string, { oauthRef?: { id?: string } }>;
  };
  const refId = persisted.profiles[profileId]?.oauthRef?.id;
  expect(refId).toEqual(expect.any(String));
  return String(refId);
}

function resolvePersistedOAuthSecretPath(refId: string): string {
  return path.join(resolveOAuthDir(), "auth-profiles", `${refId}.json`);
}

function resolveAuthStoreLockPath(authPath: string): string {
  return `${path.join(fs.realpathSync(path.dirname(authPath)), path.basename(authPath))}.lock`;
}

describe("promoteAuthProfileInOrder", () => {
  it("omits inline openai-codex oauth secrets from persisted auth profile files", () => {
    const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "openclaw-auth-profile-metadata-"));
    const agentDir = path.join(stateDir, "agents", "main", "agent");
    const previousStateDir = process.env.OPENCLAW_STATE_DIR;
    process.env.OPENCLAW_STATE_DIR = stateDir;
    try {
      fs.mkdirSync(agentDir, { recursive: true });
      const profileId = "openai-codex:default";
      const expires = Date.now() + 60 * 60 * 1000;
      saveAuthProfileStore(
        {
          version: AUTH_STORE_VERSION,
          profiles: {
            [profileId]: {
              type: "oauth",
              provider: "openai-codex",
              access: "local-access-token",
              refresh: "local-refresh-token",
              idToken: "local-id-token",
              expires,
              email: "dev@example.test",
              accountId: "acct-local",
              chatgptPlanType: "plus",
            },
          },
        },
        agentDir,
        { filterExternalAuthProfiles: false },
      );

      const persisted = JSON.parse(fs.readFileSync(resolveAuthStorePath(agentDir), "utf8")) as {
        profiles: Record<string, Record<string, unknown>>;
      };
      const credential = persisted.profiles[profileId];

      expect(credential).toMatchObject({
        type: "oauth",
        provider: "openai-codex",
        expires,
        email: "dev@example.test",
        accountId: "acct-local",
        chatgptPlanType: "plus",
        oauthRef: {
          source: "openclaw-credentials",
          provider: "openai-codex",
          id: expect.any(String),
        },
      });
      expect(credential).not.toHaveProperty("access");
      expect(credential).not.toHaveProperty("refresh");
      expect(credential).not.toHaveProperty("idToken");
      expect(JSON.stringify(persisted)).not.toContain("local-access-token");
      expect(JSON.stringify(persisted)).not.toContain("local-refresh-token");
      expect(JSON.stringify(persisted)).not.toContain("local-id-token");
      const persistedAgentTree = readPersistedAgentTree(agentDir);
      expect(persistedAgentTree).not.toContain("local-access-token");
      expect(persistedAgentTree).not.toContain("local-refresh-token");
      expect(persistedAgentTree).not.toContain("local-id-token");

      clearRuntimeAuthProfileStoreSnapshots();
      expect(
        loadAuthProfileStoreWithoutExternalProfiles(agentDir).profiles[profileId],
      ).toMatchObject({
        type: "oauth",
        provider: "openai-codex",
        access: "local-access-token",
        refresh: "local-refresh-token",
        idToken: "local-id-token",
      });
    } finally {
      if (previousStateDir === undefined) {
        delete process.env.OPENCLAW_STATE_DIR;
      } else {
        process.env.OPENCLAW_STATE_DIR = previousStateDir;
      }
      fs.rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it("preserves access-only openai-codex oauth credentials when persisting refs", () => {
    const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "openclaw-auth-profile-access-only-"));
    const agentDir = path.join(stateDir, "agents", "main", "agent");
    const previousStateDir = process.env.OPENCLAW_STATE_DIR;
    process.env.OPENCLAW_STATE_DIR = stateDir;
    try {
      fs.mkdirSync(agentDir, { recursive: true });
      const profileId = "openai-codex:default";
      const expires = Date.now() + 60 * 60 * 1000;
      saveAuthProfileStore(
        {
          version: AUTH_STORE_VERSION,
          profiles: {
            [profileId]: {
              type: "oauth",
              provider: "openai-codex",
              access: "access-only-token",
              expires,
            } as AuthProfileStore["profiles"][string],
          },
        },
        agentDir,
        { filterExternalAuthProfiles: false },
      );

      const persisted = JSON.parse(fs.readFileSync(resolveAuthStorePath(agentDir), "utf8")) as {
        profiles: Record<string, Record<string, unknown>>;
      };
      const credential = persisted.profiles[profileId];
      expect(credential).toMatchObject({
        type: "oauth",
        provider: "openai-codex",
        expires,
        oauthRef: {
          source: "openclaw-credentials",
          provider: "openai-codex",
          id: expect.any(String),
        },
      });
      expect(credential).not.toHaveProperty("access");
      expect(credential).not.toHaveProperty("refresh");
      expect(JSON.stringify(persisted)).not.toContain("access-only-token");

      clearRuntimeAuthProfileStoreSnapshots();
      expect(
        loadAuthProfileStoreWithoutExternalProfiles(agentDir).profiles[profileId],
      ).toMatchObject({
        type: "oauth",
        provider: "openai-codex",
        access: "access-only-token",
      });
    } finally {
      if (previousStateDir === undefined) {
        delete process.env.OPENCLAW_STATE_DIR;
      } else {
        process.env.OPENCLAW_STATE_DIR = previousStateDir;
      }
      fs.rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it("removes detached openai-codex oauth secrets when profiles are deleted", () => {
    const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "openclaw-auth-profile-delete-"));
    const agentDir = path.join(stateDir, "agents", "main", "agent");
    const previousStateDir = process.env.OPENCLAW_STATE_DIR;
    process.env.OPENCLAW_STATE_DIR = stateDir;
    try {
      fs.mkdirSync(agentDir, { recursive: true });
      const profileId = "openai-codex:default";
      saveAuthProfileStore(
        {
          version: AUTH_STORE_VERSION,
          profiles: {
            [profileId]: {
              type: "oauth",
              provider: "openai-codex",
              access: "delete-access-token",
              refresh: "delete-refresh-token",
              expires: Date.now() + 60 * 60 * 1000,
            },
          },
        },
        agentDir,
        { filterExternalAuthProfiles: false },
      );

      const persisted = JSON.parse(fs.readFileSync(resolveAuthStorePath(agentDir), "utf8")) as {
        profiles: Record<string, { oauthRef?: { id?: string } }>;
      };
      const refId = persisted.profiles[profileId]?.oauthRef?.id;
      expect(refId).toEqual(expect.any(String));
      const secretPath = resolvePersistedOAuthSecretPath(String(refId));
      expect(fs.readFileSync(secretPath, "utf8")).toContain("delete-access-token");

      saveAuthProfileStore(
        {
          version: AUTH_STORE_VERSION,
          profiles: {},
        },
        agentDir,
        { filterExternalAuthProfiles: false },
      );

      expect(fs.existsSync(secretPath)).toBe(false);
      expect(fs.readFileSync(resolveAuthStorePath(agentDir), "utf8")).not.toContain(profileId);
    } finally {
      if (previousStateDir === undefined) {
        delete process.env.OPENCLAW_STATE_DIR;
      } else {
        process.env.OPENCLAW_STATE_DIR = previousStateDir;
      }
      fs.rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it("regenerates openai-codex oauth refs for copied profile save targets", () => {
    const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "openclaw-auth-profile-copy-ref-"));
    const mainAgentDir = path.join(stateDir, "agents", "main", "agent");
    const copiedAgentDir = path.join(stateDir, "agents", "copied", "agent");
    const previousStateDir = process.env.OPENCLAW_STATE_DIR;
    process.env.OPENCLAW_STATE_DIR = stateDir;
    try {
      fs.mkdirSync(mainAgentDir, { recursive: true });
      fs.mkdirSync(copiedAgentDir, { recursive: true });
      const originalProfileId = "openai-codex:default";
      const copiedProfileId = "openai-codex:copied";
      saveAuthProfileStore(
        {
          version: AUTH_STORE_VERSION,
          profiles: {
            [originalProfileId]: {
              type: "oauth",
              provider: "openai-codex",
              access: "copy-access-token",
              refresh: "copy-refresh-token",
              expires: Date.now() + 60 * 60 * 1000,
              copyToAgents: true,
            },
          },
        },
        mainAgentDir,
        { filterExternalAuthProfiles: false },
      );

      const originalRefId = readPersistedOAuthRefId(mainAgentDir, originalProfileId);
      const originalCredential =
        loadAuthProfileStoreWithoutExternalProfiles(mainAgentDir).profiles[originalProfileId];
      expect(originalCredential?.type).toBe("oauth");
      if (!originalCredential || originalCredential.type !== "oauth") {
        throw new Error("expected original oauth credential");
      }
      saveAuthProfileStore(
        {
          version: AUTH_STORE_VERSION,
          profiles: {
            [copiedProfileId]: originalCredential,
          },
        },
        copiedAgentDir,
        { filterExternalAuthProfiles: false },
      );

      const copiedRefId = readPersistedOAuthRefId(copiedAgentDir, copiedProfileId);
      expect(copiedRefId).not.toBe(originalRefId);
      const originalSecretPath = resolvePersistedOAuthSecretPath(originalRefId);
      const copiedSecretPath = resolvePersistedOAuthSecretPath(copiedRefId);
      expect(fs.readFileSync(copiedSecretPath, "utf8")).toContain("copy-access-token");

      saveAuthProfileStore(
        {
          version: AUTH_STORE_VERSION,
          profiles: {},
        },
        mainAgentDir,
        { filterExternalAuthProfiles: false },
      );

      expect(fs.existsSync(originalSecretPath)).toBe(false);
      expect(fs.existsSync(copiedSecretPath)).toBe(true);
      clearRuntimeAuthProfileStoreSnapshots();
      expect(
        loadAuthProfileStoreWithoutExternalProfiles(copiedAgentDir).profiles[copiedProfileId],
      ).toMatchObject({
        type: "oauth",
        provider: "openai-codex",
        access: "copy-access-token",
        refresh: "copy-refresh-token",
      });
    } finally {
      if (previousStateDir === undefined) {
        delete process.env.OPENCLAW_STATE_DIR;
      } else {
        process.env.OPENCLAW_STATE_DIR = previousStateDir;
      }
      fs.rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it("does not rewrite inline openai-codex oauth secrets from read-only lookup paths", () => {
    const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "openclaw-auth-profile-readonly-"));
    const agentDir = path.join(stateDir, "agents", "main", "agent");
    const previousStateDir = process.env.OPENCLAW_STATE_DIR;
    const previousReadOnly = process.env.OPENCLAW_AUTH_STORE_READONLY;
    process.env.OPENCLAW_STATE_DIR = stateDir;
    try {
      fs.mkdirSync(agentDir, { recursive: true });
      const profileId = "openai-codex:default";
      const expires = Date.now() + 60 * 60 * 1000;
      fs.writeFileSync(
        resolveAuthStorePath(agentDir),
        `${JSON.stringify(
          {
            version: AUTH_STORE_VERSION,
            profiles: {
              [profileId]: {
                type: "oauth",
                provider: "openai-codex",
                access: "readonly-access-token",
                refresh: "readonly-refresh-token",
                expires,
              },
            },
          },
          null,
          2,
        )}\n`,
      );
      const before = fs.readFileSync(resolveAuthStorePath(agentDir), "utf8");

      expect(findPersistedAuthProfileCredential({ agentDir, profileId })).toMatchObject({
        type: "oauth",
        provider: "openai-codex",
        access: "readonly-access-token",
        refresh: "readonly-refresh-token",
      });
      expect(fs.readFileSync(resolveAuthStorePath(agentDir), "utf8")).toBe(before);

      process.env.OPENCLAW_AUTH_STORE_READONLY = "1";
      clearRuntimeAuthProfileStoreSnapshots();
      expect(
        loadAuthProfileStoreForRuntime(agentDir, { externalCli: { mode: "none" } }).profiles[
          profileId
        ],
      ).toMatchObject({
        type: "oauth",
        provider: "openai-codex",
        access: "readonly-access-token",
        refresh: "readonly-refresh-token",
      });
      expect(fs.readFileSync(resolveAuthStorePath(agentDir), "utf8")).toBe(before);
    } finally {
      if (previousStateDir === undefined) {
        delete process.env.OPENCLAW_STATE_DIR;
      } else {
        process.env.OPENCLAW_STATE_DIR = previousStateDir;
      }
      if (previousReadOnly === undefined) {
        delete process.env.OPENCLAW_AUTH_STORE_READONLY;
      } else {
        process.env.OPENCLAW_AUTH_STORE_READONLY = previousReadOnly;
      }
      fs.rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it("rewrites existing inline openai-codex oauth secrets during runtime load", () => {
    const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "openclaw-auth-profile-rewrite-"));
    const agentDir = path.join(stateDir, "agents", "main", "agent");
    const previousStateDir = process.env.OPENCLAW_STATE_DIR;
    process.env.OPENCLAW_STATE_DIR = stateDir;
    try {
      fs.mkdirSync(agentDir, { recursive: true });
      const profileId = "openai-codex:default";
      const expires = Date.now() + 60 * 60 * 1000;
      fs.writeFileSync(
        resolveAuthStorePath(agentDir),
        `${JSON.stringify(
          {
            version: AUTH_STORE_VERSION,
            profiles: {
              [profileId]: {
                type: "oauth",
                provider: "openai-codex",
                access: "existing-access-token",
                refresh: "existing-refresh-token",
                idToken: "existing-id-token",
                expires,
                accountId: "acct-existing",
              },
            },
            order: {
              "openai-codex": [profileId],
            },
          },
          null,
          2,
        )}\n`,
      );

      expect(
        loadAuthProfileStoreForRuntime(agentDir, { externalCli: { mode: "none" } }).profiles[
          profileId
        ],
      ).toMatchObject({
        type: "oauth",
        provider: "openai-codex",
        access: "existing-access-token",
        refresh: "existing-refresh-token",
        idToken: "existing-id-token",
      });

      const persisted = JSON.parse(fs.readFileSync(resolveAuthStorePath(agentDir), "utf8")) as {
        profiles: Record<string, Record<string, unknown>>;
        order?: Record<string, string[]>;
      };
      const credential = persisted.profiles[profileId];
      expect(credential).toMatchObject({
        type: "oauth",
        provider: "openai-codex",
        expires,
        accountId: "acct-existing",
        oauthRef: {
          source: "openclaw-credentials",
          provider: "openai-codex",
          id: expect.any(String),
        },
      });
      expect(persisted.order?.["openai-codex"]).toEqual([profileId]);
      expect(credential).not.toHaveProperty("access");
      expect(credential).not.toHaveProperty("refresh");
      expect(credential).not.toHaveProperty("idToken");
      const persistedAgentTree = readPersistedAgentTree(agentDir);
      expect(persistedAgentTree).not.toContain("existing-access-token");
      expect(persistedAgentTree).not.toContain("existing-refresh-token");
      expect(persistedAgentTree).not.toContain("existing-id-token");

      clearRuntimeAuthProfileStoreSnapshots();
      expect(
        loadAuthProfileStoreWithoutExternalProfiles(agentDir).profiles[profileId],
      ).toMatchObject({
        type: "oauth",
        provider: "openai-codex",
        access: "existing-access-token",
        refresh: "existing-refresh-token",
        idToken: "existing-id-token",
      });
    } finally {
      if (previousStateDir === undefined) {
        delete process.env.OPENCLAW_STATE_DIR;
      } else {
        process.env.OPENCLAW_STATE_DIR = previousStateDir;
      }
      fs.rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it("does not rewrite inline openai-codex oauth secrets while the auth store lock is held", () => {
    const stateDir = fs.mkdtempSync(
      path.join(os.tmpdir(), "openclaw-auth-profile-locked-rewrite-"),
    );
    const agentDir = path.join(stateDir, "agents", "main", "agent");
    const previousStateDir = process.env.OPENCLAW_STATE_DIR;
    process.env.OPENCLAW_STATE_DIR = stateDir;
    let lockFd: number | undefined;
    try {
      fs.mkdirSync(agentDir, { recursive: true });
      const profileId = "openai-codex:default";
      const authPath = resolveAuthStorePath(agentDir);
      const expires = Date.now() + 60 * 60 * 1000;
      fs.writeFileSync(
        authPath,
        `${JSON.stringify(
          {
            version: AUTH_STORE_VERSION,
            profiles: {
              [profileId]: {
                type: "oauth",
                provider: "openai-codex",
                access: "locked-access-token",
                refresh: "locked-refresh-token",
                expires,
              },
            },
          },
          null,
          2,
        )}\n`,
      );
      const before = fs.readFileSync(authPath, "utf8");
      const lockPath = resolveAuthStoreLockPath(authPath);
      lockFd = fs.openSync(lockPath, "wx", 0o600);
      fs.writeFileSync(
        lockFd,
        `${JSON.stringify({ pid: process.pid, createdAt: new Date().toISOString() }, null, 2)}\n`,
        "utf8",
      );

      expect(
        loadAuthProfileStoreForRuntime(agentDir, { externalCli: { mode: "none" } }).profiles[
          profileId
        ],
      ).toMatchObject({
        type: "oauth",
        provider: "openai-codex",
        access: "locked-access-token",
        refresh: "locked-refresh-token",
      });

      expect(fs.readFileSync(authPath, "utf8")).toBe(before);
    } finally {
      if (lockFd !== undefined) {
        fs.closeSync(lockFd);
        fs.rmSync(resolveAuthStoreLockPath(resolveAuthStorePath(agentDir)), { force: true });
      }
      if (previousStateDir === undefined) {
        delete process.env.OPENCLAW_STATE_DIR;
      } else {
        process.env.OPENCLAW_STATE_DIR = previousStateDir;
      }
      fs.rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it("moves a relogin profile to the front of an existing per-agent provider order", async () => {
    const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "openclaw-auth-order-promote-"));
    const agentDir = path.join(stateDir, "agents", "main", "agent");
    const previousStateDir = process.env.OPENCLAW_STATE_DIR;
    process.env.OPENCLAW_STATE_DIR = stateDir;
    try {
      fs.mkdirSync(agentDir, { recursive: true });
      const newProfileId = "openai-codex:bunsthedev@gmail.com";
      const staleProfileId = "openai-codex:val@viewdue.ai";
      saveAuthProfileStore(
        {
          version: AUTH_STORE_VERSION,
          profiles: {
            [newProfileId]: {
              type: "oauth",
              provider: "openai-codex",
              access: "new-access",
              refresh: "new-refresh",
              expires: Date.now() + 60 * 60 * 1000,
            },
            [staleProfileId]: {
              type: "oauth",
              provider: "openai-codex",
              access: "stale-access",
              refresh: "stale-refresh",
              expires: Date.now() + 30 * 60 * 1000,
            },
          },
          order: {
            "openai-codex": [staleProfileId],
          },
        },
        agentDir,
      );

      const updated = await promoteAuthProfileInOrder({
        agentDir,
        provider: "openai-codex",
        profileId: newProfileId,
      });

      expect(updated?.order?.["openai-codex"]).toEqual([newProfileId, staleProfileId]);
      expect(loadAuthProfileStoreForRuntime(agentDir).order?.["openai-codex"]).toEqual([
        newProfileId,
        staleProfileId,
      ]);
    } finally {
      if (previousStateDir === undefined) {
        delete process.env.OPENCLAW_STATE_DIR;
      } else {
        process.env.OPENCLAW_STATE_DIR = previousStateDir;
      }
      fs.rmSync(stateDir, { recursive: true, force: true });
    }
  });
});
