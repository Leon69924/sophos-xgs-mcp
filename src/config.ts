// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Leon

// Config from ~/.config/sophos-xgs/
//
// config.json holds named firewall profiles plus the persisted active profile:
//   {
//     "activeProfile": "hq",
//     "profiles": {
//       "hq": { "host": "...", "port": "4444", "username": "admin", "description": "..." }
//     }
//   }
// Each profile reads its password from credentials-<profile> (mode 0600).
// SOPHOS_HOST/SOPHOS_USERNAME/SOPHOS_PASSWORD env vars override the file entirely
// (ephemeral "env" profile); profile switching is disabled then.

import { readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

export const CONFIG_DIR = join(homedir(), ".config", "sophos-xgs");
export const CONFIG_PATH = join(CONFIG_DIR, "config.json");

export interface ProfileConfig {
  host: string;
  port: string;
  username: string;
  description?: string;
}

export interface SophosConfig {
  activeProfile: string;
  profiles: Record<string, ProfileConfig>;
}

export function envProfile(): ProfileConfig | null {
  const host = process.env.SOPHOS_HOST;
  const username = process.env.SOPHOS_USERNAME;
  if (host && username) {
    return { host, port: process.env.SOPHOS_PORT || "4444", username };
  }
  return null;
}

export function loadConfigFile(): SophosConfig {
  let raw: string;
  try {
    raw = readFileSync(CONFIG_PATH, "utf-8");
  } catch {
    throw new Error(
      `No config: set SOPHOS_HOST/SOPHOS_USERNAME env vars or create ${CONFIG_PATH}`
    );
  }
  const cfg = JSON.parse(raw) as SophosConfig;
  if (
    !cfg.profiles ||
    typeof cfg.profiles !== "object" ||
    Object.keys(cfg.profiles).length === 0
  ) {
    throw new Error(
      `Invalid config: ${CONFIG_PATH} must contain {"activeProfile": "<name>", "profiles": {"<name>": {host, port, username}}}`
    );
  }
  if (!cfg.activeProfile || !cfg.profiles[cfg.activeProfile]) {
    throw new Error(
      `Invalid config: activeProfile "${cfg.activeProfile}" is not one of: ${Object.keys(cfg.profiles).join(", ")}`
    );
  }
  return cfg;
}

export function activeProfile(): { name: string; profile: ProfileConfig } {
  const env = envProfile();
  if (env) return { name: "env", profile: env };
  const cfg = loadConfigFile();
  return { name: cfg.activeProfile, profile: cfg.profiles[cfg.activeProfile] };
}

export function loadPassword(profileName: string): string {
  if (process.env.SOPHOS_PASSWORD) return process.env.SOPHOS_PASSWORD;
  const credentialsPath = join(CONFIG_DIR, `credentials-${profileName}`);
  try {
    return readFileSync(credentialsPath, "utf-8").trim();
  } catch {
    throw new Error(
      `No password: set SOPHOS_PASSWORD env var or create ${credentialsPath}`
    );
  }
}

export function setActiveProfile(name: string): ProfileConfig {
  if (envProfile()) {
    throw new Error(
      "SOPHOS_HOST/SOPHOS_USERNAME env override is active — unset the env vars to use config profiles"
    );
  }
  const cfg = loadConfigFile();
  if (!cfg.profiles[name]) {
    throw new Error(
      `Unknown profile "${name}". Available: ${Object.keys(cfg.profiles).join(", ")}`
    );
  }
  cfg.activeProfile = name;
  writeFileSync(CONFIG_PATH, JSON.stringify(cfg, null, 2) + "\n", { mode: 0o600 });
  return cfg.profiles[name];
}

/** Write tools only register when this is set — see README "Write access". */
export function writeEnabled(): boolean {
  return process.env.SOPHOS_ENABLE_WRITE === "1";
}
