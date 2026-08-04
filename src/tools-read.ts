// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Leon

import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

import { apiGet } from "./client.js";
import { activeProfile, envProfile, loadConfigFile, setActiveProfile } from "./config.js";
import { ENTITY_TOOLS } from "./entities.js";
import { dataResult, textResult, wrapTool } from "./result.js";
import { FILTER_OPERATORS } from "./xml.js";

const READ_ONLY = { readOnlyHint: true, destructiveHint: false, openWorldHint: true } as const;

/** Entities exposed through a by-name lookup tool. */
const LOOKUP_TOOLS = [
  { name: "get_firewall_rule", description: "Get a specific firewall rule by name", entity: "FirewallRule" },
  { name: "get_ip_host", description: "Get a specific IP host by name", entity: "IPHost" },
  { name: "get_zone", description: "Get a specific zone by name", entity: "Zone" },
  { name: "get_interface", description: "Get a specific network interface by name", entity: "Interface" },
  // Plural, like list_services — see the note in entities.ts.
  { name: "get_service", description: "Get a specific service definition by name", entity: "Services" },
];

/** Entities exposed through a name-pattern search tool. */
const SEARCH_TOOLS = [
  { name: "search_ip_hosts", description: "Search IP hosts by name pattern", entity: "IPHost" },
  { name: "search_firewall_rules", description: "Search firewall rules by name pattern", entity: "FirewallRule" },
];

export function registerReadTools(server: McpServer): void {
  for (const tool of ENTITY_TOOLS) {
    server.registerTool(
      tool.name,
      { description: tool.description, annotations: READ_ONLY },
      wrapTool(async () => dataResult(await apiGet(tool.entity)))
    );
  }

  for (const tool of LOOKUP_TOOLS) {
    server.registerTool(
      tool.name,
      {
        description: tool.description,
        inputSchema: { name: z.string().describe("Exact name of the object") },
        annotations: READ_ONLY,
      },
      wrapTool(async ({ name }) =>
        dataResult(await apiGet(tool.entity, { key: "Name", operator: "=", value: name }))
      )
    );
  }

  for (const tool of SEARCH_TOOLS) {
    server.registerTool(
      tool.name,
      {
        description: tool.description,
        inputSchema: { pattern: z.string().describe("Name substring to search for") },
        annotations: READ_ONLY,
      },
      wrapTool(async ({ pattern }) =>
        dataResult(await apiGet(tool.entity, { key: "Name", operator: "like", value: pattern }))
      )
    );
  }

  server.registerTool(
    "get_active_profile",
    {
      description:
        "Show which firewall profile is currently active. The active profile persists across sessions — always verify before interpreting results as belonging to a specific firewall.",
      annotations: READ_ONLY,
    },
    wrapTool(async () => {
      const { name, profile } = activeProfile();
      return dataResult({ active: name, host: profile.host, username: profile.username });
    })
  );

  server.registerTool(
    "list_profiles",
    {
      description:
        "List all configured firewall profiles with host and username; marks the active one",
      annotations: READ_ONLY,
    },
    wrapTool(async () => {
      if (envProfile()) {
        return textResult(
          "SOPHOS_HOST/SOPHOS_USERNAME env override is active — config profiles are ignored for this process."
        );
      }
      const cfg = loadConfigFile();
      return dataResult(
        Object.entries(cfg.profiles).map(([name, profile]) => ({
          name,
          host: profile.host,
          port: profile.port,
          username: profile.username,
          description: profile.description,
          active: name === cfg.activeProfile,
        }))
      );
    })
  );

  server.registerTool(
    "switch_profile",
    {
      description:
        "Switch the active firewall profile. Persists to config.json — ALL subsequent tool calls (in every session) target the new profile until switched back.",
      inputSchema: { name: z.string().describe("Profile name (see list_profiles)") },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
    },
    wrapTool(async ({ name }) => {
      const profile = setActiveProfile(name);
      return textResult(`Active profile: ${name} (${profile.host}, user ${profile.username})`);
    })
  );

  server.registerTool(
    "raw_api_query",
    {
      description: "Execute a raw API GET query for any entity (advanced usage)",
      inputSchema: {
        entity: z.string().describe("XML entity name (e.g. FirewallRule, IPHost, Zone)"),
        filter_key: z.string().optional().describe("Field to filter on, e.g. Name"),
        filter_operator: z
          .enum(FILTER_OPERATORS)
          .optional()
          .describe("Comparison operator; defaults to '=' when a filter value is given"),
        filter_value: z.string().optional().describe("Value to compare against"),
      },
      annotations: READ_ONLY,
    },
    wrapTool(async ({ entity, filter_key, filter_operator, filter_value }) => {
      if ((filter_key === undefined) !== (filter_value === undefined)) {
        throw new Error("filter_key and filter_value must be given together");
      }
      const filter =
        filter_key !== undefined && filter_value !== undefined
          ? { key: filter_key, operator: filter_operator ?? "=", value: filter_value }
          : undefined;
      return dataResult(await apiGet(entity, filter));
    })
  );
}
