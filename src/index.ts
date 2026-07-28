#!/usr/bin/env node

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Leon

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { XMLParser } from "fast-xml-parser";
import { z } from "zod";
import { readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

// --- Config from ~/.config/sophos-xgs/ ---
//
// config.json holds named firewall profiles plus the persisted active profile:
//   {
//     "activeProfile": "hq",
//     "profiles": {
//       "hq": { "host": "...", "port": "4444", "username": "admin", "description": "..." }
//     }
//   }
// Each profile reads its password from credentials-<profile> (mode 0600).
// SOPHOS_HOST/SOPHOS_USERNAME/SOPHOS_PASSWORD env vars override the file
// entirely (ephemeral "env" profile); profile switching is disabled then.

const CONFIG_DIR = join(homedir(), ".config", "sophos-xgs");
const CONFIG_PATH = join(CONFIG_DIR, "config.json");

interface ProfileConfig {
  host: string;
  port: string;
  username: string;
  description?: string;
}

interface SophosConfig {
  activeProfile: string;
  profiles: Record<string, ProfileConfig>;
}

function envProfile(): ProfileConfig | null {
  const host = process.env.SOPHOS_HOST;
  const username = process.env.SOPHOS_USERNAME;
  if (host && username) {
    return { host, port: process.env.SOPHOS_PORT || "4444", username };
  }
  return null;
}

function loadConfigFile(): SophosConfig {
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

function activeProfile(): { name: string; profile: ProfileConfig } {
  const env = envProfile();
  if (env) return { name: "env", profile: env };
  const cfg = loadConfigFile();
  return { name: cfg.activeProfile, profile: cfg.profiles[cfg.activeProfile] };
}

function loadPassword(profileName: string): string {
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

// --- XML Security ---

function escapeXml(str: string): string {
  return str.replace(/[<>&"']/g, (c) => {
    switch (c) {
      case "<": return "&lt;";
      case ">": return "&gt;";
      case "&": return "&amp;";
      case '"': return "&quot;";
      case "'": return "&apos;";
      default: return c;
    }
  });
}

function sanitizeError(error: unknown): string {
  const msg = error instanceof Error ? error.message : String(error);
  // Strip anything that looks like XML credentials from error messages
  return msg.replace(/<Password>[^<]*<\/Password>/gi, "<Password>***</Password>")
    .replace(/<Username>[^<]*<\/Username>/gi, "<Username>***</Username>")
    .replace(/reqxml=[^&\s]*/gi, "reqxml=[redacted]");
}

const VALID_ENTITY_PATTERN = /^[A-Za-z][A-Za-z0-9]*$/;

function validateEntityName(entity: string): string {
  if (!VALID_ENTITY_PATTERN.test(entity)) {
    throw new Error(`Invalid entity name: "${entity}" — must be alphanumeric`);
  }
  return entity;
}

// --- Sophos XGS API Client ---

const xmlParser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: "@_",
  textNodeName: "#text",
  isArray: (name) => {
    // Entities that should always be arrays even when single result
    const arrayTags = [
      "FirewallRule",
      "IPHost",
      "IPHostGroup",
      "FQDNHost",
      "FQDNHostGroup",
      "Service",
      "ServiceGroup",
      "Zone",
      "Interface",
      "Vlan",
      "AclRule",
      "IPS",
      "WebFilterPolicy",
      "URLGroup",
      "User",
      "AdminProfile",
      "Syslog",
      "Notification",
      "NotificationList",
      "SNMPv3User",
      "FirewallRuleGroup",
      "UserActivity",
      "NATRule",
      "SMTPPolicy",
      "SSLVPNPolicy",
      "SDWANPolicyRoute",
      "SDWANProfile",
      "GatewayHost",
      "DHCPServer",
      "MACHost",
      "UnicastRoute",
      "SSLTLSInspectionRule",
      "DecryptionProfile",
      "WebFilterException",
      "DNSRequestRoute",
      "DNSHostEntry",
      "Schedule",
      "AccessTimePolicy",
      "SurfingQuotaPolicy",
      "DataTransferPolicy",
      "LocalServiceACL",
      "Alias",
      "LAG",
      "RouterAdvertisement",
    ];
    return arrayTags.includes(name);
  },
});

async function sophosApiGet(
  entity: string,
  filter?: { key: string; criteria: string }
): Promise<unknown> {
  const { name: profileName, profile: config } = activeProfile();
  const password = loadPassword(profileName);

  const safeEntity = validateEntityName(entity);

  let getXml: string;
  if (filter) {
    const safeKey = escapeXml(filter.key);
    const safeCriteria = escapeXml(filter.criteria);
    getXml = `<Get><${safeEntity}><Filter><key name="${safeKey}" criteria="${safeCriteria}"/></Filter></${safeEntity}></Get>`;
  } else {
    getXml = `<Get><${safeEntity}/></Get>`;
  }

  const safeUsername = escapeXml(config.username);
  const safePassword = escapeXml(password);
  const reqxml = `<Request><Login><Username>${safeUsername}</Username><Password>${safePassword}</Password></Login>${getXml}</Request>`;

  const url = `https://${config.host}:${config.port}/webconsole/APIController`;

  // Sophos appliances use self-signed certificates.
  // Create a per-request TLS agent instead of disabling verification globally.
  const { Agent } = await import("node:https");
  const agent = new Agent({ rejectUnauthorized: false });

  let xml: string;

  try {
    const { default: https } = await import("node:https");
    xml = await new Promise<string>((resolve, reject) => {
      const body = `reqxml=${encodeURIComponent(reqxml)}`;
      const req = https.request(
        url,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            "Content-Length": Buffer.byteLength(body),
          },
          agent,
        },
        (res) => {
          if (res.statusCode && (res.statusCode < 200 || res.statusCode >= 300)) {
            reject(new Error(`HTTP ${res.statusCode}: ${res.statusMessage}`));
            return;
          }
          const chunks: Buffer[] = [];
          res.on("data", (chunk) => chunks.push(chunk));
          res.on("end", () => resolve(Buffer.concat(chunks).toString("utf-8")));
          res.on("error", reject);
        }
      );
      req.on("error", (err) =>
        reject(new Error(`Connection failed: ${err.message}`))
      );
      req.write(body);
      req.end();
    });
  } finally {
    agent.destroy();
  }

  const parsed = xmlParser.parse(xml);

  const resp = parsed.Response;
  if (!resp) {
    throw new Error("Invalid API response");
  }

  if (resp.Login?.status !== "Authentication Successful") {
    throw new Error(`Auth failed: ${resp.Login?.status || "Unknown error"}`);
  }

  // Return the entity data (or empty message if not found)
  if (resp[entity]) {
    return resp[entity];
  }

  // Check for Status message (e.g. "No. of records Zero.")
  if (resp.Status) {
    return { message: resp.Status["#text"] || resp.Status };
  }

  return { message: "No data returned" };
}

// --- MCP Server ---

const server = new McpServer({
  name: "sophos-xgs",
  version: "1.0.0",
});

// Tool definitions: [toolName, description, entity, hasFilter]
const entityTools: Array<{
  name: string;
  description: string;
  entity: string;
}> = [
  {
    name: "list_firewall_rules",
    description: "List all firewall rules with zones, actions, and status",
    entity: "FirewallRule",
  },
  {
    name: "list_firewall_rule_groups",
    description: "List firewall rule groups",
    entity: "FirewallRuleGroup",
  },
  {
    name: "list_ip_hosts",
    description: "List all IP host objects (addresses, networks, ranges)",
    entity: "IPHost",
  },
  {
    name: "list_ip_host_groups",
    description: "List IP host groups",
    entity: "IPHostGroup",
  },
  {
    name: "list_fqdn_hosts",
    description: "List FQDN (domain name) host objects",
    entity: "FQDNHost",
  },
  {
    name: "list_fqdn_host_groups",
    description: "List FQDN host groups",
    entity: "FQDNHostGroup",
  },
  {
    name: "list_services",
    description: "List service definitions (ports and protocols)",
    entity: "Service",
  },
  {
    name: "list_service_groups",
    description: "List service groups",
    entity: "ServiceGroup",
  },
  {
    name: "list_zones",
    description: "List network zones and their configurations",
    entity: "Zone",
  },
  {
    name: "list_interfaces",
    description: "List network interfaces and their configurations",
    entity: "Interface",
  },
  {
    name: "list_vlans",
    description: "List VLAN configurations",
    entity: "Vlan",
  },
  {
    name: "list_acl_rules",
    description:
      "List local service ACL rules (device access control)",
    entity: "AclRule",
  },
  {
    name: "list_dns_forwarders",
    description: "List DNS forwarder configurations",
    entity: "DNS",
  },
  {
    name: "list_ips_policies",
    description: "List Intrusion Prevention System (IPS) policies",
    entity: "IPS",
  },
  {
    name: "list_web_filter_policies",
    description: "List web filter policies",
    entity: "WebFilterPolicy",
  },
  {
    name: "list_url_groups",
    description: "List URL groups used in web filtering",
    entity: "URLGroup",
  },
  {
    name: "list_users",
    description: "List user accounts",
    entity: "User",
  },
  {
    name: "list_admin_profiles",
    description: "List administrator profiles and their permissions",
    entity: "AdminProfile",
  },
  {
    name: "get_admin_settings",
    description:
      "Get admin settings (hostname, web admin, login security, password complexity)",
    entity: "AdminSettings",
  },
  {
    name: "get_admin_authen",
    description: "Get admin authentication settings",
    entity: "AdminAuthen",
  },
  {
    name: "list_syslog_servers",
    description: "List configured syslog servers",
    entity: "Syslog",
  },
  {
    name: "list_notifications",
    description: "List notification configurations",
    entity: "Notification",
  },
  {
    name: "get_backup_config",
    description: "Get backup configuration settings",
    entity: "Backup",
  },
  {
    name: "get_reports_retention",
    description: "Get reports data retention settings",
    entity: "Retention",
  },
  {
    name: "list_snmpv3_users",
    description: "List SNMPv3 user configurations",
    entity: "SNMPv3User",
  },
  {
    name: "get_user_activity",
    description: "Get user activity/session information",
    entity: "UserActivity",
  },
  {
    name: "list_nat_rules",
    description: "List NAT rules (DNAT, SNAT, MASQ, loopback, reflexive)",
    entity: "NATRule",
  },
  {
    name: "list_smtp_policies",
    description:
      "List SMTP email policies per domain (spam protection, malware scanning, file type filters, routing)",
    entity: "SMTPPolicy",
  },
  {
    name: "list_sslvpn_policies",
    description:
      "List SSL VPN tunnel policies (members, permitted networks, gateway settings)",
    entity: "SSLVPNPolicy",
  },
  {
    name: "list_vpn_ipsec_connections",
    description:
      "List IPsec VPN connections (site-to-site, host-to-host, tunnel interfaces, status)",
    entity: "VPNIPSecConnection",
  },
  {
    name: "list_sdwan_policy_routes",
    description:
      "List SD-WAN policy routes (source/destination network mappings, profiles)",
    entity: "SDWANPolicyRoute",
  },
  {
    name: "list_sdwan_profiles",
    description: "List SD-WAN profiles (gateway preferences, health checks, SLA settings)",
    entity: "SDWANProfile",
  },
  {
    name: "list_gateway_hosts",
    description: "List WAN gateway hosts (interfaces, health check, monitoring)",
    entity: "GatewayHost",
  },
  {
    name: "list_dhcp_servers",
    description: "List DHCP server scopes (IP ranges, DNS, lease times, options)",
    entity: "DHCPServer",
  },
  {
    name: "list_mac_hosts",
    description: "List MAC address host objects",
    entity: "MACHost",
  },
  {
    name: "list_static_routes",
    description: "List static/unicast routes",
    entity: "UnicastRoute",
  },
  {
    name: "list_ssl_tls_inspection_rules",
    description: "List SSL/TLS inspection rules (decrypt/do not decrypt actions)",
    entity: "SSLTLSInspectionRule",
  },
  {
    name: "get_ssl_tls_inspection_settings",
    description: "Get SSL/TLS inspection engine settings (CA, TLS versions)",
    entity: "SSLTLSInspectionSettings",
  },
  {
    name: "list_decryption_profiles",
    description: "List decryption profiles (cipher settings, certificate validation)",
    entity: "DecryptionProfile",
  },
  {
    name: "list_web_filter_exceptions",
    description: "List web filter exceptions (URL regex, scan bypass rules)",
    entity: "WebFilterException",
  },
  {
    name: "list_gateway_configurations",
    description: "List WAN gateway configurations (failover, health checks)",
    entity: "GatewayConfiguration",
  },
  {
    name: "list_dns_request_routes",
    description: "List DNS request routes (conditional forwarding)",
    entity: "DNSRequestRoute",
  },
  {
    name: "list_dns_host_entries",
    description: "List DNS host entries (local DNS records)",
    entity: "DNSHostEntry",
  },
  {
    name: "list_schedules",
    description: "List time schedule profiles",
    entity: "Schedule",
  },
  {
    name: "list_access_time_policies",
    description: "List access time policies (internet access time restrictions)",
    entity: "AccessTimePolicy",
  },
  {
    name: "list_surfing_quota_policies",
    description: "List surfing quota policies (time-based internet quotas)",
    entity: "SurfingQuotaPolicy",
  },
  {
    name: "list_data_transfer_policies",
    description: "List data transfer policies (bandwidth quotas)",
    entity: "DataTransferPolicy",
  },
  {
    name: "get_captive_portal",
    description: "Get default captive portal template and settings",
    entity: "DefaultCaptivePortal",
  },
  {
    name: "list_local_service_acl",
    description: "List local service ACL rules (device access from WAN/zones)",
    entity: "LocalServiceACL",
  },
  {
    name: "list_interface_aliases",
    description: "List interface aliases (additional IPs on interfaces)",
    entity: "Alias",
  },
  {
    name: "list_lag_interfaces",
    description: "List link aggregation group (LAG) interfaces",
    entity: "LAG",
  },
  {
    name: "list_router_advertisements",
    description: "List IPv6 router advertisement servers",
    entity: "RouterAdvertisement",
  },
  {
    name: "get_pim_settings",
    description: "Get PIM-SM dynamic multicast routing settings",
    entity: "PIMDynamicRouting",
  },
  {
    name: "get_time_settings",
    description: "Get timezone and NTP server settings",
    entity: "Time",
  },
  {
    name: "get_backup_restore_settings",
    description: "Get scheduled backup configuration (frequency, destination)",
    entity: "BackupRestore",
  },
];

// Register simple list/get tools (no parameters)
for (const tool of entityTools) {
  server.tool(tool.name, tool.description, async () => {
    try {
      const result = await sophosApiGet(tool.entity);
      return {
        content: [
          {
            type: "text" as const,
            text: JSON.stringify(result, null, 2),
          },
        ],
      };
    } catch (error) {
      return {
        content: [
          {
            type: "text" as const,
            text: `Error: ${sanitizeError(error)}`,
          },
        ],
        isError: true,
      };
    }
  });
}

// Register filtered query tools
server.tool(
  "get_firewall_rule",
  "Get a specific firewall rule by name",
  { name: z.string().describe("Exact name of the firewall rule") },
  async ({ name }) => {
    try {
      const result = await sophosApiGet("FirewallRule", {
        key: "Name",
        criteria: `=${name}`,
      });
      return {
        content: [{ type: "text" as const, text: JSON.stringify(result, null, 2) }],
      };
    } catch (error) {
      return {
        content: [
          {
            type: "text" as const,
            text: `Error: ${sanitizeError(error)}`,
          },
        ],
        isError: true,
      };
    }
  }
);

server.tool(
  "get_ip_host",
  "Get a specific IP host by name",
  { name: z.string().describe("Exact name of the IP host") },
  async ({ name }) => {
    try {
      const result = await sophosApiGet("IPHost", {
        key: "Name",
        criteria: `=${name}`,
      });
      return {
        content: [{ type: "text" as const, text: JSON.stringify(result, null, 2) }],
      };
    } catch (error) {
      return {
        content: [
          {
            type: "text" as const,
            text: `Error: ${sanitizeError(error)}`,
          },
        ],
        isError: true,
      };
    }
  }
);

server.tool(
  "get_zone",
  "Get a specific zone by name",
  { name: z.string().describe("Exact name of the zone") },
  async ({ name }) => {
    try {
      const result = await sophosApiGet("Zone", {
        key: "Name",
        criteria: `=${name}`,
      });
      return {
        content: [{ type: "text" as const, text: JSON.stringify(result, null, 2) }],
      };
    } catch (error) {
      return {
        content: [
          {
            type: "text" as const,
            text: `Error: ${sanitizeError(error)}`,
          },
        ],
        isError: true,
      };
    }
  }
);

server.tool(
  "get_interface",
  "Get a specific network interface by name",
  { name: z.string().describe("Exact name of the interface") },
  async ({ name }) => {
    try {
      const result = await sophosApiGet("Interface", {
        key: "Name",
        criteria: `=${name}`,
      });
      return {
        content: [{ type: "text" as const, text: JSON.stringify(result, null, 2) }],
      };
    } catch (error) {
      return {
        content: [
          {
            type: "text" as const,
            text: `Error: ${sanitizeError(error)}`,
          },
        ],
        isError: true,
      };
    }
  }
);

server.tool(
  "get_service",
  "Get a specific service definition by name",
  { name: z.string().describe("Exact name of the service") },
  async ({ name }) => {
    try {
      const result = await sophosApiGet("Service", {
        key: "Name",
        criteria: `=${name}`,
      });
      return {
        content: [{ type: "text" as const, text: JSON.stringify(result, null, 2) }],
      };
    } catch (error) {
      return {
        content: [
          {
            type: "text" as const,
            text: `Error: ${sanitizeError(error)}`,
          },
        ],
        isError: true,
      };
    }
  }
);

server.tool(
  "search_ip_hosts",
  "Search IP hosts by name pattern (using 'like' operator)",
  { pattern: z.string().describe("Search pattern for IP host name") },
  async ({ pattern }) => {
    try {
      const result = await sophosApiGet("IPHost", {
        key: "Name",
        criteria: `like ${pattern}`,
      });
      return {
        content: [{ type: "text" as const, text: JSON.stringify(result, null, 2) }],
      };
    } catch (error) {
      return {
        content: [
          {
            type: "text" as const,
            text: `Error: ${sanitizeError(error)}`,
          },
        ],
        isError: true,
      };
    }
  }
);

server.tool(
  "search_firewall_rules",
  "Search firewall rules by name pattern (using 'like' operator)",
  { pattern: z.string().describe("Search pattern for firewall rule name") },
  async ({ pattern }) => {
    try {
      const result = await sophosApiGet("FirewallRule", {
        key: "Name",
        criteria: `like ${pattern}`,
      });
      return {
        content: [{ type: "text" as const, text: JSON.stringify(result, null, 2) }],
      };
    } catch (error) {
      return {
        content: [
          {
            type: "text" as const,
            text: `Error: ${sanitizeError(error)}`,
          },
        ],
        isError: true,
      };
    }
  }
);

// --- Profile tools ---

server.tool(
  "get_active_profile",
  "Show which firewall profile is currently active. The active profile persists across sessions — always verify before interpreting results as belonging to a specific firewall.",
  async () => {
    try {
      const { name, profile } = activeProfile();
      return {
        content: [
          {
            type: "text" as const,
            text: JSON.stringify(
              { active: name, host: profile.host, username: profile.username },
              null,
              2
            ),
          },
        ],
      };
    } catch (error) {
      return {
        content: [
          { type: "text" as const, text: `Error: ${sanitizeError(error)}` },
        ],
        isError: true,
      };
    }
  }
);

server.tool(
  "list_profiles",
  "List all configured firewall profiles with host and username; marks the active one",
  async () => {
    try {
      if (envProfile()) {
        return {
          content: [
            {
              type: "text" as const,
              text: "SOPHOS_HOST/SOPHOS_USERNAME env override is active — config profiles are ignored for this process.",
            },
          ],
        };
      }
      const cfg = loadConfigFile();
      const profiles = Object.entries(cfg.profiles).map(([name, p]) => ({
        name,
        host: p.host,
        port: p.port,
        username: p.username,
        description: p.description,
        active: name === cfg.activeProfile,
      }));
      return {
        content: [
          { type: "text" as const, text: JSON.stringify(profiles, null, 2) },
        ],
      };
    } catch (error) {
      return {
        content: [
          { type: "text" as const, text: `Error: ${sanitizeError(error)}` },
        ],
        isError: true,
      };
    }
  }
);

server.tool(
  "switch_profile",
  "Switch the active firewall profile. Persists to config.json — ALL subsequent tool calls (in every session) target the new profile until switched back.",
  { name: z.string().describe("Profile name (see list_profiles)") },
  async ({ name }) => {
    try {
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
      writeFileSync(CONFIG_PATH, JSON.stringify(cfg, null, 2) + "\n", {
        mode: 0o600,
      });
      return {
        content: [
          {
            type: "text" as const,
            text: `Active profile: ${name} (${cfg.profiles[name].host}, user ${cfg.profiles[name].username})`,
          },
        ],
      };
    } catch (error) {
      return {
        content: [
          { type: "text" as const, text: `Error: ${sanitizeError(error)}` },
        ],
        isError: true,
      };
    }
  }
);

server.tool(
  "raw_api_query",
  "Execute a raw API GET query for any entity (advanced usage)",
  {
    entity: z.string().describe("XML entity name (e.g. FirewallRule, IPHost, Zone)"),
    filter_key: z.string().optional().describe("Optional filter key name"),
    filter_criteria: z
      .string()
      .optional()
      .describe("Optional filter criteria (e.g. '=MyRule', 'like %web%', '!=disabled')"),
  },
  async ({ entity, filter_key, filter_criteria }) => {
    try {
      const filter =
        filter_key && filter_criteria
          ? { key: filter_key, criteria: filter_criteria }
          : undefined;
      const result = await sophosApiGet(entity, filter);
      return {
        content: [{ type: "text" as const, text: JSON.stringify(result, null, 2) }],
      };
    } catch (error) {
      return {
        content: [
          {
            type: "text" as const,
            text: `Error: ${sanitizeError(error)}`,
          },
        ],
        isError: true,
      };
    }
  }
);

// --- Start ---

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((error) => {
  console.error("Fatal error:", error);
  process.exit(1);
});
