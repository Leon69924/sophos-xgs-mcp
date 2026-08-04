// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Leon

// Entity metadata: which tags are collections, and the read-tool catalogue.

/**
 * Tags the parser must always expose as arrays, even for a single occurrence.
 *
 * Matched by name at any depth, which is deliberate: several of these are both a
 * top-level entity and the repeated child inside a container, and both want the same
 * treatment — `<SourceZones><Zone>…</Zone></SourceZones>` as much as a top-level
 * `<Zone>`. For the tags where depth *does* matter, see {@link RESPONSE_ARRAY_TAGS}.
 */
export const ARRAY_TAGS: string[] = [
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
  "IPSPolicy",
  "WebFilterPolicy",
  "WebFilterURLGroup",
  "User",
  "AdministrationProfile",
  "SyslogServers",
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

/**
 * Tags that must be arrays as a top-level entity, but never as a nested container.
 *
 * `Services` is the entity name for service definitions *and* the container element
 * inside a firewall rule (`<Services><Service>HTTP</Service></Services>`). Listing it
 * in {@link ARRAY_TAGS} would turn every rule's service container into a one-element
 * list and change the shape of every rule this server has ever returned, so the match
 * is scoped to the response root instead.
 *
 * `ProtocolSecurity` has the same double life: it is the entity for WAF protection
 * policies *and* a scalar policy reference inside a WAF firewall rule
 * (`<HTTPBasedPolicy><ProtocolSecurity>name</ProtocolSecurity>`). The other WAF
 * entities are scoped here too — not because a nested use is known today, but because
 * the scoped match is exactly what a top-level `Get` needs and cannot break a rule
 * shape later.
 */
export const RESPONSE_ARRAY_TAGS: string[] = [
  "Services",
  "RealServers",
  "ProtocolSecurity",
  "ReverseAuthentication",
];

/**
 * Decide whether a parsed tag must be coerced to an array.
 *
 * `jPath` is the parser's dotted path from the document root: `Response.Services` for a
 * service definition, `Response.FirewallRule.NetworkPolicy.Services` for the container
 * inside a rule.
 */
export function isArrayTag(name: string, jPath: string): boolean {
  if (ARRAY_TAGS.includes(name)) return true;
  return RESPONSE_ARRAY_TAGS.includes(name) && jPath === `Response.${name}`;
}

export interface EntityTool {
  name: string;
  description: string;
  entity: string;
}

/** Parameterless list/get tools, one per entity. */
export const ENTITY_TOOLS: EntityTool[] = [
  { name: "list_firewall_rules", description: "List all firewall rules with zones, actions, and status", entity: "FirewallRule" },
  { name: "list_firewall_rule_groups", description: "List firewall rule groups", entity: "FirewallRuleGroup" },
  { name: "list_ip_hosts", description: "List all IP host objects (addresses, networks, ranges)", entity: "IPHost" },
  { name: "list_ip_host_groups", description: "List IP host groups", entity: "IPHostGroup" },
  { name: "list_fqdn_hosts", description: "List FQDN (domain name) host objects", entity: "FQDNHost" },
  { name: "list_fqdn_host_groups", description: "List FQDN host groups", entity: "FQDNHostGroup" },
  // The API entity is plural. A Get on "Service" fails every call with 529 "Input
  // request module is Invalid" — the unknown-entity error, not an empty result.
  { name: "list_services", description: "List service definitions (ports and protocols)", entity: "Services" },
  { name: "list_service_groups", description: "List service groups", entity: "ServiceGroup" },
  { name: "list_zones", description: "List network zones and their configurations", entity: "Zone" },
  { name: "list_interfaces", description: "List network interfaces and their configurations", entity: "Interface" },
  { name: "list_vlans", description: "List VLAN configurations", entity: "Vlan" },
  // list_acl_rules is gone: its entity "AclRule" never existed, and the tool duplicated
  // list_local_service_acl, which queries the real entity (LocalServiceACL).
  { name: "list_dns_forwarders", description: "List DNS forwarder configurations", entity: "DNS" },
  { name: "list_ips_policies", description: "List Intrusion Prevention System (IPS) policies", entity: "IPSPolicy" },
  { name: "list_web_filter_policies", description: "List web filter policies", entity: "WebFilterPolicy" },
  { name: "list_url_groups", description: "List URL groups used in web filtering", entity: "WebFilterURLGroup" },
  { name: "list_users", description: "List user accounts (password hashes are redacted)", entity: "User" },
  { name: "list_admin_profiles", description: "List administrator profiles and their per-module permissions", entity: "AdministrationProfile" },
  { name: "get_admin_settings", description: "Get admin settings (hostname, web admin, login security, password complexity)", entity: "AdminSettings" },
  { name: "get_admin_authen", description: "Get admin authentication settings", entity: "AdminAuthentication" },
  { name: "list_syslog_servers", description: "List configured syslog servers", entity: "SyslogServers" },
  { name: "list_notifications", description: "List notification configurations", entity: "Notification" },
  // get_backup_config is gone: its entity "Backup" never existed, and the tool
  // duplicated get_backup_restore_settings, which queries the real entity.
  { name: "get_reports_retention", description: "Get reports data retention settings (log retention per traffic type)", entity: "DataManagement" },
  { name: "list_snmpv3_users", description: "List SNMPv3 user configurations", entity: "SNMPv3User" },
  { name: "get_user_activity", description: "Get user activity/session information", entity: "UserActivity" },
  { name: "list_nat_rules", description: "List NAT rules (DNAT, SNAT, MASQ, loopback, reflexive)", entity: "NATRule" },
  { name: "list_smtp_policies", description: "List SMTP email policies per domain (spam protection, malware scanning, file type filters, routing)", entity: "SMTPPolicy" },
  { name: "list_sslvpn_policies", description: "List SSL VPN tunnel policies (members, permitted networks, gateway settings)", entity: "SSLVPNPolicy" },
  { name: "list_vpn_ipsec_connections", description: "List IPsec VPN connections (site-to-site, host-to-host, tunnel interfaces, status)", entity: "VPNIPSecConnection" },
  { name: "list_sdwan_policy_routes", description: "List SD-WAN policy routes (source/destination network mappings, profiles)", entity: "SDWANPolicyRoute" },
  { name: "list_sdwan_profiles", description: "List SD-WAN profiles (gateway preferences, health checks, SLA settings)", entity: "SDWANProfile" },
  { name: "list_gateway_hosts", description: "List WAN gateway hosts (interfaces, health check, monitoring)", entity: "GatewayHost" },
  { name: "list_dhcp_servers", description: "List DHCP server scopes (IP ranges, DNS, lease times, options)", entity: "DHCPServer" },
  { name: "list_mac_hosts", description: "List MAC address host objects", entity: "MACHost" },
  { name: "list_static_routes", description: "List static/unicast routes", entity: "UnicastRoute" },
  { name: "list_ssl_tls_inspection_rules", description: "List SSL/TLS inspection rules (decrypt/do not decrypt actions)", entity: "SSLTLSInspectionRule" },
  { name: "get_ssl_tls_inspection_settings", description: "Get SSL/TLS inspection engine settings (CA, TLS versions)", entity: "SSLTLSInspectionSettings" },
  { name: "list_decryption_profiles", description: "List decryption profiles (cipher settings, certificate validation)", entity: "DecryptionProfile" },
  { name: "list_web_filter_exceptions", description: "List web filter exceptions (URL regex, scan bypass rules)", entity: "WebFilterException" },
  { name: "list_gateway_configurations", description: "List WAN gateway configurations (failover, health checks)", entity: "GatewayConfiguration" },
  { name: "list_dns_request_routes", description: "List DNS request routes (conditional forwarding)", entity: "DNSRequestRoute" },
  { name: "list_dns_host_entries", description: "List DNS host entries (local DNS records)", entity: "DNSHostEntry" },
  // SFOS does not expose its built-in schedules through this entity: "All The Time" is
  // absent from the unfiltered result *and* from an exact-name filter, yet it is the
  // most-used schedule in the ruleset (104 references on the HQ pair). Nothing the
  // server can query changes that, so the description carries the warning instead.
  { name: "list_schedules", description: "List time schedule profiles. NOTE: the SFOS built-in schedules are NOT returned — 'All The Time' in particular is missing here but exists and is usable in rules. Absence from this list does not mean a schedule is unavailable.", entity: "Schedule" },
  { name: "list_access_time_policies", description: "List access time policies (internet access time restrictions)", entity: "AccessTimePolicy" },
  { name: "list_surfing_quota_policies", description: "List surfing quota policies (time-based internet quotas)", entity: "SurfingQuotaPolicy" },
  { name: "list_data_transfer_policies", description: "List data transfer policies (bandwidth quotas)", entity: "DataTransferPolicy" },
  // The WAF entities do not carry their UI names. The UI's "web server" lives under
  // RealServers; a Get on "WebServer" is ACCEPTED by the appliance but always answers
  // with an empty result, and a Set on it fails with a generic 500 — the one wrong
  // entity name that does not announce itself with 529. "ProtectedWebServer",
  // "WebServers", "WebServerFarm" and "WebServerProtectionPolicy" fail with 529.
  { name: "list_web_servers", description: "List WAF web servers (protected backends). API entity is RealServers — a query on 'WebServer' succeeds but is always empty; do not use it via raw_api_query.", entity: "RealServers" },
  { name: "list_waf_protection_policies", description: "List WAF protection policies (mode, cookie signing, URL/form hardening, antivirus, threat filters). API entity is ProtocolSecurity, not the UI name", entity: "ProtocolSecurity" },
  { name: "list_waf_auth_policies", description: "List WAF authentication policies (reverse-proxy auth: basic/form, user groups, session limits). API entity is ReverseAuthentication, not the UI name", entity: "ReverseAuthentication" },
  { name: "get_captive_portal", description: "Get default captive portal template and settings", entity: "DefaultCaptivePortal" },
  { name: "list_local_service_acl", description: "List local service ACL rules (device access from WAN/zones)", entity: "LocalServiceACL" },
  { name: "list_interface_aliases", description: "List interface aliases (additional IPs on interfaces)", entity: "Alias" },
  { name: "list_lag_interfaces", description: "List link aggregation group (LAG) interfaces", entity: "LAG" },
  { name: "list_router_advertisements", description: "List IPv6 router advertisement servers", entity: "RouterAdvertisement" },
  { name: "get_pim_settings", description: "Get PIM-SM dynamic multicast routing settings", entity: "PIMDynamicRouting" },
  { name: "get_time_settings", description: "Get timezone and NTP server settings", entity: "Time" },
  { name: "get_backup_restore_settings", description: "Get scheduled backup configuration (frequency, destination)", entity: "BackupRestore" },
];

/**
 * Entities whose modification has a blast radius beyond a single object.
 *
 * The write guard hook marks these in the confirmation dialog so that creating an IP
 * host and rewriting the HA configuration of a production pair do not look alike.
 */
export const CRITICAL_ENTITIES: string[] = [
  "HA",
  "Backup",
  "BackupRestore",
  "AdministrationProfile",
  "AdminSettings",
  "AdminAuthen",
  "User",
  "Interface",
  "Zone",
  "Vlan",
  "LAG",
  "Time",
  "VPNIPSecConnection",
];
