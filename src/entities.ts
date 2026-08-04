// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Leon

// Entity metadata: which tags are collections, and the read-tool catalogue.

/** Entities the parser must always expose as arrays, even for a single result. */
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
  "AclRule",
  "IPS",
  "WebFilterPolicy",
  "URLGroup",
  "User",
  "AdministrationProfile",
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
  { name: "list_services", description: "List service definitions (ports and protocols)", entity: "Service" },
  { name: "list_service_groups", description: "List service groups", entity: "ServiceGroup" },
  { name: "list_zones", description: "List network zones and their configurations", entity: "Zone" },
  { name: "list_interfaces", description: "List network interfaces and their configurations", entity: "Interface" },
  { name: "list_vlans", description: "List VLAN configurations", entity: "Vlan" },
  { name: "list_acl_rules", description: "List local service ACL rules (device access control)", entity: "AclRule" },
  { name: "list_dns_forwarders", description: "List DNS forwarder configurations", entity: "DNS" },
  { name: "list_ips_policies", description: "List Intrusion Prevention System (IPS) policies", entity: "IPS" },
  { name: "list_web_filter_policies", description: "List web filter policies", entity: "WebFilterPolicy" },
  { name: "list_url_groups", description: "List URL groups used in web filtering", entity: "URLGroup" },
  { name: "list_users", description: "List user accounts (password hashes are redacted)", entity: "User" },
  { name: "list_admin_profiles", description: "List administrator profiles and their per-module permissions", entity: "AdministrationProfile" },
  { name: "get_admin_settings", description: "Get admin settings (hostname, web admin, login security, password complexity)", entity: "AdminSettings" },
  { name: "get_admin_authen", description: "Get admin authentication settings", entity: "AdminAuthen" },
  { name: "list_syslog_servers", description: "List configured syslog servers", entity: "Syslog" },
  { name: "list_notifications", description: "List notification configurations", entity: "Notification" },
  { name: "get_backup_config", description: "Get backup configuration settings", entity: "Backup" },
  { name: "get_reports_retention", description: "Get reports data retention settings", entity: "Retention" },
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
  { name: "list_schedules", description: "List time schedule profiles", entity: "Schedule" },
  { name: "list_access_time_policies", description: "List access time policies (internet access time restrictions)", entity: "AccessTimePolicy" },
  { name: "list_surfing_quota_policies", description: "List surfing quota policies (time-based internet quotas)", entity: "SurfingQuotaPolicy" },
  { name: "list_data_transfer_policies", description: "List data transfer policies (bandwidth quotas)", entity: "DataTransferPolicy" },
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
