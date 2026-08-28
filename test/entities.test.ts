// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { XMLParser } from "fast-xml-parser";

import {
  ARRAY_TAGS,
  ENTITY_TOOLS,
  RESPONSE_ARRAY_TAGS,
  isArrayTag,
} from "../src/entities.js";

describe("isArrayTag", () => {
  it("coerces a top-level entity, single result or not", () => {
    assert.equal(isArrayTag("FirewallRule", "Response.FirewallRule"), true);
    assert.equal(isArrayTag("IPHost", "Response.IPHost"), true);
  });

  it("coerces a repeated child tag at any depth", () => {
    assert.equal(
      isArrayTag("Zone", "Response.FirewallRule.NetworkPolicy.SourceZones.Zone"),
      true
    );
    assert.equal(
      isArrayTag("Service", "Response.FirewallRule.NetworkPolicy.Services.Service"),
      true
    );
  });

  it("coerces Services as an entity but NOT as a rule's service container", () => {
    assert.equal(isArrayTag("Services", "Response.Services"), true);
    assert.equal(
      isArrayTag("Services", "Response.FirewallRule.NetworkPolicy.Services"),
      false
    );
  });

  it("leaves unknown tags alone", () => {
    assert.equal(isArrayTag("Description", "Response.IPHost.Description"), false);
  });
});

describe("entity catalogue", () => {
  it("uses no entity name the appliance rejects", () => {
    // Eight tools shipped with an entity that does not exist on SFOS. Every call
    // failed with 529 "Input request module is Invalid" — the unknown-entity error,
    // which reads like "no such object" and made the tools look merely empty.
    const NEVER_EXISTED = [
      "Service", // -> Services
      "AclRule", // -> LocalServiceACL (tool removed as a duplicate)
      "IPS", // -> IPSPolicy
      "URLGroup", // -> WebFilterURLGroup
      "AdminAuthen", // -> AdminAuthentication
      "Syslog", // -> SyslogServers
      "Backup", // -> BackupRestore (tool removed as a duplicate)
      "Retention", // -> DataManagement
      "ProtectedWebServer", // -> RealServers
      "WebServers", // -> RealServers
      "WebServerFarm", // -> RealServers
      "WebServerProtectionPolicy", // -> ProtocolSecurity
    ];
    const offenders = ENTITY_TOOLS.filter((tool) => NEVER_EXISTED.includes(tool.entity));
    assert.deepEqual(offenders, []);
  });

  it("registers every tool name exactly once", () => {
    const names = ENTITY_TOOLS.map((tool) => tool.name);
    assert.equal(new Set(names).size, names.length);
  });

  it("queries every entity through exactly one tool", () => {
    // Two tools on one entity means one of them is a duplicate wearing a second name.
    const entities = ENTITY_TOOLS.map((tool) => tool.entity);
    const duplicated = entities.filter(
      (entity, index) => entities.indexOf(entity) !== index
    );
    assert.deepEqual([...new Set(duplicated)], []);
  });

  it("keeps the two array-tag lists disjoint", () => {
    // An entry in both would make the path-scoped rule dead code and silently
    // reintroduce the container-shape bug.
    const overlap = RESPONSE_ARRAY_TAGS.filter((tag) => ARRAY_TAGS.includes(tag));
    assert.deepEqual(overlap, []);
  });

  it("never queries web servers through the WebServer tag", () => {
    // "WebServer" is the one wrong entity name the appliance does NOT reject with
    // 529: a Get on it succeeds and is always empty, a Set fails with a generic 500.
    // The real entity is RealServers. A tool on "WebServer" would look implemented
    // and permanently return nothing.
    const offenders = ENTITY_TOOLS.filter((tool) => tool.entity === "WebServer");
    assert.deepEqual(offenders, []);
    const webServers = ENTITY_TOOLS.find((tool) => tool.name === "list_web_servers");
    assert.equal(webServers?.entity, "RealServers");
  });

  it("keeps a WAF rule's ProtocolSecurity reference scalar", () => {
    // ProtocolSecurity is both the protection-policy entity and a scalar policy
    // reference inside <HTTPBasedPolicy>. Only the top-level entity may be a list.
    assert.equal(isArrayTag("ProtocolSecurity", "Response.ProtocolSecurity"), true);
    assert.equal(
      isArrayTag(
        "ProtocolSecurity",
        "Response.FirewallRule.HTTPBasedPolicy.ProtocolSecurity"
      ),
      false
    );
    assert.equal(isArrayTag("RealServers", "Response.RealServers"), true);
    assert.equal(
      isArrayTag("ReverseAuthentication", "Response.ReverseAuthentication"),
      true
    );
  });

  it("warns in list_schedules that the SFOS built-ins are missing", () => {
    // "All The Time" is absent from the entity yet carries most of the ruleset.
    // Without this note the empty-looking list reads as "the schedule is gone".
    const schedules = ENTITY_TOOLS.find((tool) => tool.name === "list_schedules");
    assert.match(String(schedules?.description), /All The Time/);
  });
});

describe("parser shapes with the real config", () => {
  const parser = new XMLParser({
    ignoreAttributes: false,
    attributeNamePrefix: "@_",
    textNodeName: "#text",
    isArray: (name, jPath) => isArrayTag(name, jPath),
  });

  const parsed = parser.parse(`<Response>
    <Services><Name>SSH</Name></Services>
    <FirewallRule>
      <Name>R</Name>
      <NetworkPolicy>
        <SourceZones><Zone>VLAN75DMZ</Zone></SourceZones>
        <Services><Service>HTTP</Service></Services>
      </NetworkPolicy>
    </FirewallRule>
  </Response>`) as Record<string, any>;

  it("returns a lone service definition as a list", () => {
    assert.ok(Array.isArray(parsed.Response.Services));
    assert.equal(parsed.Response.Services[0].Name, "SSH");
  });

  it("keeps a rule's service container an object, with the list inside it", () => {
    const policy = parsed.Response.FirewallRule[0].NetworkPolicy;
    assert.ok(!Array.isArray(policy.Services), "container must not become a list");
    assert.deepEqual(policy.Services.Service, ["HTTP"]);
    assert.deepEqual(policy.SourceZones.Zone, ["VLAN75DMZ"]);
  });
});
