// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  REDACTED,
  buildFilter,
  escapeXml,
  findRedactedPaths,
  redactSecrets,
  serialize,
  stripArtifacts,
  validateFilterOperator,
  validateTag,
} from "../src/xml.js";

describe("escapeXml", () => {
  it("escapes every XML-significant character", () => {
    assert.equal(escapeXml(`<&>"'`), "&lt;&amp;&gt;&quot;&apos;");
  });
});

describe("validateTag", () => {
  it("accepts entity names", () => {
    assert.equal(validateTag("FirewallRule"), "FirewallRule");
    assert.equal(validateTag("SNMPv3User"), "SNMPv3User");
  });

  it("rejects anything that could break out of a tag", () => {
    for (const bad of ["Firewall Rule", "Rule/>", "<Rule", "1Rule", "", "Rule-Name"]) {
      assert.throws(() => validateTag(bad), /Invalid XML tag name/);
    }
  });
});

describe("buildFilter", () => {
  // Until 2.0.0 the server emitted criteria="=value" with an empty element, which the
  // appliance answers with Status code="533" for every filtered request.
  it("puts the operator in the attribute and the value in the element text", () => {
    assert.equal(
      buildFilter("Name", "=", "LAN"),
      '<Filter><key name="Name" criteria="=">LAN</key></Filter>'
    );
  });

  it("escapes the value", () => {
    assert.equal(
      buildFilter("Name", "like", `x"/><Evil`),
      '<Filter><key name="Name" criteria="like">x&quot;/&gt;&lt;Evil</key></Filter>'
    );
  });

  it("rejects operators outside the allowlist", () => {
    assert.throws(() => buildFilter("Name", "; DROP", "x"), /Invalid filter operator/);
    assert.throws(() => validateFilterOperator("=="), /Invalid filter operator/);
  });
});

describe("serialize", () => {
  it("renders primitives", () => {
    assert.equal(serialize("Name", "web01"), "<Name>web01</Name>");
    assert.equal(serialize("Port", 443), "<Port>443</Port>");
  });

  it("omits undefined and clears with null", () => {
    assert.equal(serialize("Name", undefined), "");
    assert.equal(serialize("Description", null), "<Description/>");
  });

  it("nests objects and repeats arrays", () => {
    assert.equal(
      serialize("IPHost", { Name: "a", HostGroupList: { HostGroup: ["g1", "g2"] } }),
      "<IPHost><Name>a</Name><HostGroupList><HostGroup>g1</HostGroup><HostGroup>g2</HostGroup></HostGroupList></IPHost>"
    );
  });

  it("escapes values rather than letting them become markup", () => {
    assert.equal(
      serialize("Name", `</Name><Password>x</Password><Name>`),
      "<Name>&lt;/Name&gt;&lt;Password&gt;x&lt;/Password&gt;&lt;Name&gt;</Name>"
    );
  });

  it("refuses parser artifacts instead of sending them back", () => {
    assert.throws(
      () => serialize("Zone", { Name: "LAN", "@_transactionid": "" }),
      /parser artifact/
    );
    assert.throws(() => serialize("Zone", { "#text": "LAN" }), /parser artifact/);
  });
});

describe("stripArtifacts", () => {
  it("drops attributes and unwraps text nodes", () => {
    assert.deepEqual(
      stripArtifacts({
        Name: "LAN",
        "@_transactionid": "",
        Password: { "#text": "hash", "@_hashform": "mode1" },
      }),
      { Name: "LAN", Password: "hash" }
    );
  });

  it("recurses into arrays and nested objects", () => {
    assert.deepEqual(
      stripArtifacts([{ Name: "a", "@_x": "1", Inner: { B: "2", "@_y": "3" } }]),
      [{ Name: "a", Inner: { B: "2" } }]
    );
  });

  it("produces output that serialize() accepts", () => {
    const parsed = { Name: "LAN", "@_transactionid": "" };
    const clean = stripArtifacts(parsed) as Record<string, unknown>;
    assert.equal(serialize("Zone", clean), "<Zone><Name>LAN</Name></Zone>");
  });
});

describe("redactSecrets", () => {
  it("masks credential fields at any depth", () => {
    assert.deepEqual(
      redactSecrets({
        Username: "admin",
        Password: "$sfos$7$0$abc",
        Nested: { PasswordHash: "x", PreSharedKey: "y", Keep: "z" },
      }),
      {
        Username: "admin",
        Password: REDACTED,
        Nested: { PasswordHash: REDACTED, PreSharedKey: REDACTED, Keep: "z" },
      }
    );
  });

  it("matches case-insensitively", () => {
    assert.deepEqual(redactSecrets({ password: "x" }), { password: REDACTED });
  });
});

describe("findRedactedPaths", () => {
  it("reports where placeholders would be written back", () => {
    assert.deepEqual(
      findRedactedPaths({ Name: "a", Nested: { Password: REDACTED } }),
      ["Nested.Password"]
    );
  });

  it("returns nothing for clean input", () => {
    assert.deepEqual(findRedactedPaths({ Name: "a", Port: 1 }), []);
  });
});
