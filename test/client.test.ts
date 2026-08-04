// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { assertResolvedEntity } from "../src/client.js";

describe("assertResolvedEntity", () => {
  it("accepts a result that carries the field it was addressed by", () => {
    assert.doesNotThrow(() =>
      assertResolvedEntity("FirewallRule", "Name", "Admin-to-DMZ-SSH", {
        Name: "Admin-to-DMZ-SSH",
        Status: "Enable",
      })
    );
  });

  it("accepts a non-default key", () => {
    assert.doesNotThrow(() =>
      assertResolvedEntity("IPHost", "IPAddress", "192.168.75.250", {
        IPAddress: "192.168.75.250",
        Name: "ZZ-test",
      })
    );
  });

  it("rejects the empty element SSLVPNPolicy answers a Name filter with", () => {
    // Verified against an XGS 2100: a filtered Get on SSLVPNPolicy returns [{}],
    // because the entity holds all 18 tunnel policies in one record and has no
    // top-level Name. Four entities on that box behave this way, among them
    // VPNIPSecConnection and AdminSettings.
    assert.throws(
      () => assertResolvedEntity("SSLVPNPolicy", "Name", "SSL VPN Admins", {}),
      /Inconclusive lookup/
    );
  });

  it("rejects a populated result that lacks the addressing field", () => {
    // The general form: whatever came back was not identified by Name, so it is not
    // the object the caller meant -- even though it is full of plausible data.
    assert.throws(
      () =>
        assertResolvedEntity("SSLVPNPolicy", "Name", "SSL VPN Admins", {
          TunnelPolicy: [{ Name: "Grafik01" }, { Name: "SSL VPN Admins" }],
        }),
      /Inconclusive lookup/
    );
  });

  it("never reports the failure as 'not found'", () => {
    // The caller's remedy for absent is to create the object instead, which on a
    // singleton config entity would be a second wrong write.
    try {
      assertResolvedEntity("AdminSettings", "Name", "whatever", {});
      assert.fail("expected a throw");
    } catch (error) {
      const message = (error as Error).message;
      assert.doesNotMatch(message, /not found/i);
      assert.match(message, /AdminSettings/);
      assert.match(message, /Name="whatever"/);
      assert.match(message, /no fields at all/);
    }
  });

  it("names the fields the result did carry, so the real key is findable", () => {
    try {
      assertResolvedEntity("VPNIPSecConnection", "Name", "IPsec HetznerVPS", {
        Configuration: {},
        Status: "Active",
      });
      assert.fail("expected a throw");
    } catch (error) {
      assert.match((error as Error).message, /only: Configuration, Status/);
    }
  });
});
