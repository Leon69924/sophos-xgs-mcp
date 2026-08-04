// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  assertNoFieldLoss,
  diffFields,
  formatChanges,
  mergeEntity,
} from "../src/merge.js";

describe("mergeEntity", () => {
  it("keeps fields the delta does not mention", () => {
    const current = {
      Name: "WAN-to-DMZ",
      Status: "Enable",
      SourceNetworks: { Network: ["net-a", "net-b"] },
    };
    assert.deepEqual(mergeEntity(current, { Status: "Disable" }), {
      Name: "WAN-to-DMZ",
      Status: "Disable",
      SourceNetworks: { Network: ["net-a", "net-b"] },
    });
  });

  it("merges nested objects rather than replacing them", () => {
    const current = { Access: { HTTPS: "Enable", SSH: "Enable" } };
    assert.deepEqual(mergeEntity(current, { Access: { SSH: "Disable" } }), {
      Access: { HTTPS: "Enable", SSH: "Disable" },
    });
  });

  it("replaces arrays wholesale", () => {
    const current = { Members: { Member: ["a", "b", "c"] } };
    assert.deepEqual(mergeEntity(current, { Members: { Member: ["a"] } }), {
      Members: { Member: ["a"] },
    });
  });

  it("does not mutate the current state", () => {
    const current = { Name: "a", Nested: { X: "1" } };
    mergeEntity(current, { Nested: { X: "2" } });
    assert.deepEqual(current, { Name: "a", Nested: { X: "1" } });
  });
});

describe("assertNoFieldLoss", () => {
  it("passes when every field survives", () => {
    const current = { Name: "a", Nested: { X: "1", Y: "2" } };
    assert.doesNotThrow(() => assertNoFieldLoss(current, mergeEntity(current, { Nested: { X: "9" } })));
  });

  it("throws when a field present before the update is gone after", () => {
    assert.throws(
      () => assertNoFieldLoss({ Name: "a", SourceNetworks: { Network: ["x"] } }, { Name: "a" }),
      /Field loss at SourceNetworks: present before the update, missing after/
    );
  });

  it("reports the full path of a nested loss", () => {
    assert.throws(
      () => assertNoFieldLoss({ A: { B: { C: "1" } } }, { A: { B: {} } }),
      /Field loss at A\.B\.C/
    );
  });

  it("allows an explicit null, which clears the field on purpose", () => {
    assert.doesNotThrow(() => assertNoFieldLoss({ Description: "old" }, { Description: null }));
  });

  it("throws when an object is replaced by a scalar", () => {
    assert.throws(() => assertNoFieldLoss({ A: { B: "1" } }, { A: "x" }), /Field loss at A/);
  });
});

describe("diffFields", () => {
  it("lists only what changed, with paths", () => {
    assert.deepEqual(
      diffFields({ Name: "a", Status: "Enable" }, { Name: "a", Status: "Disable" }),
      [{ path: "Status", from: "Enable", to: "Disable" }]
    );
  });

  it("reports added and removed fields", () => {
    assert.deepEqual(diffFields({ A: "1" }, { A: "1", B: "2" }), [
      { path: "B", from: undefined, to: "2" },
    ]);
    assert.deepEqual(diffFields({ A: "1", B: "2" }, { A: "1" }), [
      { path: "B", from: "2", to: undefined },
    ]);
  });

  it("treats equal arrays as unchanged", () => {
    assert.deepEqual(diffFields({ L: ["a", "b"] }, { L: ["a", "b"] }), []);
  });
});

describe("formatChanges", () => {
  it("renders a readable line per change", () => {
    assert.equal(
      formatChanges([{ path: "Status", from: "Enable", to: "Disable" }]),
      'Status: "Enable" -> "Disable"'
    );
  });

  it("marks absent values", () => {
    assert.equal(formatChanges([{ path: "B", from: undefined, to: "2" }]), 'B: (unset) -> "2"');
  });

  it("says so when nothing differs", () => {
    assert.equal(formatChanges([]), "(no field changes)");
  });
});
