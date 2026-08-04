// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Leon

// Read-modify-write support.
//
// `Set operation="update"` replaces the entity definition on the appliance: fields
// omitted from the request fall back to defaults rather than staying unchanged. An
// update meant to flip a single flag can therefore silently empty a firewall rule's
// networks. Every update is built by merging the caller's delta onto the current
// state and sending the complete definition.

export interface FieldChange {
  path: string;
  from: unknown;
  to: unknown;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * Deep-merge `delta` onto `current`.
 *
 * Nested objects merge recursively. Arrays are replaced wholesale — a partial array
 * merge has no meaningful semantics for the appliance's list fields (group members,
 * network lists), where the caller always means "this is the new list".
 */
export function mergeEntity(
  current: Record<string, unknown>,
  delta: Record<string, unknown>
): Record<string, unknown> {
  const merged: Record<string, unknown> = { ...current };

  for (const [key, value] of Object.entries(delta)) {
    const existing = merged[key];
    merged[key] =
      isPlainObject(existing) && isPlainObject(value)
        ? mergeEntity(existing, value)
        : value;
  }

  return merged;
}

/**
 * Assert that every field path present in `current` still exists in `merged`.
 *
 * This catches both caller mistakes and serializer bugs before anything is sent.
 * Explicitly clearing a field is expressed as `null`, which survives this check —
 * only a *missing* key is an error, because that is what silently resets the field.
 */
export function assertNoFieldLoss(
  current: unknown,
  merged: unknown,
  path = ""
): void {
  if (Array.isArray(current)) {
    if (!Array.isArray(merged)) {
      throw new Error(
        `Field loss at ${path || "(root)"}: list replaced by ${typeof merged}`
      );
    }
    return;
  }

  if (isPlainObject(current)) {
    if (!isPlainObject(merged)) {
      throw new Error(
        `Field loss at ${path || "(root)"}: object replaced by ${merged === undefined ? "nothing" : typeof merged}`
      );
    }
    for (const [key, value] of Object.entries(current)) {
      const childPath = path ? `${path}.${key}` : key;
      if (!(key in merged)) {
        throw new Error(`Field loss at ${childPath}: present before the update, missing after`);
      }
      assertNoFieldLoss(value, merged[key], childPath);
    }
  }
}

/** List the field paths that differ between two entity states. */
export function diffFields(
  before: unknown,
  after: unknown,
  path = ""
): FieldChange[] {
  if (isPlainObject(before) && isPlainObject(after)) {
    const keys = new Set([...Object.keys(before), ...Object.keys(after)]);
    return [...keys].flatMap((key) =>
      diffFields(before[key], after[key], path ? `${path}.${key}` : key)
    );
  }

  const same = JSON.stringify(before) === JSON.stringify(after);
  return same ? [] : [{ path: path || "(root)", from: before, to: after }];
}

/** Render field changes for a confirmation dialog or tool result. */
export function formatChanges(changes: FieldChange[]): string {
  if (changes.length === 0) return "(no field changes)";
  return changes
    .map((change) => {
      const from = change.from === undefined ? "(unset)" : JSON.stringify(change.from);
      const to = change.to === undefined ? "(unset)" : JSON.stringify(change.to);
      return `${change.path}: ${from} -> ${to}`;
    })
    .join("\n");
}
