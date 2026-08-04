// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Leon

// Write tools. Registered only when SOPHOS_ENABLE_WRITE=1.
//
// Every mutation is read-modify-write: the current state is fetched, the caller's
// delta merged onto it, and the complete definition sent. `Set operation="update"`
// replaces the entity on the appliance — omitted fields fall back to defaults rather
// than staying unchanged, so a partial update can silently empty fields nobody
// mentioned. All abort conditions below are fatal; none of them degrade to sending
// the delta on its own.

import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

import { apiGetOne, apiRemove, apiSet, buildRemoveXml, buildSetXml } from "./client.js";
import { assertNoFieldLoss, diffFields, formatChanges, mergeEntity } from "./merge.js";
import { dataResult, textResult, wrapTool } from "./result.js";
import { findRedactedPaths, redactSecrets } from "./xml.js";

/** `preview_write` only issues Get requests, so clients may treat it as a read. */
const READ_ONLY_PREVIEW = {
  readOnlyHint: true,
  destructiveHint: false,
  openWorldHint: true,
} as const;

/** Reject a delta that carries redaction placeholders copied from a read result. */
function assertNoRedactedInput(data: Record<string, unknown>): void {
  const paths = findRedactedPaths(data);
  if (paths.length > 0) {
    throw new Error(
      `Refusing to write redacted placeholders back to the appliance at: ${paths.join(", ")}. ` +
        `These are masked secrets from a read result, not real values — omit the fields instead.`
    );
  }
}

function identifierOf(data: Record<string, unknown>, key: string): string {
  const value = data[key];
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`data.${key} is required and must be a non-empty string`);
  }
  return value;
}

/**
 * Compare the post-write state against the intended one.
 *
 * Fields the caller meant to change are allowed to differ. Anything else that moved
 * is reported as an error rather than as a footnote on a success message.
 */
function assertOnlyIntendedChanges(
  before: Record<string, unknown>,
  intended: Record<string, unknown>,
  actual: Record<string, unknown>
): void {
  const intendedPaths = new Set(diffFields(before, intended).map((change) => change.path));
  const unexpected = diffFields(before, actual).filter(
    (change) => !intendedPaths.has(change.path)
  );

  if (unexpected.length > 0) {
    throw new Error(
      `Write verification failed — the appliance changed fields that were not part of the update:\n` +
        `${formatChanges(unexpected as never)}\n` +
        `The write was applied. Inspect the object before making further changes.`
    );
  }
}

export function registerWriteTools(server: McpServer): void {
  const dataSchema = z
    .record(z.string(), z.any())
    .describe("Entity fields as a JSON object, including the identifying field");

  server.registerTool(
    "create_entity",
    {
      description:
        "Create a new object on the firewall (Set operation=add). Aborts if an object with the same name already exists.",
      inputSchema: {
        entity: z.string().describe("XML entity name, e.g. IPHost, FirewallRule"),
        data: dataSchema,
        key: z.string().optional().describe("Identifying field name (default: Name)"),
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
    },
    wrapTool(async ({ entity, data, key = "Name" }) => {
      assertNoRedactedInput(data);
      const identifier = identifierOf(data, key);

      const existing = await apiGetOne(entity, key, identifier);
      if (existing !== null) {
        throw new Error(
          `${entity} "${identifier}" already exists — refusing to create. Use update_entity to change it.`
        );
      }

      const status = await apiSet(entity, "add", data);

      const created = await apiGetOne(entity, key, identifier);
      if (created === null) {
        throw new Error(
          `${entity} "${identifier}" is absent after a write the appliance accepted ("${status}") — treat as failed.`
        );
      }

      return dataResult({ created: `${entity} "${identifier}"`, status, object: created });
    })
  );

  server.registerTool(
    "update_entity",
    {
      description:
        "Update an existing object (Set operation=update). Fetches the current state, merges the given fields onto it, and sends the complete definition — a partial update would reset unmentioned fields.",
      inputSchema: {
        entity: z.string().describe("XML entity name, e.g. IPHost, FirewallRule"),
        data: dataSchema,
        key: z.string().optional().describe("Identifying field name (default: Name)"),
      },
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true },
    },
    wrapTool(async ({ entity, data, key = "Name" }) => {
      assertNoRedactedInput(data);
      const identifier = identifierOf(data, key);

      const current = await apiGetOne(entity, key, identifier);
      if (current === null) {
        throw new Error(
          `${entity} "${identifier}" not found — refusing to update. Use create_entity to add it.`
        );
      }

      const merged = mergeEntity(current, data);
      assertNoFieldLoss(current, merged);

      const changes = diffFields(current, merged);
      const status = await apiSet(entity, "update", merged);

      const after = await apiGetOne(entity, key, identifier);
      if (after === null) {
        throw new Error(
          `${entity} "${identifier}" disappeared after the update the appliance accepted ("${status}").`
        );
      }
      assertOnlyIntendedChanges(current, merged, after);

      return dataResult({
        updated: `${entity} "${identifier}"`,
        status,
        changes: redactSecrets(changes),
      });
    })
  );

  server.registerTool(
    "delete_entity",
    {
      description:
        "Delete an object from the firewall. Fetches the object first so the confirmation shows what disappears.",
      inputSchema: {
        entity: z.string().describe("XML entity name, e.g. IPHost, FirewallRule"),
        name: z.string().describe("Value of the identifying field"),
        key: z.string().optional().describe("Identifying field name (default: Name)"),
      },
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true },
    },
    wrapTool(async ({ entity, name, key = "Name" }) => {
      const current = await apiGetOne(entity, key, name);
      if (current === null) {
        throw new Error(`${entity} "${name}" not found — nothing to delete.`);
      }

      const status = await apiRemove(entity, key, name);

      const after = await apiGetOne(entity, key, name);
      if (after !== null) {
        throw new Error(
          `${entity} "${name}" still exists after a delete the appliance accepted ("${status}") — treat as failed.`
        );
      }

      return dataResult({ deleted: `${entity} "${name}"`, status, was: current });
    })
  );

  server.registerTool(
    "preview_write",
    {
      description:
        "Show exactly what a create or update would send, without sending it. For updates this includes the merge against the current state and the resulting field changes.",
      inputSchema: {
        entity: z.string().describe("XML entity name"),
        operation: z.enum(["add", "update", "remove"]).describe("Operation to preview"),
        data: dataSchema.optional().describe("Entity fields (add/update)"),
        name: z.string().optional().describe("Identifying value (remove)"),
        key: z.string().optional().describe("Identifying field name (default: Name)"),
      },
      annotations: READ_ONLY_PREVIEW,
    },
    wrapTool(
      async ({ entity, operation, data, name, key = "Name" }) => {
        if (operation === "remove") {
          if (name === undefined) throw new Error("name is required to preview a remove");
          const current = await apiGetOne(entity, key, name);
          return dataResult({
            operation,
            xml: buildRemoveXml(entity, key, name),
            wouldDelete: current === null ? "(not found — the remove would abort)" : redactSecrets(current),
          });
        }

        if (data === undefined) throw new Error(`data is required to preview an ${operation}`);
        assertNoRedactedInput(data);
        const identifier = identifierOf(data, key);

        if (operation === "add") {
          const existing = await apiGetOne(entity, key, identifier);
          return dataResult({
            operation,
            xml: buildSetXml(entity, "add", data),
            conflict: existing === null ? null : `${entity} "${identifier}" already exists — the create would abort`,
          });
        }

        const current = await apiGetOne(entity, key, identifier);
        if (current === null) {
          return textResult(
            `${entity} "${identifier}" not found — the update would abort before sending anything.`
          );
        }

        const merged = mergeEntity(current, data);
        assertNoFieldLoss(current, merged);

        return dataResult({
          operation,
          changes: redactSecrets(diffFields(current, merged)),
          xml: buildSetXml(entity, "update", redactSecrets(merged) as Record<string, unknown>),
        });
      }
    )
  );
}
