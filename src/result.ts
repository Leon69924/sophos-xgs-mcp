// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Leon

import { sanitizeError } from "./client.js";
import { redactSecrets } from "./xml.js";

export interface ToolResult {
  content: Array<{ type: "text"; text: string }>;
  isError?: boolean;
  [key: string]: unknown;
}

export function textResult(text: string): ToolResult {
  return { content: [{ type: "text", text }] };
}

/** Serialise a payload for the client, with secrets redacted. */
export function dataResult(payload: unknown): ToolResult {
  return textResult(JSON.stringify(redactSecrets(payload), null, 2));
}

export function errorResult(error: unknown): ToolResult {
  return {
    content: [{ type: "text", text: `Error: ${sanitizeError(error)}` }],
    isError: true,
  };
}

/**
 * Wrap a tool handler so failures surface as tool errors instead of crashing the
 * server. Replaces the ~25 identical try/catch blocks the server carried before.
 */
export function wrapTool<Args extends object>(
  handler: (args: Args) => Promise<ToolResult>
): (args: Args) => Promise<ToolResult> {
  return async (args: Args) => {
    try {
      return await handler(args);
    } catch (error) {
      return errorResult(error);
    }
  };
}
