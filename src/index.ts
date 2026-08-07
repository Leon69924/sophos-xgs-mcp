#!/usr/bin/env node

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Leon

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { pathToFileURL } from "node:url";

import { writeEnabled } from "./config.js";
import { startHttp } from "./http.js";
import { registerReadTools } from "./tools-read.js";
import { registerWriteTools } from "./tools-write.js";

export function buildServer(): McpServer {
  const server = new McpServer({
    name: "sophos-xgs",
    version: "2.0.0",
  });

  registerReadTools(server);

  // Write tools are opt-in. Without SOPHOS_ENABLE_WRITE=1 they are not registered at
  // all, so the default deployment cannot modify the appliance.
  if (writeEnabled()) {
    registerWriteTools(server);
  }

  return server;
}

async function main() {
  const port = process.env.SOPHOS_MCP_PORT;
  if (port) {
    await startHttp(buildServer, Number(port));
  } else {
    const transport = new StdioServerTransport();
    await buildServer().connect(transport);
  }
}

// `buildServer` is imported directly by tests (and by http.ts's per-session
// factory usage), so `main()` must only run when this file is executed as the
// entry point — not merely imported — or every import would side-effect a
// real stdio transport bound to process.stdin. `pathToFileURL` (rather than a
// hand-built `file://` template literal) percent-encodes the path the same
// way Node does for `import.meta.url`, so paths with spaces or other
// reserved characters still compare equal.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => {
    console.error("Fatal error:", error);
    process.exit(1);
  });
}
