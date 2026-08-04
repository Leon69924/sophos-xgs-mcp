#!/usr/bin/env node

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Leon

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

import { writeEnabled } from "./config.js";
import { registerReadTools } from "./tools-read.js";
import { registerWriteTools } from "./tools-write.js";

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

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((error) => {
  console.error("Fatal error:", error);
  process.exit(1);
});
