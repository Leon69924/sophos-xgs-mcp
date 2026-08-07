// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Leon

import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { randomUUID } from "node:crypto";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

// Stateful mode: each Claude session initializes its own MCP session; we keep
// one transport per session id. Firewall profile state is file-based (config.ts)
// and therefore unchanged by this transport — it was always global.
export async function startHttp(
  buildServer: () => McpServer,
  port: number,
): Promise<() => Promise<void>> {
  const transports = new Map<string, StreamableHTTPServerTransport>();

  const httpServer = createServer((req: IncomingMessage, res: ServerResponse) => {
    void (async () => {
      try {
        const sid = req.headers["mcp-session-id"] as string | undefined;
        let transport = sid ? transports.get(sid) : undefined;
        if (!transport) {
          if (req.method !== "POST") {
            res.writeHead(400).end("expected initialize POST");
            return;
          }
          const t: StreamableHTTPServerTransport = new StreamableHTTPServerTransport({
            sessionIdGenerator: () => randomUUID(),
            onsessioninitialized: (id: string) => {
              transports.set(id, t);
            },
          });
          t.onclose = () => {
            if (t.sessionId) transports.delete(t.sessionId);
          };
          await buildServer().connect(t);
          transport = t;
        }
        await transport.handleRequest(req, res);
      } catch (err) {
        res.writeHead(500).end(String(err));
      }
    })();
  });

  await new Promise<void>((resolve) => httpServer.listen(port, "127.0.0.1", resolve));
  return async () => {
    for (const t of transports.values()) await t.close();
    // Clients on keep-alive connections can stay attached past their last
    // response; a bare close() only stops accepting new connections and then
    // waits for existing ones to end on their own, which can hang shutdown
    // indefinitely. Force them shut so the returned promise always settles.
    await new Promise<void>((resolve, reject) => {
      httpServer.close((err) => (err ? reject(err) : resolve()));
      httpServer.closeAllConnections();
    });
  };
}
