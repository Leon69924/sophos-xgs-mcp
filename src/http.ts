// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Leon

import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { randomUUID } from "node:crypto";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

// The minimal shape sendErrorResponse actually needs — deliberately narrower
// than ServerResponse's real (overloaded) writeHead/end signatures, so a
// plain object literal can stand in for `res` in a test without an unsafe
// cast. A real ServerResponse satisfies this structurally.
interface ErrorResponder {
  headersSent: boolean;
  writeHead(statusCode: number): { end(chunk: string): void };
  end(): void;
}

// writeHead() throws synchronously once headers are already flushed (e.g.
// mid-SSE-stream, after transport.handleRequest started writing) — a bare
// `res.writeHead(500)` in that case would itself throw, escaping the async
// request handler as an unhandled rejection and crashing the whole HTTP
// listener (every session, not just this request). Exported for direct
// testing of this branch, since triggering it end-to-end through a real
// StreamableHTTPServerTransport would require racing the SDK's internal
// stream writes non-deterministically.
export function sendErrorResponse(res: ErrorResponder, err: unknown): void {
  if (res.headersSent) {
    res.end();
  } else {
    res.writeHead(500).end(String(err));
  }
}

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
        const rawSessionId = req.headers["mcp-session-id"];
        const sid = Array.isArray(rawSessionId) ? rawSessionId[0] : rawSessionId;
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
        sendErrorResponse(res, err);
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
