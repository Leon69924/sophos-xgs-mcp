// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Leon

import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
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

// Stateless mode: every request gets its own server and transport, and both are
// closed when its response ends. Nothing needs a session: firewall profile
// state is file-based (config.ts) and global, and the tools send no
// server-initiated messages.
//
// The earlier stateful mode kept one transport and one McpServer per session id
// in a map and removed them only when the client sent DELETE. Claude Code
// sessions initialize again after every reconnect and never send it, so the
// map only grew: after 142 hours the shared service held 3472 sessions, about
// 780 KB each, in a 2.7 GiB heap (2026-12-06).
export async function startHttp(
  buildServer: () => McpServer,
  port: number,
): Promise<() => Promise<void>> {
  const httpServer = createServer((req: IncomingMessage, res: ServerResponse) => {
    void (async () => {
      try {
        // GET would open a stream for server-initiated messages and DELETE would
        // end a session; a stateless server has neither.
        if (req.method !== "POST") {
          res.writeHead(405, { allow: "POST" }).end("method not allowed");
          return;
        }
        const server = buildServer();
        const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
        res.on("close", () => {
          // Closing the server closes its transport.
          server.close().catch((err: unknown) => {
            console.error("closing a request's MCP server failed:", err);
          });
        });
        await server.connect(transport);
        await transport.handleRequest(req, res);
      } catch (err) {
        sendErrorResponse(res, err);
      }
    })();
  });

  await new Promise<void>((resolve) => httpServer.listen(port, "127.0.0.1", resolve));
  return async () => {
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
