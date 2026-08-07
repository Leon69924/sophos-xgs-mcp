// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Leon

import { test } from "node:test";
import assert from "node:assert";
import { request, type IncomingHttpHeaders } from "node:http";
import { startHttp } from "../src/http.js";
import { buildServer } from "../src/index.js";

interface InitializeResponse {
  status: number;
  headers: IncomingHttpHeaders;
}

// Node's global fetch() pools keep-alive sockets on the shared undici
// dispatcher; the initialize response comes back as a self-closing
// text/event-stream (the transport keeps the SSE channel open only for the
// duration of that one response), and whether the pooled socket then lingers
// past the request is a client-side race, not something this test should
// depend on. `agent: false` opts this one-shot request out of pooling
// entirely (forces `Connection: close`), so the socket is torn down as soon
// as the response ends and the test process can settle deterministically.
function postInitialize(port: number): Promise<InitializeResponse> {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "0" } },
    });
    const req = request(
      {
        host: "127.0.0.1",
        port,
        path: "/mcp",
        method: "POST",
        agent: false,
        headers: {
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
          "content-length": Buffer.byteLength(body),
        },
      },
      (res) => {
        res.resume();
        res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers }));
        res.on("error", reject);
      },
    );
    req.on("error", reject);
    req.end(body);
  });
}

test("http mode answers an MCP initialize roundtrip", async () => {
  const close = await startHttp(buildServer, 19313);
  try {
    const { status, headers } = await postInitialize(19313);
    assert.equal(status, 200);
    assert.ok(headers["mcp-session-id"], "server must issue a session id");
  } finally {
    await close();
  }
});
