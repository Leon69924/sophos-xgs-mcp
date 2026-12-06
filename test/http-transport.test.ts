// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Leon

import { test } from "node:test";
import assert from "node:assert";
import { request, type IncomingHttpHeaders } from "node:http";
import { sendErrorResponse, startHttp } from "../src/http.js";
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
const INITIALIZE = {
  jsonrpc: "2.0",
  id: 1,
  method: "initialize",
  params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "0" } },
};

function send(port: number, method: string, message?: object): Promise<InitializeResponse> {
  return new Promise((resolve, reject) => {
    const body = message ? JSON.stringify(message) : "";
    const req = request(
      {
        host: "127.0.0.1",
        port,
        path: "/mcp",
        method,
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

test("http mode answers an MCP initialize roundtrip without opening a session", async () => {
  const close = await startHttp(buildServer, 19313);
  try {
    const { status, headers } = await send(19313, "POST", INITIALIZE);
    assert.equal(status, 200);
    // A session id is a promise to keep per-client state; that state was the leak.
    assert.equal(headers["mcp-session-id"], undefined);
  } finally {
    await close();
  }
});

test("http mode answers a request that no initialize preceded", async () => {
  const close = await startHttp(buildServer, 19313);
  try {
    const { status } = await send(19313, "POST", { jsonrpc: "2.0", id: 2, method: "tools/list" });
    assert.equal(status, 200);
  } finally {
    await close();
  }
});

test("http mode builds one server per request and closes it with the response", async () => {
  let built = 0;
  let closed = 0;
  const counting = () => {
    const server = buildServer();
    built += 1;
    const close = server.close.bind(server);
    server.close = async () => {
      closed += 1;
      await close();
    };
    return server;
  };
  const close = await startHttp(counting, 19313);
  try {
    for (let i = 0; i < 5; i += 1) await send(19313, "POST", INITIALIZE);
  } finally {
    await close();
  }
  assert.equal(built, 5);
  assert.equal(closed, 5);
});

test("http mode refuses the session verbs GET and DELETE", async () => {
  const close = await startHttp(buildServer, 19313);
  try {
    for (const method of ["GET", "DELETE"]) {
      const { status, headers } = await send(19313, method);
      assert.equal(status, 405);
      assert.equal(headers.allow, "POST");
    }
  } finally {
    await close();
  }
});

test("sendErrorResponse sends a 500 when headers have not been sent yet", () => {
  const calls: string[] = [];
  const res = {
    headersSent: false,
    writeHead: (statusCode: number) => {
      calls.push(`writeHead(${statusCode})`);
      return {
        end: (chunk: string) => calls.push(`end(${chunk})`),
      };
    },
    end: () => calls.push("end()"),
  };

  sendErrorResponse(res, new Error("boom"));

  assert.deepEqual(calls, ["writeHead(500)", "end(Error: boom)"]);
});

test("sendErrorResponse falls back to a bare end() once headers are already sent, instead of throwing", () => {
  // transport.handleRequest can fail mid-stream, after it already flushed
  // SSE headers (e.g. the initialize response's 200 + content-type). Calling
  // writeHead() again at that point throws ERR_HTTP_HEADERS_SENT
  // synchronously; that must never happen here, or it escapes the request
  // handler's catch block as a second, unhandled error and takes down the
  // whole HTTP listener.
  const calls: string[] = [];
  const res = {
    headersSent: true,
    writeHead: () => {
      throw new Error("must not call writeHead once headers are already sent");
    },
    end: () => calls.push("end()"),
  };

  sendErrorResponse(res, new Error("boom mid-stream"));

  assert.deepEqual(calls, ["end()"]);
});
