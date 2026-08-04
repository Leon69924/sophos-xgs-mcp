// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Leon

// Transport and API operations.
//
// `sophosApiCall` owns credentials, HTTP, authentication and response evaluation and
// knows nothing about operations; Get/Set/Remove only build their inner XML.

import { XMLParser } from "fast-xml-parser";
import https, { Agent } from "node:https";

import { activeProfile, loadPassword } from "./config.js";
import { isArrayTag } from "./entities.js";
import { buildFilter, escapeXml, serialize, stripArtifacts, validateTag } from "./xml.js";

export class SophosApiError extends Error {
  constructor(readonly code: string, message: string) {
    super(message);
    this.name = "SophosApiError";
  }
}

export interface EntityFilter {
  key: string;
  operator: string;
  value: string;
}

const xmlParser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: "@_",
  textNodeName: "#text",
  isArray: (name, jPath) => isArrayTag(name, jPath),
});

export function sanitizeError(error: unknown): string {
  const msg = error instanceof Error ? error.message : String(error);
  return msg
    .replace(/<Password[^>]*>[^<]*<\/Password>/gi, "<Password>***</Password>")
    .replace(/<Username>[^<]*<\/Username>/gi, "<Username>***</Username>")
    .replace(/reqxml=[^&\s]*/gi, "reqxml=[redacted]");
}

async function post(url: string, body: string): Promise<string> {
  // Sophos appliances use self-signed certificates. The bypass is scoped to this
  // request instead of disabling verification process-wide.
  const agent = new Agent({ rejectUnauthorized: false });
  try {
    return await new Promise<string>((resolve, reject) => {
      const req = https.request(
        url,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            "Content-Length": Buffer.byteLength(body),
          },
          agent,
        },
        (res) => {
          if (res.statusCode && (res.statusCode < 200 || res.statusCode >= 300)) {
            reject(new Error(`HTTP ${res.statusCode}: ${res.statusMessage}`));
            return;
          }
          const chunks: Buffer[] = [];
          res.on("data", (chunk) => chunks.push(chunk));
          res.on("end", () => resolve(Buffer.concat(chunks).toString("utf-8")));
          res.on("error", reject);
        }
      );
      req.on("error", (err) => reject(new Error(`Connection failed: ${err.message}`)));
      req.write(body);
      req.end();
    });
  } finally {
    agent.destroy();
  }
}

/**
 * Send one request and return the parsed `<Response>` element.
 *
 * Response evaluation order matters. On an API-level failure the appliance answers
 * with a bare `<Status code="533">` and no `<Login>` element at all; checking the
 * login status first would report every such failure as an authentication problem.
 */
export async function sophosApiCall(
  innerXml: string
): Promise<Record<string, unknown>> {
  const { name: profileName, profile } = activeProfile();
  const password = loadPassword(profileName);

  const login = `<Login><Username>${escapeXml(profile.username)}</Username><Password>${escapeXml(password)}</Password></Login>`;
  const reqxml = `<Request>${login}${innerXml}</Request>`;
  const url = `https://${profile.host}:${profile.port}/webconsole/APIController`;

  const xml = await post(url, `reqxml=${encodeURIComponent(reqxml)}`);
  const parsed = xmlParser.parse(xml) as { Response?: Record<string, unknown> };
  const resp = parsed.Response;

  if (!resp) {
    throw new Error("Invalid API response: no <Response> element");
  }

  if (resp.Status !== undefined && resp.Login === undefined) {
    const status = resp.Status as Record<string, unknown> | string;
    const code = typeof status === "object" ? String(status["@_code"] ?? "?") : "?";
    const text = typeof status === "object" ? String(status["#text"] ?? "") : String(status);
    throw new SophosApiError(code, `API error ${code}: ${text}`);
  }

  const loginStatus = (resp.Login as Record<string, unknown> | undefined)?.status;
  if (loginStatus !== "Authentication Successful") {
    throw new Error(`Auth failed: ${loginStatus ?? "no login status in response"}`);
  }

  return resp;
}

/**
 * Classify an entity node that carries only a `<Status>` element.
 *
 * The appliance reports per-entity failures inside the entity element rather than at
 * response level: an unknown entity name comes back as `<AdminProfile><Status
 * code="529">Input request module is Invalid</Status></AdminProfile>` with a
 * successful login. Returning that as data would let read-modify-write treat the
 * error object as the current state and write it back.
 */
function classifyStatusNode(node: unknown): "data" | "empty" {
  if (node === null || typeof node !== "object" || Array.isArray(node)) return "data";

  const record = node as Record<string, unknown>;
  const keys = Object.keys(record).filter((key) => !key.startsWith("@_"));
  if (keys.length !== 1 || keys[0] !== "Status") return "data";

  const status = record.Status;
  const isObject = typeof status === "object" && status !== null;
  const code = isObject ? String((status as Record<string, unknown>)["@_code"] ?? "") : "";
  const text = isObject
    ? String((status as Record<string, unknown>)["#text"] ?? "")
    : String(status ?? "");

  if (/No\. of records Zero/i.test(text)) return "empty";
  if (code === "" || /^2\d\d$/.test(code)) return "empty";

  throw new SophosApiError(code, `API error ${code}: ${text}`);
}

/**
 * Run a `<Get>` and return the entity node with parser artifacts removed.
 *
 * Secrets are NOT redacted here — read-modify-write needs the real values so it can
 * send them back unchanged. Tool handlers redact before returning to the client.
 */
export async function apiGet(
  entity: string,
  filter?: EntityFilter
): Promise<unknown> {
  const safeEntity = validateTag(entity);
  const filterXml = filter
    ? buildFilter(filter.key, filter.operator, filter.value)
    : "";
  const inner = filterXml
    ? `<Get><${safeEntity}>${filterXml}</${safeEntity}></Get>`
    : `<Get><${safeEntity}/></Get>`;

  const resp = await sophosApiCall(inner);
  const node = resp[safeEntity];

  if (node === undefined) {
    const status = resp.Status;
    return status !== undefined
      ? { message: stripArtifacts(status) }
      : { message: "No data returned" };
  }

  const elements = collectElements(node);
  if (elements.length === 0) return [];

  return stripArtifacts(Array.isArray(node) ? elements : elements[0]);
}

/** Entity elements that carry actual data, with per-entity error statuses raised. */
function collectElements(node: unknown): unknown[] {
  const elements = Array.isArray(node) ? node : [node];
  return elements.filter((element) => classifyStatusNode(element) === "data");
}

/**
 * Reject a lookup whose result does not carry the field it was addressed by.
 *
 * A filtered `Get` does not always answer "no such object" by returning nothing. Some
 * entities answer with the element and nothing useful inside it — `SSLVPNPolicy`
 * filtered by `Name` returns literally `[{}]`, because it holds every tunnel policy in
 * one record and has no top-level `Name` to filter on.
 *
 * The general form of that failure is what this checks: if the object that came back
 * has no `key` field, then `key="value"` did not identify it, and whatever came back
 * is not the thing the caller meant. An empty object is just the extreme case.
 *
 * Read-modify-write cannot survive it. The result is not null, so the caller's "not
 * found" check passes; merging a delta onto it yields little more than the delta; and
 * {@link assertNoFieldLoss} has nothing to compare, because the fields were never
 * there to be lost. What reaches the appliance is a partial `<Set operation="update">`
 * against an API with replace semantics — for `SSLVPNPolicy` that is all 18 tunnel
 * policies reduced to a name.
 *
 * This is deliberately not reported as "not found". The caller's remedy for absent is
 * to create the object instead, which here would be a second wrong write.
 */
export function assertResolvedEntity(
  entity: string,
  key: string,
  value: string,
  match: Record<string, unknown>
): void {
  if (key in match) return;
  const fields = Object.keys(match);
  const carried =
    fields.length === 0 ? "no fields at all" : `only: ${fields.slice(0, 8).join(", ")}`;
  throw new Error(
    `Inconclusive lookup: ${entity} answered ${key}="${value}" with an object that has ${carried}. ` +
      `Without ${key} the filter did not identify anything — this entity may not be addressable by ${key}. ` +
      `Refusing to continue: merging onto it would send a partial update, and this API replaces what it ` +
      `updates. Read the entity unfiltered to see how it is actually keyed.`
  );
}

/**
 * Fetch exactly one entity, or return null.
 *
 * This deliberately does not go through {@link apiGet}: that function reports an
 * absent entity node as `{ message: ... }`, which is a plain object and would be
 * mistaken for a match here — read-modify-write would then merge onto the message and
 * write it to the appliance.
 */
export async function apiGetOne(
  entity: string,
  key: string,
  value: string
): Promise<Record<string, unknown> | null> {
  const safeEntity = validateTag(entity);
  const inner = `<Get><${safeEntity}>${buildFilter(key, "=", value)}</${safeEntity}></Get>`;
  const resp = await sophosApiCall(inner);
  const node = resp[safeEntity];

  if (node === undefined) return null;

  const matches = (stripArtifacts(collectElements(node)) as unknown[]).filter(
    (item): item is Record<string, unknown> =>
      item !== null && typeof item === "object" && !Array.isArray(item)
  );

  if (matches.length === 0) return null;
  if (matches.length > 1) {
    throw new Error(
      `Ambiguous target: ${matches.length} ${entity} objects match ${key}="${value}" — refusing to continue`
    );
  }

  assertResolvedEntity(entity, key, value, matches[0]);
  return matches[0];
}

/**
 * Verify the appliance accepted a write, and make a rejection diagnosable.
 *
 * A rejected write comes back with a generic status text: `Operation could not be
 * performed on Entity.` names neither a field nor a reason, so a value that merely
 * exceeds an undocumented length limit is indistinguishable from a structural error.
 * Naming the fields that were sent at least gives the caller something to bisect.
 * Names only — values can carry secrets.
 */
function assertWriteAccepted(
  resp: Record<string, unknown>,
  entity: string,
  fields?: string[]
): string {
  const node = resp[entity];
  const first = Array.isArray(node) ? node[0] : node;

  if (first === null || typeof first !== "object") {
    throw new Error(
      `Unexpected write response for ${entity}: no status element — treating as failure`
    );
  }

  const status = (first as Record<string, unknown>).Status as
    | Record<string, unknown>
    | undefined;
  if (!status) {
    throw new Error(
      `Unexpected write response for ${entity}: no status element — treating as failure`
    );
  }

  const code = String(status["@_code"] ?? "");
  const text = String(status["#text"] ?? "");

  if (!/^2\d\d$/.test(code)) {
    const sent =
      fields && fields.length > 0
        ? ` — sent <${entity}> with fields: ${fields.join(", ")}`
        : "";
    throw new SophosApiError(code, `Sophos rejected the write (${code}): ${text}${sent}`);
  }
  return text;
}

/** Build the XML a write would send, without sending it. */
export function buildSetXml(
  entity: string,
  operation: "add" | "update",
  data: Record<string, unknown>
): string {
  return `<Set operation="${operation}">${serialize(validateTag(entity), data)}</Set>`;
}

export function buildRemoveXml(
  entity: string,
  key: string,
  value: string
): string {
  return `<Remove>${serialize(validateTag(entity), { [key]: value })}</Remove>`;
}

export async function apiSet(
  entity: string,
  operation: "add" | "update",
  data: Record<string, unknown>
): Promise<string> {
  const resp = await sophosApiCall(buildSetXml(entity, operation, data));
  return assertWriteAccepted(resp, entity, Object.keys(data));
}

export async function apiRemove(
  entity: string,
  key: string,
  value: string
): Promise<string> {
  const resp = await sophosApiCall(buildRemoveXml(entity, key, value));
  return assertWriteAccepted(resp, entity);
}
