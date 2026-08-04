// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Leon

// XML building, escaping, and normalisation of parser artifacts.
//
// This module is the security boundary for everything the server sends to the
// appliance: no caller ever supplies raw XML, tag names are validated, and every
// value is escaped.

const VALID_TAG_PATTERN = /^[A-Za-z][A-Za-z0-9_]*$/;

/** Filter operators the appliance understands. */
export const FILTER_OPERATORS = ["=", "!=", "like"] as const;
export type FilterOperator = (typeof FILTER_OPERATORS)[number];

/** Placeholder substituted for secret values before they leave the server. */
export const REDACTED = "***redacted***";

/** Keys whose values are secrets and must never reach the MCP client. */
const SECRET_KEY_PATTERN =
  /^(password|passwordhash|presharedkey|passphrase|secret|token|privatekey|clientsecret)$/i;

export function escapeXml(str: string): string {
  return str.replace(/[<>&"']/g, (c) => {
    switch (c) {
      case "<": return "&lt;";
      case ">": return "&gt;";
      case "&": return "&amp;";
      case '"': return "&quot;";
      case "'": return "&apos;";
      default: return c;
    }
  });
}

export function validateTag(name: string): string {
  if (!VALID_TAG_PATTERN.test(name)) {
    throw new Error(
      `Invalid XML tag name: "${name}" — must match ${VALID_TAG_PATTERN.source}`
    );
  }
  return name;
}

export function validateFilterOperator(operator: string): FilterOperator {
  if (!(FILTER_OPERATORS as readonly string[]).includes(operator)) {
    throw new Error(
      `Invalid filter operator: "${operator}" — must be one of ${FILTER_OPERATORS.join(", ")}`
    );
  }
  return operator as FilterOperator;
}

/**
 * Build a `<Filter>` element.
 *
 * The appliance expects the operator in the `criteria` attribute and the value as
 * element text. Putting both into `criteria` (as this server did until 2.0.0) makes
 * every filtered request fail with `Status code="533"`.
 */
export function buildFilter(
  key: string,
  operator: string,
  value: string
): string {
  const safeKey = escapeXml(key);
  const safeOperator = escapeXml(validateFilterOperator(operator));
  return `<Filter><key name="${safeKey}" criteria="${safeOperator}">${escapeXml(value)}</key></Filter>`;
}

/**
 * Serialise a JSON value into XML under `tag`.
 *
 * - `undefined` omits the element entirely
 * - `null` produces an empty element, which clears the field on the appliance
 * - arrays repeat the tag once per element
 *
 * Parser artifacts (`@_` attributes, `#text` nodes) are rejected rather than
 * silently forwarded: their presence means the caller passed parsed output back in
 * without normalising it, which would send the appliance attributes it never sent us.
 */
export function serialize(tag: string, value: unknown): string {
  validateTag(tag);

  if (value === undefined) return "";
  if (value === null) return `<${tag}/>`;

  if (Array.isArray(value)) {
    return value.map((item) => serialize(tag, item)).join("");
  }

  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>);
    for (const [key] of entries) {
      if (key.startsWith("@_") || key.startsWith("#")) {
        throw new Error(
          `Refusing to serialize parser artifact "${key}" — normalise with stripArtifacts() first`
        );
      }
    }
    const children = entries
      .map(([key, child]) => serialize(key, child))
      .join("");
    return `<${tag}>${children}</${tag}>`;
  }

  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
    return `<${tag}>${escapeXml(String(value))}</${tag}>`;
  }

  throw new Error(`Cannot serialize value of type ${typeof value} at <${tag}>`);
}

/**
 * Remove parser artifacts so a parsed response can be fed back into `serialize()`.
 *
 * The parser attaches `@_transactionid` to every entity, wraps mixed content in
 * `#text`, and coerces some entities to arrays even for a single result.
 */
export function stripArtifacts(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(stripArtifacts);

  if (value !== null && typeof value === "object") {
    const record = value as Record<string, unknown>;
    if ("#text" in record) return stripArtifacts(record["#text"]);

    const cleaned: Record<string, unknown> = {};
    for (const [key, child] of Object.entries(record)) {
      if (key.startsWith("@_")) continue;
      cleaned[key] = stripArtifacts(child);
    }
    return cleaned;
  }

  return value;
}

/** Replace secret values with {@link REDACTED}, recursively. */
export function redactSecrets(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(redactSecrets);

  if (value !== null && typeof value === "object") {
    const cleaned: Record<string, unknown> = {};
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
      cleaned[key] = SECRET_KEY_PATTERN.test(key) ? REDACTED : redactSecrets(child);
    }
    return cleaned;
  }

  return value;
}

/**
 * Collect the paths of any redacted values still present in `value`.
 *
 * Writing a redacted placeholder back to the appliance would destroy the real
 * secret, so read-modify-write aborts when this returns anything.
 */
export function findRedactedPaths(value: unknown, path = ""): string[] {
  if (value === REDACTED) return [path || "(root)"];

  if (Array.isArray(value)) {
    return value.flatMap((item, index) => findRedactedPaths(item, `${path}[${index}]`));
  }

  if (value !== null && typeof value === "object") {
    return Object.entries(value as Record<string, unknown>).flatMap(([key, child]) =>
      findRedactedPaths(child, path ? `${path}.${key}` : key)
    );
  }

  return [];
}
