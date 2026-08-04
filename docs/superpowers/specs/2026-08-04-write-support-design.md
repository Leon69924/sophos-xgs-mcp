# Write Support — Design

Date: 2026-08-04
Status: approved, not yet implemented

## Goal

Open the same entity surface that is readable today for writing, while making every
write pass an explicit, per-call confirmation by the operator.

The confirmation is enforced by a Claude Code `PreToolUse` hook returning
`permissionDecision: "ask"`, not by firewall-side API permissions. That was a
deliberate choice: the operator wants one confirmation dialog per change, which
role-restricted API users cannot provide.

## Current state

`src/index.ts` (946 lines, single file) exposes ~65 read tools. All of them funnel
through `sophosApiGet()` (src/index.ts:187), which builds the request XML, performs
the HTTP call, authenticates, and parses the response. `<Get>` is hardcoded in that
function; there is no write path, not even an unused one.

Read-only is therefore enforced purely in code. The credentials in use are not
restricted: profile `hq` authenticates as `admin` against the HA pair
(sophos.zinnfiguren.de), profile `diessen` as `api-admin` against the site appliance.

There are no tests and no test dependencies.

### Two pre-existing bugs

Both must be fixed before the write layer, because the write layer inherits the same
response-handling code.

1. `list_admin_profiles` queries entity `AdminProfile`. SFOS does not know it and
   answers `Status code="529" — Input request module is Invalid`. The correct entity
   is `AdministrationProfile` (verified against hq).
2. Any query for entity `User` fails with `Auth failed: Unknown error` while the same
   credentials succeed for other entities. The parsed response has no `Login` child,
   so `resp.Login?.status` is undefined and the generic auth error fires. The actual
   response shape is unknown and must be captured and handled. This matters beyond
   cosmetics: the same code path will interpret write acknowledgements.

## Architecture

### Transport split

`sophosApiGet()` splits into:

- `sophosApiCall(innerXml)` — profile/credential loading, HTTP, auth check, XML
  parsing, error sanitization. Knows nothing about operations.
- `buildGet()`, `buildSet(operation)`, `buildRemove()` — produce the inner XML only.

The ~25 identical `try/catch` blocks in the tool handlers collapse into a `wrapTool()`
helper. That is roughly 300 of the current 946 lines and is pure duplication.

### Write tools

Four new tools, generic over entities:

| Tool | Operation |
|---|---|
| `create_entity(entity, data)` | `<Set operation="add">` |
| `update_entity(entity, data)` | `<Set operation="update">` |
| `delete_entity(entity, name)` | `<Remove>` |
| `preview_write(entity, operation, data)` | builds the XML, sends nothing |

Typed per-entity write tools were rejected: the read surface can afford 65 tools
because `<Get>` takes no arguments, but each entity's write schema has its own field
set, sometimes dozens of fields, and would have to be kept in sync with firmware
versions by hand. A generic `data` object covers the same surface as the read side.

### Serializer is the security boundary

JSON → XML conversion is recursive. Tag names are validated against
`^[A-Za-z][A-Za-z0-9_]*$`; all values pass through the existing `escapeXml()`. No tool
accepts raw XML from the caller — that would undo the injection hardening the read
server has today.

The serializer must be a deliberate inverse of the parser, not a naive dump. The
parser adds `@_transactionid` attributes to every object, wraps text nodes in `#text`,
and coerces listed entities to arrays even for single results (`isArray`,
src/index.ts:135). Feeding parsed output straight back would send the appliance
attributes it never sent us.

### Update is always read-modify-write

`Set operation="update"` replaces the entity definition. Omitted fields fall back to
defaults; they do not stay unchanged. An update meant to flip `Status` can silently
empty a firewall rule's source and destination networks.

`update_entity` therefore always performs GET → merge → send the complete definition.
There is no flag to disable this and no expert mode that sends the delta directly.

Hard abort conditions, all of them fatal — never degrade to sending the delta:

1. **Current state not loadable** — entity missing, API error, timeout.
2. **More than one match** — an ambiguous filter makes the target undefined.
3. **Round-trip check fails** — every field path present in the current state must be
   present in the merged object. Checked before anything is sent.
4. **Post-write verification fails** — after the Set, GET again and diff against the
   expectation. Any field that differs and was not in the caller's delta is reported
   as an error, not as a footnote on a success message.

The confirmation dialog shows the **complete** resulting set, not only the delta —
including unchanged fields that are being resent. For a firewall rule with thirty
fields this is long, but the moment something is missing that was there before is
exactly the moment it must be visible.

### Create and delete also read first

`create_entity` performs a GET on the target name first and aborts if it already
exists. `Set operation="add"` against an existing name is not specified to fail
cleanly, and an accidental overwrite of an existing object would be indistinguishable
from a fresh creation in the dialog.

`delete_entity` performs a GET first as well, and the confirmation dialog shows the
object that is about to disappear — not just its name. A name alone gives the operator
nothing to check against; the object body does. A delete of a non-existent name aborts
rather than reporting success.

The replace semantics are documented behavior but **unverified on these appliances**.
Verification is the first implementation step (see Sequencing). If SFOS turns out to
merge partially for some entities, the design does not change — read-modify-write
stays correct, only the justification softens.

### Response handling

SFOS acknowledges each written entity with `<Status code="200">Configuration applied
successfully</Status>`. Any other code is a failure and must surface as an error. The
current code only checks the login status and otherwise returns whatever came back;
for a write that would be a silent failure that looks like success.

### Write gate in the server

The four write tools only register when `SOPHOS_ENABLE_WRITE=1` is set. For this
operator it lives in the MCP server entry and is invisible in daily use. For everyone
else the default distribution stays as harmless as it is today — the confirmation hook
is local to `~/.claude/` and protects nobody else.

## The hook

New file `~/.claude/hooks/sophos-write-guard.sh`, registered in
`~/.claude/settings.json` under `PreToolUse` with `matcher: "mcp__sophos-xgs__.*"`
(matchers are regexes over the tool name).

Output on a write:

```json
{"hookSpecificOutput": {"hookEventName": "PreToolUse",
  "permissionDecision": "ask",
  "permissionDecisionReason": "..."}}
```

`ask` overrides the permission allowlist — choosing "don't ask again" in the dialog
does not silence it. That is why this belongs in a hook rather than in a `deny` rule
in settings.

**Allowlist, not denylist.** The hook knows the reading tools (`list_*`, `get_*`,
`search_*`, `raw_api_query`, `preview_write`) and passes them through silently.
Everything else gets `ask`. A tool added later without touching the hook therefore
lands on the safe side by default.

**`switch_profile` counts as a write.** It persists to `config.json` and redirects
every later call — including in future sessions — to a different appliance. An
unnoticed switch makes every later confirmation worthless: the right change gets
confirmed and lands on the wrong device.

**The reason text is the actual product.** The hook reads the active profile from
`~/.config/sophos-xgs/config.json` itself and renders:

```
Sophos WRITE
Target:  hq — sophos.zinnfiguren.de (HA pair, Colo NBG)
Action:  update_entity → FirewallRule "WAN-to-DMZ-HTTPS"
Change:  Status: Enable → Disable
```

Without the hostname in the dialog, a change eventually gets confirmed against Dießen
while the operator had `hq` in mind. The field diff comes from the merge step.

**Fail closed.** If `config.json` is unreadable or malformed, the hook still asks, with
"target unknown" in the text. A guard that waves things through on its own failure is
not a guard.

**Risk classes in the text, no deny.** The hook blocks nothing. But entities of a
different magnitude — `HA`, `Backup`, `BackupRestore`, `AdministrationProfile`, `User`,
`Interface`, `Zone`, `AdminSettings` — get a warning line. Creating an IP host and
touching the HA configuration of a production pair must not look identical in the
prompt.

The hook belongs in the `claude` stow package in `~/repos/dev-linux`; otherwise it is
absent on the next machine while the write tools are present.

## Testing

Runner: `node --test` (built into Node, no new dependency) with `tsx`.

- **Serializer** — escaping, tag validation, rejection of injection attempts, and
  round-tripping the parser artifacts (`@_transactionid`, `#text`, single-vs-array).
- **Merge and round-trip check** — missing field aborts, nested objects such as
  `ApplianceAccess.AdminServices.HTTPS`, single result vs. list.
- **Status evaluation** — `<Status code="200">` is success, everything else an error,
  including the response shape that currently breaks the `User` query.
- **Hook decision matrix** as a shell test — read tool passes, write tool asks,
  *unknown* tool asks, malformed `config.json` asks.

Live API traffic is not testable; there is no mock appliance. The post-write
verification and the cautious first run are the substitute, not an addition.

## Repository

The README currently opens with "A read-only MCP server ... without any ability to
modify it" and sells read-only as a security property. With write tools that becomes
false. README gets rewritten, version goes `1.0.0` → `2.0.0`, and the write path is
documented as opt-in with the recommendation to back it with a permission-restricted
API user — which is the only protection available to third-party users.

Work happens on branch `feat/write-support` and lands via PR, so the whole change is
reviewable as one diff.

## Sequencing

1. Bug fixes, transport split, `wrapTool()` — read-only, no new capability.
2. Serializer, merge, round-trip check, plus tests.
3. Verify the update semantics against a throwaway `IPHost`.
4. Write tools behind the env gate.
5. Hook, plus stow package.
6. README and version.

Steps 1–2 carry no risk and can run at any time. Step 3 onwards is a write against
production infrastructure: evenings only, backup taken first, and against the Dießen
appliance rather than the HA pair.

## Open item

The server sends no `APIVersion` attribute. hq runs SFOS 22.x, Dießen 20.x. This goes
unnoticed for reads, but field names can differ between versions for writes. Whether
the version needs pinning per profile is determined empirically in step 3, not guessed
now.
