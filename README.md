# incirex-mcp
![CI](https://github.com/cavara/incirex-mcp/actions/workflows/ci.yml/badge.svg)

An [MCP](https://modelcontextprotocol.io) server that lets AI assistants diagnose
**Murex MX.3** production incidents through [Incirex](https://www.incirex.com),
without client data leaving the user's machine.

Paste a Murex log into Claude Desktop, Claude Code, Cursor or any other MCP client,
and the assistant can call Incirex on its own: show what would be shared, diagnose
the incident, and check whether it has happened before.

```
You:    Triage this Murex error: <paste EOD batch log>

Claude: → redact_log            3 identifiers will be removed (deal, book, counterparty)
        → diagnose_murex_log    Root cause: USD.SOFR curve built on stale quotes after an
                                incomplete Bloomberg snapshot (high confidence)
        → list_incidents        Same pattern on 3 Oct and 29 Oct: likely recurring
        Here are the first three steps, and an update you can send the desk …
```

## Why it exists

Murex logs are full of client-identifying data: deal numbers, counterparties, books,
accounts and trader names. Most banks can't send that to an outside service. This
server makes redaction part of the protocol, not a step people have to remember:

1. **Redact locally.** Every log is redacted inside the MCP server process before
   anything is sent. Identifiers become stable tokens (`[DEAL_1]`, `[CPTY_2]`), so the
   model still sees that two lines refer to the same deal.
2. **Diagnose remotely.** Only the redacted text goes to the Incirex API.
3. **Restore locally.** The token-to-value map never leaves the process. It is used
   only to put the real identifiers back into the answer the user sees.

The Incirex API redacts again on receipt, as a second safeguard for direct API users.

## Tools and prompts

| Name | Type | What it does | Network |
|---|---|---|---|
| `redact_log` | tool | Shows exactly what would be shared, with identifiers replaced | None |
| `diagnose_murex_log` | tool | Root cause, affected module, explanation, step-by-step fix, confidence and extra checks; `save: true` also opens an incident | Redacted log only |
| `list_incidents` | tool | Recent incidents with root causes, to spot repeats | No log data |
| `triage_murex_incident` | prompt | Chains the tools: redact → diagnose → check recurrence → draft a status update | via tools |

Tools declare MCP annotations (`readOnlyHint`, `openWorldHint`) and return structured
output alongside readable text, so clients can show results or act on them.

### What gets redacted

Deal and trade IDs, counterparties (codes and labelled names), books and portfolios,
nostro/vostro and other accounts, user and trader names, email addresses, IBANs,
labelled BIC/SWIFT codes, IP addresses and host names. Module names, error types,
stack traces, curve names and timings are kept, because the diagnosis needs them.

## Getting started

Requires Node.js 20 or later and an Incirex API key (Incirex → Settings → API keys).
`redact_log` works without a key.

```bash
git clone https://github.com/cavara/incirex-mcp.git
cd incirex-mcp
npm install
npm run build
```

**Claude Desktop** (Settings → Developer → Edit config):

```json
{
  "mcpServers": {
    "incirex": {
      "command": "node",
      "args": ["/absolute/path/to/incirex-mcp/dist/index.js"],
      "env": { "INCIREX_API_KEY": "sl_live_..." }
    }
  }
}
```

**Claude Code:**

```bash
claude mcp add incirex --env INCIREX_API_KEY=sl_live_... -- node /absolute/path/to/incirex-mcp/dist/index.js
```

| Variable | Default | |
|---|---|---|
| `INCIREX_API_KEY` | none | Needed for `diagnose_murex_log` and `list_incidents` |
| `INCIREX_URL` | `https://www.incirex.com` | Point at a private deployment or local dev server |

## Development

```bash
npm run typecheck   # TypeScript, strict
npm run build       # esbuild bundle → dist/index.js (single file, no runtime install)
npm test            # end-to-end: real MCP client ↔ server ↔ fake Incirex API
```

The test suite starts a fake Incirex API, connects a real MCP client over stdio, and
asserts that no identifier ever reaches the API, that identifiers are restored in the
answer, and that missing or invalid API keys produce clear errors.

```
src/index.ts    MCP server: tools, prompt, API client, local restore
src/redact.ts   Redaction rules (shared with the Incirex web app)
test/smoke.mjs  End-to-end test
```

## Notes

Diagnoses are recommendations for an engineer to confirm, not instructions to change
production systems.

Murex and MX.3 are trademarks of Murex S.A.S. Incirex is independent and not
affiliated with or endorsed by Murex.

## License

MIT
