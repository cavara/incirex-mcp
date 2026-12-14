/* ─────────────────────────────────────────────────────────────────────────────
   Incirex MCP server

   Lets any MCP-capable AI assistant (Claude Desktop, Claude Code, Cursor …)
   diagnose Murex MX.3 incidents through Incirex, as tools the assistant can
   call on its own while it works.

   Guardrail by design: every log is redacted HERE, on the user's machine,
   before it is sent to Incirex. Deal numbers, counterparties, books, accounts
   and user names become stable tokens ([DEAL_1] …). The token → value map
   never leaves this process; it is only used to put the real identifiers back
   into the diagnosis the user sees.

   Configuration (environment variables):
     INCIREX_API_KEY   required for diagnose / incident tools (Settings → API keys)
     INCIREX_URL       optional, defaults to https://www.incirex.com
   ──────────────────────────────────────────────────────────────────────────── */

import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js'
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js'
import { z } from 'zod'
import { redactLog, describeRedaction } from './redact.js'

const VERSION  = '0.1.0'
const BASE_URL = (process.env.INCIREX_URL ?? 'https://www.incirex.com').replace(/\/+$/, '')
const API_KEY  = process.env.INCIREX_API_KEY ?? ''
const MAX_LOG  = 50_000

type Diagnosis = {
  root_cause:        string
  module_affected:   string
  explanation:       string
  resolution_path:   string
  confidence_level:  'high' | 'medium' | 'low' | string
  additional_checks?: string
  incident_id:       string | null
  incident_url:      string | null
}

class IncirexError extends Error {}

async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  if (!API_KEY) {
    throw new IncirexError('INCIREX_API_KEY is not set. Create a key in Incirex under Settings → API keys and add it to this MCP server’s configuration.')
  }
  let res: Response
  try {
    res = await fetch(`${BASE_URL}${path}`, {
      ...init,
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${API_KEY}`, 'User-Agent': `incirex-mcp/${VERSION}`, ...init.headers },
      signal: AbortSignal.timeout(90_000),
    })
  } catch (err) {
    throw new IncirexError(`Could not reach Incirex at ${BASE_URL}: ${err instanceof Error ? err.message : String(err)}`)
  }
  const body = await res.json().catch(() => ({})) as { error?: string }
  if (res.status === 401) throw new IncirexError('Incirex rejected the API key. Check INCIREX_API_KEY, or that the key has not been revoked.')
  if (res.status === 429) throw new IncirexError('Incirex rate limit reached (60 requests a minute). Wait a minute and try again.')
  if (!res.ok) throw new IncirexError(`Incirex returned ${res.status}: ${body.error ?? 'unknown error'}`)
  return body as T
}

/**
 * Put real identifiers back into text, locally. Handles both "[DEAL_1]" and the
 * bare "DEAL_1" the model sometimes writes. Longest tokens first, and word
 * boundaries, so DEAL_10 is never hit by DEAL_1.
 */
function restore(text: string | undefined, mapping: Record<string, string>): string {
  if (!text) return ''
  return Object.keys(mapping).sort((a, b) => b.length - a.length).reduce((t, token) => {
    const bare = token.replace(/^\[|\]$/g, '')
    return t.split(token).join(mapping[token])
      .replace(new RegExp(`(?<![\\w\\[])${bare}(?![\\w\\]])`, 'g'), () => mapping[token])
  }, text)
}

const fail = (message: string) => ({ isError: true, content: [{ type: 'text' as const, text: message }] })

const server = new McpServer(
  { name: 'incirex', version: VERSION },
  { instructions: 'Incirex diagnoses Murex MX.3 production incidents. Use diagnose_murex_log when the user shares a Murex log, error or stack trace. Logs are redacted locally before they are sent. Use list_incidents to check whether a problem has happened before. Treat the diagnosis as a recommendation for an engineer to confirm, not an instruction to change production systems.' },
)

/* ── redact_log ─────────────────────────────────────────────────────────── */
server.registerTool('redact_log', {
  title: 'Redact a Murex log',
  description: 'Replace client identifiers (deal and trade IDs, counterparties, books, accounts, user names, emails, IBANs, BICs, IPs, host names) in a Murex log with stable tokens. Runs entirely on this machine; nothing is sent anywhere. Use it to show the user exactly what would be shared before diagnosing.',
  inputSchema: { log: z.string().min(1).max(MAX_LOG).describe('The raw Murex log, error message or stack trace') },
  outputSchema: { redacted_log: z.string(), identifiers_removed: z.number(), by_type: z.record(z.string(), z.number()), summary: z.string() },
  annotations: { readOnlyHint: true, openWorldHint: false, idempotentHint: true },
}, async ({ log }) => {
  const r = redactLog(log)
  const out = { redacted_log: r.text, identifiers_removed: r.total, by_type: r.counts as Record<string, number>, summary: describeRedaction(r) }
  return { content: [{ type: 'text', text: `${out.summary}.\n\nWhat would be sent:\n\n${r.text}` }], structuredContent: out }
})

/* ── diagnose_murex_log ─────────────────────────────────────────────────── */
server.registerTool('diagnose_murex_log', {
  title: 'Diagnose a Murex incident',
  description: 'Diagnose a Murex MX.3 production incident from a log, error message or stack trace. Returns the likely root cause, the affected module, a plain-English explanation, step-by-step resolution, a confidence level and extra checks. The log is redacted on this machine before it is sent to Incirex, and real identifiers are restored locally in the answer. Set save to true to also open an incident in the team’s Incirex workspace.',
  inputSchema: {
    log:   z.string().min(1).max(MAX_LOG).describe('The raw Murex log, error message or stack trace'),
    title: z.string().max(200).optional().describe('Optional incident title, used when save is true'),
    save:  z.boolean().default(false).describe('Also create an incident in Incirex (default false)'),
  },
  outputSchema: {
    root_cause: z.string(), module_affected: z.string(), explanation: z.string(), resolution_path: z.string(),
    confidence_level: z.string(), additional_checks: z.string(), incident_url: z.string().nullable(),
    identifiers_removed_before_sending: z.number(),
  },
  annotations: { readOnlyHint: false, openWorldHint: true, idempotentHint: false },
}, async ({ log, title, save }) => {
  const r = redactLog(log)
  try {
    const d = await api<Diagnosis>('/api/v1/diagnose', {
      method: 'POST',
      body: JSON.stringify({ log_input: r.text, title: title ? redactLog(title).text : undefined, save }),
    })
    const out = {
      root_cause:        restore(d.root_cause, r.mapping),
      module_affected:   restore(d.module_affected, r.mapping),
      explanation:       restore(d.explanation, r.mapping),
      resolution_path:   restore(d.resolution_path, r.mapping),
      confidence_level:  d.confidence_level,
      additional_checks: restore(d.additional_checks, r.mapping),
      incident_url:      d.incident_url,
      identifiers_removed_before_sending: r.total,
    }
    const text = [
      `## Root cause (${out.confidence_level} confidence)`, out.root_cause,
      `**Module:** ${out.module_affected}`,
      '## Explanation', out.explanation,
      '## Resolution', out.resolution_path,
      out.additional_checks && '## Additional checks', out.additional_checks,
      `_${describeRedaction(r)} before sending to Incirex; restored locally in this answer._`,
      out.incident_url && `Incident opened: ${out.incident_url}`,
    ].filter(Boolean).join('\n\n')
    return { content: [{ type: 'text', text }], structuredContent: out }
  } catch (err) {
    return fail(err instanceof IncirexError ? err.message : `Diagnosis failed: ${String(err)}`)
  }
})

/* ── list_incidents ─────────────────────────────────────────────────────── */
server.registerTool('list_incidents', {
  title: 'List recent incidents',
  description: 'List recent incidents in the team’s Incirex workspace, newest first, with each one’s root cause and affected module. Use it to check whether a problem has happened before and how it was diagnosed.',
  inputSchema: {
    status: z.string().max(40).optional().describe('Only incidents with this status, for example diagnosed or resolved'),
    limit:  z.number().int().min(1).max(50).default(10).describe('How many to return (1–50, default 10)'),
  },
  annotations: { readOnlyHint: true, openWorldHint: true, idempotentHint: true },
}, async ({ status, limit }) => {
  try {
    const q = new URLSearchParams({ limit: String(limit) })
    if (status) q.set('status', status)
    type Row = { id: string; title: string; status: string; created_at: string; diagnoses?: { root_cause: string; module_affected: string | null; confidence_level: string }[] }
    const { data, total } = await api<{ data: Row[]; total: number }>(`/api/v1/incidents?${q}`)
    if (!data?.length) return { content: [{ type: 'text', text: 'No incidents found.' }] }
    const lines = data.map(i => {
      const d = i.diagnoses?.[0]
      return `- ${i.created_at.slice(0, 10)} · ${i.status} · ${i.title}${d ? `\n  Root cause: ${d.root_cause}${d.module_affected ? ` (${d.module_affected})` : ''}` : ''}\n  ${BASE_URL}/incidents/${i.id}`
    })
    return { content: [{ type: 'text', text: `${data.length} of ${total} incidents:\n\n${lines.join('\n')}` }] }
  } catch (err) {
    return fail(err instanceof IncirexError ? err.message : `Could not list incidents: ${String(err)}`)
  }
})

/* ── triage prompt: a ready-made agent workflow ─────────────────────────── */
server.registerPrompt('triage_murex_incident', {
  title: 'Triage a Murex incident',
  description: 'Step-by-step triage: show what will be shared, diagnose, check for recurrence and draft an update for stakeholders.',
  argsSchema: { log: z.string().describe('The Murex log or error to triage') },
}, ({ log }) => ({
  messages: [{
    role: 'user',
    content: {
      type: 'text',
      text: `Triage this Murex MX.3 incident using the Incirex tools:

1. Call redact_log and tell me in one line how many identifiers will be removed.
2. Call diagnose_murex_log on the original log (it redacts locally before sending).
3. Call list_incidents and say whether this looks like a repeat of a recent incident.
4. Give me: the root cause, the first three things to do now, and a two-sentence status update I can send to the trading desk.

Do not suggest changes to production systems without saying they need an engineer's confirmation.

Log:
${log}`,
    },
  }],
}))

const transport = new StdioServerTransport()
await server.connect(transport)
console.error(`[incirex-mcp] v${VERSION} ready · ${BASE_URL} · API key ${API_KEY ? 'set' : 'NOT set (redact_log only)'}`)
