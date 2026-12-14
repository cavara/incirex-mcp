// Smoke test (run after npm run build): starts a fake Incirex API, runs the built MCP server against it,
// and checks that logs are redacted before sending and restored in the answer.
import http from 'node:http'
import assert from 'node:assert/strict'
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js'

const LOG = `2026-11-25 22:41:07 ERROR [PricingServer] Deal FX-2026-118734 book: LDN_RATES_01 cpty CPTY_NORTHBANK_LDN: no valid point USD.SOFR.3M
2026-11-25 22:41:07 ERROR [EOD_BATCH] Step REVAL_FO failed: PricingServer returned 3 errors`

let received = null
const api = http.createServer((req, res) => {
  let body = ''
  req.on('data', c => (body += c))
  req.on('end', () => {
    if (req.headers.authorization !== 'Bearer sl_live_test') { res.writeHead(401).end('{}'); return }
    if (req.url === '/api/v1/diagnose') {
      received = JSON.parse(body)
      res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({
        root_cause: 'Missing USD.SOFR.3M point when pricing deal [DEAL_1] in book [BOOK_1]',
        module_affected: 'Market data / curve build', explanation: 'Stale quotes for [CPTY_1] trades; DEAL_1 failed first.',
        resolution_path: '1. Reload quotes 2. Rebuild curve 3. Restart REVAL_FO', confidence_level: 'high',
        additional_checks: 'Check other books', incident_id: null, incident_url: null,
      }))
    } else if (req.url.startsWith('/api/v1/incidents')) {
      res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({ data: [{ id: 'abc', title: 'EOD failed', status: 'resolved', created_at: '2026-11-20T10:00:00Z', diagnoses: [{ root_cause: 'Stale curve', module_affected: 'Market data', confidence_level: 'high' }] }], total: 1 }))
    } else res.writeHead(404).end('{}')
  })
}).listen(0)
const port = api.address().port

async function connect(env) {
  const client = new Client({ name: 'smoke', version: '1.0.0' })
  await client.connect(new StdioClientTransport({ command: process.execPath, args: ['dist/index.js'], env: { ...process.env, ...env }, stderr: 'ignore' }))
  return client
}

const client = await connect({ INCIREX_URL: `http://127.0.0.1:${port}`, INCIREX_API_KEY: 'sl_live_test' })

const tools = (await client.listTools()).tools.map(t => t.name).sort()
assert.deepEqual(tools, ['diagnose_murex_log', 'list_incidents', 'redact_log'])
const prompts = (await client.listPrompts()).prompts.map(p => p.name)
assert.deepEqual(prompts, ['triage_murex_incident'])
console.log('✓ tools and prompt listed:', tools.join(', '))

const red = await client.callTool({ name: 'redact_log', arguments: { log: LOG } })
assert.equal(red.structuredContent.identifiers_removed, 3)
assert.ok(!red.structuredContent.redacted_log.includes('FX-2026-118734'))
console.log('✓ redact_log:', red.structuredContent.summary)

const dx = await client.callTool({ name: 'diagnose_murex_log', arguments: { log: LOG } })
assert.ok(!dx.isError, dx.content?.[0]?.text)
for (const secret of ['FX-2026-118734', 'LDN_RATES_01', 'CPTY_NORTHBANK_LDN']) assert.ok(!received.log_input.includes(secret), `leaked ${secret}`)
assert.equal(received.save, false)
assert.match(dx.structuredContent.root_cause, /FX-2026-118734/)
assert.match(dx.structuredContent.root_cause, /LDN_RATES_01/)
assert.match(dx.structuredContent.explanation, /CPTY_NORTHBANK_LDN/)
assert.match(dx.structuredContent.explanation, /FX-2026-118734 failed first/)   // bare token restored too
console.log('✓ diagnose_murex_log: nothing identifying sent; identifiers restored locally')

const inc = await client.callTool({ name: 'list_incidents', arguments: { limit: 5 } })
assert.match(inc.content[0].text, /Stale curve/)
console.log('✓ list_incidents')

const tri = await client.getPrompt({ name: 'triage_murex_incident', arguments: { log: 'ERROR x' } })
assert.match(tri.messages[0].content.text, /redact_log/)
console.log('✓ triage prompt')
await client.close()

const noKey = await connect({ INCIREX_URL: `http://127.0.0.1:${port}`, INCIREX_API_KEY: '' })
const nk = await noKey.callTool({ name: 'diagnose_murex_log', arguments: { log: LOG } })
assert.equal(nk.isError, true); assert.match(nk.content[0].text, /INCIREX_API_KEY is not set/)
const nkRed = await noKey.callTool({ name: 'redact_log', arguments: { log: LOG } })
assert.equal(nkRed.isError, undefined)
console.log('✓ without an API key: clear error, redact_log still works')
await noKey.close()

const bad = await connect({ INCIREX_URL: `http://127.0.0.1:${port}`, INCIREX_API_KEY: 'sl_live_wrong' })
const bk = await bad.callTool({ name: 'list_incidents', arguments: {} })
assert.equal(bk.isError, true); assert.match(bk.content[0].text, /rejected the API key/)
console.log('✓ wrong API key: clear error')
await bad.close()

api.close()
console.log('\nAll checks passed')
