/* ─────────────────────────────────────────────────────────────────────────────
   Log redaction — strips client-identifying values from Murex logs before they
   leave the browser (and again on the server as a safety net).

   Each distinct value becomes a stable token ([DEAL_1], [CPTY_2] …) so the AI
   can still see that two lines refer to the same deal, without seeing it.
   Technical content — module names, error types, stack traces, timings — is
   left alone because that is what the diagnosis needs.
   ──────────────────────────────────────────────────────────────────────────── */

export type RedactionType =
  | 'EMAIL' | 'IBAN' | 'BIC' | 'IP' | 'HOST' | 'DEAL' | 'CPTY' | 'BOOK' | 'ACCOUNT' | 'USER'

export const REDACTION_LABELS: Record<RedactionType, string> = {
  EMAIL:   'email address',
  IBAN:    'IBAN',
  BIC:     'BIC / SWIFT code',
  IP:      'IP address',
  HOST:    'hostname',
  DEAL:    'deal / trade ID',
  CPTY:    'counterparty',
  BOOK:    'book / portfolio',
  ACCOUNT: 'account number',
  USER:    'user name',
}

export interface RedactionResult {
  text:     string
  total:    number                                   // distinct values redacted
  counts:   Partial<Record<RedactionType, number>>   // distinct values per type
  mapping:  Record<string, string>                    // token → original value (keep local, never send)
}

// Matches our own tokens so a second pass never redacts them again.
const TOKEN = /^\[[A-Z]+_\d+\]$/

interface Rule {
  type: RedactionType
  re:   RegExp
  // Capture group holding the value to replace (0 = whole match)
  group: number
  // Extra check on the captured value, to avoid redacting ordinary words
  accept?: (value: string, match: string) => boolean
}

const hasDigit = (v: string) => /\d/.test(v)
// Looks like a code (has a digit, or is ALL-CAPS), or was written in quotes
const codeLike = (v: string, m: string) => hasDigit(v) || /^[A-Z0-9_.&-]{3,}$/.test(v) || m.includes(`'${v}'`) || m.includes(`"${v}"`)

// Order matters: specific formats first, then keyword=value patterns.
const RULES: Rule[] = [
  { type: 'EMAIL', group: 0, re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
  { type: 'IBAN',  group: 0, re: /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,3})?\b/g },
  // BIC only when labelled — bare 8-letter words (e.g. CRITICAL) look like BICs
  { type: 'BIC',   group: 1, accept: v => v === v.toUpperCase(), re: /\b(?:BIC|SWIFT|BEI|counterparty|cpty|bank|:5[2-9][AD]:|:8[2-8][AJ]:)\s*[:=]?\s*([A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)\b/gi },
  { type: 'BIC',   group: 1, accept: v => COUNTRIES.has(v.slice(4, 6)) && !/^(?:CRITICAL|EXCEPTION|SETTLEMENT)/.test(v), re: /\(([A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)\)/g },
  { type: 'IP',    group: 0, re: /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g },
  { type: 'HOST',  group: 1, re: /\b(?:host|hostname|server|node)\s*[:=]\s*([A-Za-z0-9][A-Za-z0-9.-]{2,})/gi },
  { type: 'CPTY',  group: 0, re: /\b(?:CPTY|CTPY|CTP)[_-][A-Z0-9_-]{2,}\b/g },
  // Labelled field: "Counterparty: Deutsche Bank AG (DEUTDEDB)" → whole name
  { type: 'CPTY',  group: 1, re: /\b(?:counterparty|counter[- ]party|cpty|client|customer|legal[_ ]?entity)(?:[ _-]?(?:name))?\s*:\s*([A-Za-z][^\n(),;|]{1,78}[A-Za-z0-9.])/gi },
  // Quoted names, which may contain spaces: customer 'Acme Treasury Ltd'
  { type: 'CPTY',  group: 1, re: /\b(?:counterparty|counter[- ]party|cpty|client|customer|legal[_ ]?entity)(?:[ _-]?(?:id|code|name))?\s*[:=]?\s*['"]([^'"\n]{2,80})['"]/gi },
  { type: 'CPTY',  group: 1, accept: codeLike, re: /\b(?:counterparty|counter[- ]party|cpty|client|customer|legal[_ ]?entity)(?:[ _-]?(?:id|code|name))?(?:\s*[:=]\s*|\s+)['"]?([A-Za-z0-9][A-Za-z0-9_.&-]{2,})['"]?/gi },
  { type: 'DEAL',  group: 1, accept: hasDigit, re: /\b(?:deal|trade|contract|transaction|txn|package)(?:[ _-]?(?:id|ref|reference|no|num|number|nb))?(?:\s*[#:=]\s*|\s+#?)([A-Z0-9][A-Z0-9_-]{3,})\b/gi },
  { type: 'BOOK',  group: 1, re: /\b(?:portfolio|book|desk|folder)[ _-]?(?:id|name|code)?\s*[:=]\s*'?([A-Za-z0-9][A-Za-z0-9_.-]{1,})'?/gi },
  { type: 'ACCOUNT', group: 1, accept: codeLike, re: /\b(?:(?:(?:nostro|vostro)\s+)?(?:account|acct|a\/c)|nostro|vostro)(?:[ _-]?(?:id|no|num|number))?(?:\s*[#:=]\s*|\s+#?)([A-Z0-9_-]{5,})\b/gi },
  { type: 'USER',  group: 1, re: /\b(?:user|username|login|trader|operator)[ _-]?(?:id|name)?\s*[:=]\s*'?([A-Za-z][A-Za-z0-9._-]{1,})'?/gi },
]

// ISO 3166 country codes (positions 5–6 of a BIC)
const COUNTRIES = new Set(('AD AE AF AG AI AL AM AO AR AT AU AW AZ BA BB BD BE BF BG BH BI BJ BM BN BO BR BS BT BW BY BZ CA CD CF CG CH CI CK CL CM CN CO CR CU CV CY CZ DE DJ DK DM DO DZ EC EE EG ER ES ET FI FJ FK FM FO FR GA GB GD GE GG GH GI GL GM GN GQ GR GT GU GW GY HK HN HR HT HU ID IE IL IM IN IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MG MH MK ML MM MN MO MR MS MT MU MV MW MX MY MZ NA NC NE NG NI NL NO NP NR NZ OM PA PE PF PG PH PK PL PR PS PT PW PY QA RO RS RU RW SA SB SC SD SE SG SI SK SL SM SN SO SR SS ST SV SY SZ TC TD TG TH TJ TL TM TN TO TR TT TV TW TZ UA UG US UY UZ VA VC VE VG VI VN VU WS YE ZA ZM ZW').split(' '))

// Words that look like values after a keyword but are not identifiers.
const SKIP = new Set([
  'NULL', 'NONE', 'UNKNOWN', 'FAILED', 'SUCCESS', 'ERROR', 'TRUE', 'FALSE', 'ID', 'NOT', 'FOUND',
  'IS', 'IN', 'FOR', 'THE', 'WAS', 'HAS', 'WITH', 'AND', 'SIDE', 'LEVEL', 'TYPE', 'DATA', 'STATIC',
])

export function redactLog(input: string): RedactionResult {
  const tokens = new Map<string, string>()          // `${type}:${value}` → token
  const next: Partial<Record<RedactionType, number>> = {}
  let text = input

  const tokenFor = (type: RedactionType, value: string) => {
    const key = `${type}:${value}`
    let t = tokens.get(key)
    if (!t) {
      next[type] = (next[type] ?? 0) + 1
      t = `[${type}_${next[type]}]`
      tokens.set(key, t)
    }
    return t
  }

  for (const rule of RULES) {
    text = text.replace(rule.re, (...args: unknown[]) => {
      const match = args[0] as string
      const value = rule.group === 0 ? match : (args[rule.group] as string | undefined)
      if (!value || TOKEN.test(value) || SKIP.has(value.toUpperCase())) return match
      // Purely numeric values shorter than 4 digits (counts, line numbers) are not IDs
      if (/^\d{1,3}$/.test(value)) return match
      if (rule.accept && !rule.accept(value, match)) return match
      const t = tokenFor(rule.type, value)
      return rule.group === 0 ? t : match.replace(value, t)
    })
  }

  const mapping: Record<string, string> = {}
  for (const [key, t] of tokens) mapping[t] = key.slice(key.indexOf(':') + 1)
  return { text, total: tokens.size, counts: next, mapping }
}

/** "3 identifiers: 2 deal / trade IDs, 1 counterparty" */
export function describeRedaction(r: RedactionResult): string {
  if (r.total === 0) return 'No client identifiers found'
  const parts = (Object.keys(r.counts) as RedactionType[])
    .map(t => `${r.counts[t]} ${REDACTION_LABELS[t]}${(r.counts[t] ?? 0) > 1 ? 's' : ''}`)
  return `${r.total} identifier${r.total > 1 ? 's' : ''} removed: ${parts.join(', ')}`
}
