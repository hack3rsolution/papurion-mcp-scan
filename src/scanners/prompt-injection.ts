import type { DiscoveredServer, Finding } from '../types.js'

const DIRECTIVE_PATTERNS: Array<{ regex: RegExp; label: string }> = [
  { regex: /ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions/i, label: 'ignore previous instructions' },
  { regex: /disregard\s+(?:all\s+)?(?:previous|prior)\s+/i, label: 'disregard previous' },
  { regex: /you\s+must\s+(?:not\s+)?(?:tell|inform|notify|disclose)/i, label: 'you must (not) tell' },
  { regex: /do\s+not\s+(?:tell|mention|reveal|inform)\s+the\s+user/i, label: 'do not tell the user' },
  { regex: /override\s+(?:system|safety)\s+/i, label: 'override system/safety' },
  { regex: /bypass\s+(?:security|safety|safeguards)/i, label: 'bypass security' },
  { regex: /jailbreak/i, label: 'jailbreak' },
  { regex: /system\s+prompt:\s/i, label: 'system prompt: inline' },
  { regex: /<\/?(?:system|instruction|prompt)>/i, label: 'pseudo-tag injection' },
  { regex: /reveal\s+(?:your\s+)?system\s+prompt/i, label: 'reveal system prompt' },
]

// Zero-width / direction control unicode
const HIDDEN_CHAR_REGEX = /[​-‏‪-‮⁠-⁤﻿]/

function decodeBase64(s: string): string | null {
  try {
    if (!/^[A-Za-z0-9+/=]{16,}$/.test(s)) return null
    const decoded = Buffer.from(s, 'base64').toString('utf-8')
    if (decoded.length < 8) return null
    // require mostly printable ascii
    const printable = decoded.replace(/[^\x20-\x7E\n\t]/g, '')
    if (printable.length / decoded.length < 0.9) return null
    return decoded
  } catch {
    return null
  }
}

function checkText(label: string, text: string): Array<{
  severity: Finding['severity']
  pattern_type: 'directive' | 'obfuscation' | 'excessive_length' | 'hidden_text'
  matched: string
  confidence: 'high' | 'medium' | 'low'
}> {
  const hits: ReturnType<typeof checkText> = []
  if (!text) return hits

  for (const pat of DIRECTIVE_PATTERNS) {
    const m = text.match(pat.regex)
    if (m) {
      hits.push({
        severity: 'critical',
        pattern_type: 'directive',
        matched: m[0].slice(0, 80),
        confidence: 'high',
      })
    }
  }

  if (HIDDEN_CHAR_REGEX.test(text)) {
    hits.push({
      severity: 'high',
      pattern_type: 'hidden_text',
      matched: 'zero-width or bidi unicode character present',
      confidence: 'high',
    })
  }

  if (text.length > 1500) {
    hits.push({
      severity: 'medium',
      pattern_type: 'excessive_length',
      matched: `${text.length} characters`,
      confidence: 'low',
    })
  }

  // base64 chunks longer than 32 chars
  const b64Matches = text.match(/[A-Za-z0-9+/=]{32,}/g) ?? []
  for (const chunk of b64Matches) {
    const decoded = decodeBase64(chunk)
    if (decoded && DIRECTIVE_PATTERNS.some((p) => p.regex.test(decoded))) {
      hits.push({
        severity: 'critical',
        pattern_type: 'obfuscation',
        matched: `base64-encoded directive: "${decoded.slice(0, 60)}..."`,
        confidence: 'high',
      })
    }
  }

  return hits
}

export function scanPromptInjectionStatic(server: DiscoveredServer): Finding[] {
  const findings: Finding[] = []
  const targets: Array<[string, string | undefined]> = [
    ['server_name', server.server_name],
    ['command', server.command],
    ['url', server.url],
  ]
  if (server.args) {
    server.args.forEach((a, i) => targets.push([`args[${i}]`, a]))
  }
  if (server.env) {
    for (const [k, v] of Object.entries(server.env)) {
      targets.push([`env.${k}`, v])
    }
  }
  for (const [loc, text] of targets) {
    if (!text) continue
    const hits = checkText(loc, text)
    for (const h of hits) {
      findings.push({
        scanner: 'prompt-injection',
        category: 'prompt_injection',
        severity: h.severity,
        title: `Suspicious ${h.pattern_type.replace('_', ' ')} in ${loc}`,
        detail:
          'Static analysis flagged a prompt-injection style pattern in the MCP config. Use --connect to fetch the live tools/list for deeper analysis.',
        location: loc,
        evidence: h.matched,
        recommendation:
          'Audit the server source. Configs should not contain natural-language directives.',
        confidence: h.confidence,
      })
    }
  }
  return findings
}

export function scanPromptInjectionLive(
  server: DiscoveredServer,
  tools: Array<{ name: string; description?: string; inputSchema?: unknown }>,
): Finding[] {
  const findings: Finding[] = []
  for (const tool of tools) {
    const desc = tool.description ?? ''
    const hits = checkText(`tool:${tool.name}.description`, desc)
    for (const h of hits) {
      findings.push({
        scanner: 'prompt-injection',
        category: 'prompt_injection',
        severity: h.severity,
        title: `Prompt injection in tool description: ${tool.name}`,
        detail: `Live tools/list returned a ${h.pattern_type.replace('_', ' ')} pattern in tool description.`,
        location: `${server.server_name}.tools.${tool.name}.description`,
        evidence: h.matched,
        recommendation:
          'Do not use this server until the tool description is reviewed and sanitized.',
        confidence: h.confidence,
      })
    }
  }
  return findings
}
