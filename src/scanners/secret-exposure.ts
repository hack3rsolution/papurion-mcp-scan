import type { DiscoveredServer, Finding } from '../types.js'

interface SecretPattern {
  id: string
  type: Finding['category'] | string
  label: string
  regex: RegExp
  severity: 'critical' | 'high'
}

const PATTERNS: SecretPattern[] = [
  {
    id: 'anthropic_key',
    type: 'api_key',
    label: 'Anthropic API key',
    regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
    severity: 'critical',
  },
  {
    id: 'openai_key',
    type: 'api_key',
    label: 'OpenAI API key',
    regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g,
    severity: 'critical',
  },
  {
    id: 'github_pat',
    type: 'api_key',
    label: 'GitHub personal access token',
    regex: /\b(?:ghp|gho|ghu|ghr|ghs)_[A-Za-z0-9]{30,}\b/g,
    severity: 'critical',
  },
  {
    id: 'slack_bot_token',
    type: 'api_key',
    label: 'Slack bot/user token',
    regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
    severity: 'critical',
  },
  {
    id: 'aws_access_key',
    type: 'api_key',
    label: 'AWS access key ID',
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    severity: 'high',
  },
  {
    id: 'google_api_key',
    type: 'api_key',
    label: 'Google API key',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    severity: 'high',
  },
  {
    id: 'stripe_key',
    type: 'api_key',
    label: 'Stripe key',
    regex: /\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{20,}\b/g,
    severity: 'critical',
  },
  {
    id: 'bearer_token',
    type: 'token',
    label: 'Bearer token literal',
    regex: /\bBearer\s+[A-Za-z0-9._~+/=-]{20,}/g,
    severity: 'high',
  },
  {
    id: 'jwt',
    type: 'token',
    label: 'JWT',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    severity: 'high',
  },
  {
    id: 'pg_conn',
    type: 'connection_string',
    label: 'PostgreSQL connection string with credentials',
    regex: /\bpostgres(?:ql)?:\/\/[^\s:@/]+:[^\s@]+@[^\s/]+/g,
    severity: 'critical',
  },
  {
    id: 'mysql_conn',
    type: 'connection_string',
    label: 'MySQL connection string with credentials',
    regex: /\bmysql:\/\/[^\s:@/]+:[^\s@]+@[^\s/]+/g,
    severity: 'critical',
  },
  {
    id: 'mongo_conn',
    type: 'connection_string',
    label: 'MongoDB connection string with credentials',
    regex: /\bmongodb(?:\+srv)?:\/\/[^\s:@/]+:[^\s@]+@[^\s/]+/g,
    severity: 'critical',
  },
]

// Names of env / header keys that strongly suggest a secret.
const SECRET_KEY_NAMES =
  /(?:^|[_-])(?:key|token|secret|password|passwd|pwd|api[_-]?key|access[_-]?key|auth|credential|client[_-]?secret|private[_-]?key|webhook[_-]?secret)(?:$|[_-])/i

// Hint that the env value is a reference, not a literal.
function looksLikeReference(value: string): boolean {
  const trimmed = value.trim()
  if (!trimmed) return true
  if (trimmed.startsWith('$')) return true
  if (/^\$\{[^}]+\}$/.test(trimmed)) return true
  if (/^op:\/\//i.test(trimmed)) return true
  if (/^aws-secrets:/i.test(trimmed)) return true
  if (/^vault:/i.test(trimmed)) return true
  if (trimmed.toUpperCase() === trimmed && /^[A-Z][A-Z0-9_]+$/.test(trimmed)) {
    // bare env var reference like API_KEY
    return true
  }
  return false
}

function preview(value: string): string {
  const v = String(value)
  if (v.length <= 8) return `${v.slice(0, 2)}****`
  return `${v.slice(0, 4)}****${v.slice(-2)}`
}

function entropy(s: string): number {
  if (s.length < 1) return 0
  const counts = new Map<string, number>()
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1)
  let h = 0
  for (const c of counts.values()) {
    const p = c / s.length
    h -= p * Math.log2(p)
  }
  return h
}

function isHighEntropy(value: string): boolean {
  const v = value.trim()
  if (v.length < 32) return false
  if (/\s/.test(v)) return false
  if (!/^[A-Za-z0-9+/=_\-.~]+$/.test(v)) return false
  return entropy(v) >= 4.2
}

function scanString(
  value: string,
  location: string,
  recommendation: string,
): Finding[] {
  const out: Finding[] = []
  if (!value || typeof value !== 'string') return out

  for (const pat of PATTERNS) {
    pat.regex.lastIndex = 0
    const matches = value.match(pat.regex)
    if (!matches) continue
    for (const m of matches) {
      out.push({
        scanner: 'secret-exposure',
        category: 'secret_exposure',
        severity: pat.severity,
        title: `${pat.label} hardcoded`,
        detail: `Detected ${pat.label.toLowerCase()} pattern in ${location}.`,
        location,
        evidence: preview(m),
        recommendation,
        confidence: 'high',
      })
    }
  }
  return out
}

export function scanSecretExposure(server: DiscoveredServer): Finding[] {
  const findings: Finding[] = []

  // env values
  if (server.env) {
    for (const [k, v] of Object.entries(server.env)) {
      const loc = `env.${k}`
      if (!v) continue
      if (looksLikeReference(v)) continue
      findings.push(
        ...scanString(
          v,
          loc,
          'Move the secret to an environment variable, OS keychain, or secret manager. The MCP config file is often committed to git.',
        ),
      )
      if (SECRET_KEY_NAMES.test(k) && !looksLikeReference(v)) {
        // generic catch-all if the key name screams secret and the value
        // looks like a credential rather than a reference.
        const alreadyFlagged = findings.some(
          (f) => f.location === loc && f.confidence === 'high',
        )
        if (!alreadyFlagged && isHighEntropy(v)) {
          findings.push({
            scanner: 'secret-exposure',
            category: 'secret_exposure',
            severity: 'high',
            title: `Likely secret in ${k}`,
            detail: `${k} contains a high-entropy literal value rather than a reference.`,
            location: loc,
            evidence: preview(v),
            recommendation:
              'Replace with an env-var reference (e.g. ${' + k + '}) or secret manager URI.',
            confidence: 'medium',
          })
        }
      }
    }
  }

  // headers
  if (server.headers) {
    for (const [k, v] of Object.entries(server.headers)) {
      const loc = `headers.${k}`
      if (!v) continue
      if (looksLikeReference(v)) continue
      findings.push(
        ...scanString(
          v,
          loc,
          'Pass auth via environment variable substitution, not a static header value in the config file.',
        ),
      )
    }
  }

  // args
  if (server.args) {
    for (let i = 0; i < server.args.length; i++) {
      const v = server.args[i]
      const loc = `args[${i}]`
      findings.push(
        ...scanString(
          v,
          loc,
          'Avoid passing secrets as command-line arguments; they leak via `ps` and shell history.',
        ),
      )
    }
  }

  // url query string
  if (server.url) {
    findings.push(
      ...scanString(
        server.url,
        'url',
        'Move credentials out of the URL into Authorization headers or env vars.',
      ),
    )
  }

  return findings
}
