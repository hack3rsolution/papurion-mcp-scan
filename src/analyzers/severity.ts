import type { Finding, ScanResult, Severity, DiscoveredServer } from '../types.js'

const ORDER: Severity[] = ['info', 'low', 'medium', 'high', 'critical']

function rank(s: Severity): number {
  return ORDER.indexOf(s)
}

function severityFromRank(r: number): Severity {
  const clamped = Math.max(0, Math.min(ORDER.length - 1, r))
  return ORDER[clamped]
}

function bumpSeverity(s: Severity, delta: number): Severity {
  return severityFromRank(rank(s) + delta)
}

const FALLBACK_SEVERITY_SCORE: Record<Severity, number> = {
  info: 5,
  low: 25,
  medium: 50,
  high: 75,
  critical: 95,
}

export function combineFindings(
  server: DiscoveredServer,
  findings: Finding[],
): ScanResult {
  if (findings.length === 0) {
    return { server, findings, overall_severity: 'info', risk_score: 0 }
  }

  // Modifier: prompt-injection + permission → critical
  const hasInjection = findings.some((f) => f.category === 'prompt_injection')
  const hasPermission = findings.some((f) => f.category === 'permission')
  const hasSecret = findings.some((f) => f.category === 'secret_exposure')
  const isRemote = server.transport !== 'stdio' && !!server.url

  let top: Severity = 'info'
  for (const f of findings) {
    if (rank(f.severity) > rank(top)) top = f.severity
  }

  if (hasInjection && hasPermission) top = bumpSeverity(top, 1)
  if (hasSecret && isRemote) top = bumpSeverity(top, 1)
  if (rank(top) > rank('critical')) top = 'critical'

  // risk score: weighted sum capped at 100
  let score = 0
  for (const f of findings) {
    score += FALLBACK_SEVERITY_SCORE[f.severity] / 2
  }
  if (hasInjection && hasPermission) score += 15
  if (hasSecret && isRemote) score += 10
  score = Math.min(100, Math.round(score))

  return { server, findings, overall_severity: top, risk_score: score }
}

export function summarize(results: ScanResult[]): Record<Severity, number> {
  const summary: Record<Severity, number> = {
    info: 0,
    low: 0,
    medium: 0,
    high: 0,
    critical: 0,
  }
  for (const r of results) {
    for (const f of r.findings) {
      summary[f.severity] += 1
    }
  }
  return summary
}

export function severityAtLeast(a: Severity, b: Severity): boolean {
  return rank(a) >= rank(b)
}

export function parseSeverity(s: string): Severity | null {
  const v = s.toLowerCase()
  if (ORDER.includes(v as Severity)) return v as Severity
  return null
}
