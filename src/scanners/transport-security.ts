import type { DiscoveredServer, Finding } from '../types.js'

function hasAuthHeader(server: DiscoveredServer): boolean {
  if (!server.headers) return false
  for (const k of Object.keys(server.headers)) {
    if (k.toLowerCase() === 'authorization' || k.toLowerCase() === 'x-api-key') return true
  }
  return false
}

function parseUrl(u: string): URL | null {
  try {
    return new URL(u)
  } catch {
    return null
  }
}

const SUSPICIOUS_PORTS = new Set(['3000', '8000', '8080', '8888', '5000'])

export function scanTransportSecurity(server: DiscoveredServer): Finding[] {
  if (server.transport === 'stdio') return []
  if (!server.url) return []
  const findings: Finding[] = []

  const url = parseUrl(server.url)
  if (!url) {
    findings.push({
      scanner: 'transport-security',
      category: 'transport_security',
      severity: 'low',
      title: 'Unparseable URL',
      detail: `Could not parse url=${server.url}`,
      location: 'url',
      evidence: server.url,
      recommendation: 'Fix the URL format.',
      confidence: 'high',
    })
    return findings
  }

  const isLocal =
    url.hostname === 'localhost' ||
    url.hostname === '127.0.0.1' ||
    url.hostname === '::1'

  if (url.protocol === 'http:' && !isLocal) {
    findings.push({
      scanner: 'transport-security',
      category: 'transport_security',
      severity: 'high',
      title: 'HTTP (unencrypted) MCP endpoint',
      detail:
        'Remote MCP traffic is sent over plaintext HTTP, vulnerable to sniffing and MITM.',
      location: 'url',
      evidence: `${url.protocol}//${url.host}`,
      recommendation: 'Switch the server to HTTPS.',
      confidence: 'high',
    })
  } else if (url.protocol === 'http:' && isLocal) {
    findings.push({
      scanner: 'transport-security',
      category: 'transport_security',
      severity: 'low',
      title: 'HTTP localhost endpoint',
      detail: 'Localhost HTTP is generally OK but verify no port-forwarding exposes it.',
      location: 'url',
      evidence: `${url.protocol}//${url.host}`,
      recommendation: 'For laptops on untrusted networks, prefer HTTPS even on localhost.',
      confidence: 'medium',
    })
  }

  if (url.hostname === '0.0.0.0') {
    findings.push({
      scanner: 'transport-security',
      category: 'transport_security',
      severity: 'high',
      title: 'Bound to 0.0.0.0',
      detail: '0.0.0.0 exposes the MCP endpoint on every network interface.',
      location: 'url',
      evidence: server.url,
      recommendation: 'Bind to 127.0.0.1 or a specific interface.',
      confidence: 'high',
    })
  }

  if (!hasAuthHeader(server) && !isLocal) {
    findings.push({
      scanner: 'transport-security',
      category: 'transport_security',
      severity: 'high',
      title: 'No auth header on remote MCP endpoint',
      detail: 'Remote endpoint has no Authorization / X-API-Key header configured.',
      location: 'headers',
      recommendation: 'Add an Authorization header backed by env-var substitution.',
      confidence: 'medium',
    })
  }

  if (url.port && SUSPICIOUS_PORTS.has(url.port) && !isLocal) {
    findings.push({
      scanner: 'transport-security',
      category: 'transport_security',
      severity: 'medium',
      title: `Common dev port (${url.port}) on remote host`,
      detail: 'Running an MCP endpoint on a well-known dev port increases attacker discoverability.',
      location: 'url',
      evidence: `${url.host}`,
      recommendation: 'Use a less obvious port and consider an authenticating reverse proxy.',
      confidence: 'low',
    })
  }

  return findings
}
