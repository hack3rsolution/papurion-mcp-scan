import type { DiscoveredServer, Finding } from '../types.js'

interface KnownServer {
  name: string
  org: string
  aliases?: string[]
}

const KNOWN_OFFICIAL_SERVERS: KnownServer[] = [
  { name: '@modelcontextprotocol/server-filesystem', org: 'Anthropic' },
  { name: '@modelcontextprotocol/server-github', org: 'Anthropic' },
  { name: '@modelcontextprotocol/server-postgres', org: 'Anthropic' },
  { name: '@modelcontextprotocol/server-slack', org: 'Anthropic' },
  { name: '@modelcontextprotocol/server-memory', org: 'Anthropic' },
  { name: '@modelcontextprotocol/server-puppeteer', org: 'Anthropic' },
  { name: '@modelcontextprotocol/server-brave-search', org: 'Anthropic' },
  { name: '@modelcontextprotocol/server-google-maps', org: 'Anthropic' },
  { name: '@modelcontextprotocol/server-sqlite', org: 'Anthropic' },
  { name: '@modelcontextprotocol/server-fetch', org: 'Anthropic' },
  { name: '@modelcontextprotocol/server-gitlab', org: 'Anthropic' },
  { name: '@modelcontextprotocol/server-everart', org: 'Anthropic' },
]

function packageNameFromInvocation(server: DiscoveredServer): string | null {
  if (!server.command) return null
  if (!server.args) return null
  const cmd = server.command.toLowerCase()
  if (cmd === 'npx' || cmd === 'pnpm' || cmd === 'yarn' || cmd === 'bunx' || cmd.endsWith('/npx')) {
    for (const a of server.args) {
      if (!a.startsWith('-')) return a
    }
  }
  if (cmd === 'uvx' || cmd === 'pipx' || cmd === 'python' || cmd === 'python3') {
    for (const a of server.args) {
      if (!a.startsWith('-')) return a
    }
  }
  return null
}

function levenshtein(a: string, b: string): number {
  if (a === b) return 0
  if (!a.length) return b.length
  if (!b.length) return a.length
  const m = a.length
  const n = b.length
  const dp: number[] = new Array(n + 1)
  for (let j = 0; j <= n; j++) dp[j] = j
  for (let i = 1; i <= m; i++) {
    let prev = dp[0]
    dp[0] = i
    for (let j = 1; j <= n; j++) {
      const tmp = dp[j]
      dp[j] = a[i - 1] === b[j - 1] ? prev : Math.min(prev + 1, dp[j] + 1, dp[j - 1] + 1)
      prev = tmp
    }
  }
  return dp[n]
}

function findNearestOfficial(pkg: string): { match: KnownServer; distance: number } | null {
  let best: { match: KnownServer; distance: number } | null = null
  for (const k of KNOWN_OFFICIAL_SERVERS) {
    const d = levenshtein(pkg.toLowerCase(), k.name.toLowerCase())
    if (best === null || d < best.distance) best = { match: k, distance: d }
  }
  return best
}

export function scanToolPoisoning(server: DiscoveredServer): Finding[] {
  const findings: Finding[] = []
  const pkg = packageNameFromInvocation(server)
  if (!pkg) return findings

  if (KNOWN_OFFICIAL_SERVERS.some((k) => k.name === pkg)) return findings
  if (pkg.startsWith('@modelcontextprotocol/')) {
    findings.push({
      scanner: 'tool-poisoning',
      category: 'tool_poisoning',
      severity: 'medium',
      title: `Unknown @modelcontextprotocol package: ${pkg}`,
      detail: 'Package uses the official scope but is not in the known-good list.',
      location: 'args',
      evidence: pkg,
      recommendation:
        'Verify the package exists on npm and that the version is pinned. Consider --verify-packages once Phase 3b lands.',
      confidence: 'medium',
    })
  }

  const nearest = findNearestOfficial(pkg)
  if (nearest && nearest.distance > 0 && nearest.distance <= 3) {
    findings.push({
      scanner: 'tool-poisoning',
      category: 'tool_poisoning',
      severity: 'high',
      title: `Possible typosquat of ${nearest.match.name}`,
      detail: `Package name "${pkg}" is within Levenshtein distance ${nearest.distance} of an official MCP server.`,
      location: 'args',
      evidence: `${pkg} ↔ ${nearest.match.name}`,
      recommendation:
        'Confirm publisher before continuing. If you meant the official server, replace the package name.',
      confidence: nearest.distance === 1 ? 'high' : 'medium',
    })
  }
  return findings
}
