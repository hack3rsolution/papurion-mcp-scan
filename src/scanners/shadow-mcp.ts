import fs from 'node:fs'
import path from 'node:path'
import type { DiscoveredServer, Finding } from '../types.js'

interface McpAllowlist {
  version: string
  org_name?: string
  allowed_servers: Array<{
    package: string
    max_version?: string
    allowed_transports?: Array<'stdio' | 'sse' | 'streamable-http'>
    notes?: string
  }>
  updated_at?: string
}

let cachedAllowlist: { path: string; data: McpAllowlist | null } | null = null

export function loadAllowlist(p: string | undefined): McpAllowlist | null {
  if (!p) return null
  if (cachedAllowlist && cachedAllowlist.path === p) return cachedAllowlist.data
  try {
    const text = fs.readFileSync(path.resolve(p), 'utf-8')
    const data = JSON.parse(text) as McpAllowlist
    cachedAllowlist = { path: p, data }
    return data
  } catch (err) {
    cachedAllowlist = { path: p, data: null }
    throw new Error(
      `Failed to read allowlist ${p}: ${err instanceof Error ? err.message : String(err)}`,
    )
  }
}

function serverIdentifier(server: DiscoveredServer): string | null {
  if (server.command) {
    if (server.args && server.args.length > 0) {
      const first = server.args.find((a) => !a.startsWith('-'))
      if (first) return first
    }
    return server.command
  }
  if (server.url) {
    try {
      const u = new URL(server.url)
      return `${u.protocol}//${u.host}`
    } catch {
      return server.url
    }
  }
  return null
}

export function scanShadowMcp(
  server: DiscoveredServer,
  allowlist: McpAllowlist | null,
): Finding[] {
  if (!allowlist) return []
  const id = serverIdentifier(server)
  if (!id) return []

  const allowed = allowlist.allowed_servers.some((entry) => {
    if (entry.package === id) return true
    if (id.startsWith(entry.package + '@')) return true
    return false
  })

  if (allowed) return []

  return [
    {
      scanner: 'shadow-mcp',
      category: 'shadow_mcp',
      severity: 'high',
      title: `Server not in organization allowlist: ${id}`,
      detail: `"${server.server_name}" (${id}) does not appear in ${allowlist.org_name ?? 'the org'} allowlist.`,
      location: server.config_path,
      evidence: id,
      recommendation:
        'Either remove the server, request an allowlist update, or run with --allowlist=none to skip this check.',
      confidence: 'high',
    },
  ]
}
