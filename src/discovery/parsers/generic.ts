import type { DiscoveredServer, Ide, Transport } from '../../types.js'

interface RawMcpServer {
  command?: string
  args?: string[]
  url?: string
  type?: string
  transport?: string
  env?: Record<string, string>
  headers?: Record<string, string>
}

function detectTransport(s: RawMcpServer): Transport {
  const t = (s.type ?? s.transport ?? '').toLowerCase()
  if (t === 'stdio' || t === 'sse' || t === 'streamable-http') return t as Transport
  if (s.url) {
    if (t.includes('sse')) return 'sse'
    if (t.includes('http') || t.includes('stream')) return 'streamable-http'
    return 'sse'
  }
  if (s.command) return 'stdio'
  return 'unknown'
}

/**
 * Extract servers from a parsed JSON config that uses the standard
 * `mcpServers: { name: { ... } }` shape (used by Claude Desktop, Claude Code,
 * Cursor, Windsurf, generic mcp.json). Returns [] for non-matching shapes so
 * the caller can fall back to other parsers.
 */
export function parseMcpServersMap(
  configPath: string,
  ide: Ide,
  raw: unknown,
): DiscoveredServer[] {
  if (!raw || typeof raw !== 'object') return []
  const root = raw as Record<string, unknown>

  const candidate =
    (root.mcpServers as Record<string, RawMcpServer> | undefined) ??
    (root.mcp_servers as Record<string, RawMcpServer> | undefined) ??
    ((root.servers && typeof root.servers === 'object'
      ? (root.servers as Record<string, RawMcpServer>)
      : undefined))

  if (!candidate || typeof candidate !== 'object') return []

  const out: DiscoveredServer[] = []
  for (const [name, srv] of Object.entries(candidate)) {
    if (!srv || typeof srv !== 'object') continue
    out.push({
      ide,
      config_path: configPath,
      server_name: name,
      transport: detectTransport(srv),
      command: srv.command,
      args: Array.isArray(srv.args) ? srv.args.map(String) : undefined,
      url: typeof srv.url === 'string' ? srv.url : undefined,
      env: srv.env && typeof srv.env === 'object' ? srv.env : undefined,
      headers: srv.headers && typeof srv.headers === 'object' ? srv.headers : undefined,
      raw: srv,
    })
  }
  return out
}
