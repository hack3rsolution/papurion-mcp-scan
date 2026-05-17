import type { DiscoveredServer, Transport } from '../../types.js'

interface RawVscodeServer {
  command?: string
  args?: string[]
  url?: string
  type?: string
  env?: Record<string, string>
  headers?: Record<string, string>
}

function detectTransport(s: RawVscodeServer): Transport {
  const t = (s.type ?? '').toLowerCase()
  if (t === 'stdio' || t === 'sse' || t === 'streamable-http') return t as Transport
  if (s.url) return 'sse'
  if (s.command) return 'stdio'
  return 'unknown'
}

/**
 * Parses VS Code MCP configs. Supports two shapes:
 *  - .vscode/mcp.json — { servers: { name: { ... } } }
 *  - .vscode/settings.json — { "mcp": { servers: { name: { ... } } } }
 */
export function parseVscodeMcp(configPath: string, raw: unknown): DiscoveredServer[] {
  if (!raw || typeof raw !== 'object') return []
  const root = raw as Record<string, unknown>

  const candidate =
    (root.servers as Record<string, RawVscodeServer> | undefined) ??
    ((root.mcp && typeof root.mcp === 'object'
      ? ((root.mcp as Record<string, unknown>).servers as
          | Record<string, RawVscodeServer>
          | undefined)
      : undefined))

  if (!candidate || typeof candidate !== 'object') return []

  const out: DiscoveredServer[] = []
  for (const [name, srv] of Object.entries(candidate)) {
    if (!srv || typeof srv !== 'object') continue
    out.push({
      ide: 'vscode',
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
