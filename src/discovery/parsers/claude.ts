import type { DiscoveredServer } from '../../types.js'
import { parseMcpServersMap } from './generic.js'

/**
 * Claude Code's ~/.claude.json stores MCP servers in two places:
 *  - top-level `mcpServers` (rare)
 *  - `projects.<project-path>.mcpServers` (typical, per-project scope)
 *
 * We surface both and tag the server_name with the project scope where applicable.
 */
export function parseClaudeCodeConfig(
  configPath: string,
  raw: unknown,
): DiscoveredServer[] {
  if (!raw || typeof raw !== 'object') return []
  const root = raw as Record<string, unknown>

  const out: DiscoveredServer[] = []
  out.push(...parseMcpServersMap(configPath, 'claude_code', raw))

  const projects = root.projects
  if (projects && typeof projects === 'object') {
    for (const [projPath, projVal] of Object.entries(projects)) {
      if (!projVal || typeof projVal !== 'object') continue
      const projServers = parseMcpServersMap(configPath, 'claude_code', projVal)
      for (const s of projServers) {
        out.push({
          ...s,
          server_name: `${s.server_name} [scope=${projPath}]`,
        })
      }
    }
  }

  return out
}
