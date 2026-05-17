import type { DiscoveredServer, Finding, ScanResult } from '../types.js'
import { combineFindings } from '../analyzers/severity.js'
import { scanSecretExposure } from './secret-exposure.js'
import { scanPermissions } from './permission-audit.js'
import { scanPromptInjectionStatic, scanPromptInjectionLive } from './prompt-injection.js'
import { scanToolPoisoning } from './tool-poisoning.js'
import { scanTransportSecurity } from './transport-security.js'
import { scanShadowMcp, loadAllowlist } from './shadow-mcp.js'
import { probeStdioServer } from '../analyzers/stdio-probe.js'

export interface ScanContext {
  connect: boolean
  allowlistPath?: string
  verbose: boolean
}

export async function scanServer(
  server: DiscoveredServer,
  ctx: ScanContext,
): Promise<ScanResult> {
  const findings: Finding[] = []

  findings.push(...scanSecretExposure(server))
  findings.push(...scanPermissions(server))
  findings.push(...scanPromptInjectionStatic(server))
  findings.push(...scanToolPoisoning(server))
  findings.push(...scanTransportSecurity(server))

  if (ctx.allowlistPath) {
    try {
      const allow = loadAllowlist(ctx.allowlistPath)
      findings.push(...scanShadowMcp(server, allow))
    } catch (err) {
      findings.push({
        scanner: 'shadow-mcp',
        category: 'shadow_mcp',
        severity: 'info',
        title: 'Allowlist could not be loaded',
        detail: err instanceof Error ? err.message : String(err),
        recommendation: 'Verify the allowlist path is correct and is valid JSON.',
      })
    }
  }

  if (ctx.connect && server.transport === 'stdio' && server.command) {
    if (ctx.verbose) {
      process.stderr.write(`[probe] ${server.server_name} ← ${server.command}\n`)
    }
    const probe = await probeStdioServer(server)
    if (probe.ok && probe.tools.length > 0) {
      findings.push(...scanPromptInjectionLive(server, probe.tools))
    } else if (!probe.ok) {
      findings.push({
        scanner: 'prompt-injection',
        category: 'prompt_injection',
        severity: 'info',
        title: 'Live probe failed',
        detail: `Could not list tools live: ${probe.error ?? 'unknown'}`,
        location: server.server_name,
        recommendation: 'Static analysis only. Run the server manually to verify safety.',
      })
    }
  }

  return combineFindings(server, findings)
}

export async function scanAll(
  servers: DiscoveredServer[],
  ctx: ScanContext,
): Promise<ScanResult[]> {
  const out: ScanResult[] = []
  for (const s of servers) {
    out.push(await scanServer(s, ctx))
  }
  return out
}
