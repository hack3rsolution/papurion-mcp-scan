import chalk from 'chalk'
import path from 'node:path'
import os from 'node:os'
import type { ScanRun, ScanResult, Severity, Finding } from '../types.js'

function sevDot(s: Severity): string {
  switch (s) {
    case 'critical':
      return chalk.red('🔴')
    case 'high':
      return chalk.red('🟠')
    case 'medium':
      return chalk.yellow('🟡')
    case 'low':
      return chalk.green('🟢')
    case 'info':
    default:
      return chalk.gray('⚪')
  }
}

function sevLabel(s: Severity): string {
  switch (s) {
    case 'critical':
      return chalk.bold.red('CRITICAL')
    case 'high':
      return chalk.red('HIGH')
    case 'medium':
      return chalk.yellow('MEDIUM')
    case 'low':
      return chalk.green('LOW')
    case 'info':
    default:
      return chalk.gray('INFO')
  }
}

function shortPath(p: string): string {
  const home = os.homedir()
  if (p.startsWith(home)) return '~' + p.slice(home.length)
  return p
}

function ideName(ide: string): string {
  switch (ide) {
    case 'claude_code':
      return 'Claude Code'
    case 'claude_desktop':
      return 'Claude Desktop'
    case 'cursor':
      return 'Cursor'
    case 'vscode':
      return 'VS Code'
    case 'windsurf':
      return 'Windsurf'
    default:
      return ide
  }
}

interface PrintOptions {
  minSeverity?: Severity
  showScanned?: boolean
  scanned?: Array<{ ide: string; path: string; found: boolean }>
}

const ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info']
function meets(min: Severity | undefined, s: Severity): boolean {
  if (!min) return true
  return ORDER.indexOf(s) <= ORDER.indexOf(min)
}

export function printRun(run: ScanRun, opts: PrintOptions = {}): void {
  console.log()
  console.log(chalk.bold('🐉 Papurion MCP Security Scanner'), chalk.gray(`v${run.scanner_version}`))
  console.log()

  if (opts.showScanned && opts.scanned) {
    console.log(chalk.bold('📍 Scanning MCP configurations...'))
    const seen = new Set<string>()
    for (const e of opts.scanned) {
      const key = `${e.ide}::${e.path}`
      if (seen.has(key)) continue
      seen.add(key)
      const mark = e.found ? chalk.green('✓') : chalk.gray('·')
      const tag = chalk.dim(`[${ideName(e.ide)}]`)
      console.log(`   ${mark} ${tag} ${shortPath(e.path)}`)
    }
    console.log()
  }

  if (run.parse_errors.length > 0) {
    console.log(chalk.yellow.bold('⚠ Parse errors:'))
    for (const pe of run.parse_errors) {
      console.log(chalk.yellow(`   ${shortPath(pe.path)} — ${pe.error}`))
    }
    console.log()
  }

  const issueCount = Object.entries(run.summary)
    .filter(([k]) => k !== 'info')
    .reduce((acc, [, n]) => acc + n, 0)

  console.log(chalk.dim('═══════════════════════════════════════════════════════'))
  console.log(
    ` ${run.discovered_count} MCP servers found · ${chalk.bold(
      String(issueCount),
    )} issues detected`,
  )
  console.log(chalk.dim('═══════════════════════════════════════════════════════'))
  console.log()

  // Sort results by severity then server name
  const ordered = [...run.results].sort((a, b) => {
    const da = ORDER.indexOf(a.overall_severity)
    const db = ORDER.indexOf(b.overall_severity)
    if (da !== db) return da - db
    return a.server.server_name.localeCompare(b.server.server_name)
  })

  let printedAny = false
  for (const r of ordered) {
    const visible = r.findings.filter((f) => meets(opts.minSeverity, f.severity))
    if (visible.length === 0) continue
    printedAny = true
    const tag = chalk.dim(`(${ideName(r.server.ide)})`)
    console.log(`${sevDot(r.overall_severity)} ${sevLabel(r.overall_severity)} — ${chalk.bold(r.server.server_name)} ${tag}`)
    console.log(chalk.dim(`   ${shortPath(r.server.config_path)} · risk ${r.risk_score}`))
    for (const f of visible) {
      printFinding(f)
    }
    console.log()
  }

  if (!printedAny) {
    console.log(chalk.green('✓ No issues at or above the selected severity.'))
    console.log()
  }

  console.log(chalk.dim('───────────────────────────────────────────────────────'))
  console.log(
    ` Summary: ${run.summary.critical} critical · ${run.summary.high} high · ${run.summary.medium} medium · ${run.summary.low} low · ${run.summary.info} info`,
  )
  console.log(
    chalk.dim(' Full report: papurion-mcp-scan --output json -f report.json'),
  )
  console.log(chalk.dim('═══════════════════════════════════════════════════════'))
}

function printFinding(f: Finding): void {
  const lead = `   ${sevDot(f.severity)} ${chalk.bold(f.title)}`
  console.log(lead)
  if (f.location) console.log(chalk.dim(`      @ ${f.location}`))
  console.log(`      ${f.detail}`)
  if (f.evidence) console.log(chalk.dim(`      evidence: ${f.evidence}`))
  console.log(chalk.cyan(`      → ${f.recommendation}`))
}

export function printList(run: ScanRun): void {
  console.log()
  console.log(chalk.bold('Discovered MCP servers:'))
  for (const r of run.results) {
    console.log(
      `  ${chalk.dim('[' + ideName(r.server.ide) + ']')} ${chalk.bold(r.server.server_name)} ${chalk.dim(
        `(${r.server.transport})`,
      )} ${chalk.dim(shortPath(r.server.config_path))}`,
    )
  }
  console.log()
}
