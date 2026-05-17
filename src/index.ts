import fs from 'node:fs/promises'
import { Command } from 'commander'
import chalk from 'chalk'
import {
  discoverFromGlobals,
  discoverFromDirectory,
  discoverFromPath,
  type DiscoveryResult,
} from './discovery/discover.js'
import { scanAll } from './scanners/index.js'
import { summarize, severityAtLeast, parseSeverity } from './analyzers/severity.js'
import { printRun, printList } from './reporters/console.js'
import { renderJson } from './reporters/json.js'
import { renderSarif } from './reporters/sarif.js'
import { uploadResults } from './upload/dashboard.js'
import type { ScanRun, Severity } from './types.js'

const VERSION = '0.1.0'

function mergeDiscovery(a: DiscoveryResult, b: DiscoveryResult): DiscoveryResult {
  return {
    servers: [...a.servers, ...b.servers],
    scanned_paths: [...a.scanned_paths, ...b.scanned_paths],
    parse_errors: [...a.parse_errors, ...b.parse_errors],
  }
}

async function gatherDiscovery(inputs: string[]): Promise<DiscoveryResult> {
  if (inputs.length === 0) {
    const globals = await discoverFromGlobals()
    const local = await discoverFromDirectory(process.cwd())
    return mergeDiscovery(globals, local)
  }
  let out: DiscoveryResult = { servers: [], scanned_paths: [], parse_errors: [] }
  for (const input of inputs) {
    const r = await discoverFromPath(input)
    out = mergeDiscovery(out, r)
  }
  return out
}

interface ScanCliOptions {
  output: string
  file?: string
  connect: boolean
  severity?: string
  failOn?: string
  allowlist?: string
  upload: boolean
  apiKey?: string
  uploadEndpoint?: string
  color: boolean
  verbose: boolean
}

async function runScanCommand(inputs: string[], opts: ScanCliOptions): Promise<number> {
  if (!opts.color) {
    chalk.level = 0
  }

  const discovery = await gatherDiscovery(inputs)
  const results = await scanAll(discovery.servers, {
    connect: opts.connect,
    allowlistPath: opts.allowlist,
    verbose: opts.verbose,
  })

  const run: ScanRun = {
    scanned_at: new Date().toISOString(),
    scanner_version: VERSION,
    discovered_count: discovery.servers.length,
    parse_errors: discovery.parse_errors,
    summary: summarize(results),
    results,
  }

  const minSev = opts.severity ? parseSeverity(opts.severity) : undefined
  if (opts.severity && !minSev) {
    console.error(chalk.red(`Invalid --severity: ${opts.severity}`))
    return 2
  }

  if (opts.output === 'json' || opts.output === 'sarif') {
    const text = opts.output === 'json' ? renderJson(run) : renderSarif(run)
    if (opts.file) {
      await fs.writeFile(opts.file, text, 'utf-8')
      console.error(chalk.dim(`Wrote ${opts.output.toUpperCase()} report to ${opts.file}`))
    } else {
      process.stdout.write(text)
      if (!text.endsWith('\n')) process.stdout.write('\n')
    }
  } else {
    printRun(run, {
      minSeverity: minSev ?? undefined,
      showScanned: true,
      scanned: discovery.scanned_paths,
    })
    if (opts.file) {
      await fs.writeFile(opts.file, renderJson(run), 'utf-8')
      console.error(chalk.dim(`Also wrote JSON report to ${opts.file}`))
    }
  }

  if (opts.upload) {
    if (!opts.apiKey) {
      console.error(chalk.red('--upload requires --api-key'))
      return 2
    }
    const up = await uploadResults(run, {
      apiKey: opts.apiKey,
      endpoint: opts.uploadEndpoint,
    })
    if (up.ok) {
      console.error(chalk.green('✓ Uploaded scan to Papurion dashboard'))
    } else {
      console.error(
        chalk.red(`✗ Upload failed (${up.status}): ${up.message ?? ''}`),
      )
    }
  }

  if (opts.failOn) {
    const threshold = parseSeverity(opts.failOn)
    if (!threshold) {
      console.error(chalk.red(`Invalid --fail-on: ${opts.failOn}`))
      return 2
    }
    const tripped = results.some((r) =>
      r.findings.some((f) => severityAtLeast(f.severity, threshold)),
    )
    if (tripped) return 1
  }
  return 0
}

async function runListCommand(inputs: string[], opts: ScanCliOptions): Promise<number> {
  if (!opts.color) chalk.level = 0
  const discovery = await gatherDiscovery(inputs)
  // Empty findings list for listing.
  const run: ScanRun = {
    scanned_at: new Date().toISOString(),
    scanner_version: VERSION,
    discovered_count: discovery.servers.length,
    parse_errors: discovery.parse_errors,
    summary: { info: 0, low: 0, medium: 0, high: 0, critical: 0 },
    results: discovery.servers.map((server) => ({
      server,
      findings: [],
      overall_severity: 'info' as Severity,
      risk_score: 0,
    })),
  }
  printList(run)
  return 0
}

async function runVerifyCommand(serverName: string, opts: ScanCliOptions): Promise<number> {
  if (!opts.color) chalk.level = 0
  const discovery = await gatherDiscovery([])
  const matches = discovery.servers.filter(
    (s) => s.server_name === serverName || s.server_name.includes(serverName),
  )
  if (matches.length === 0) {
    console.error(chalk.red(`No MCP server matched "${serverName}"`))
    return 2
  }
  const results = await scanAll(matches, {
    connect: true,
    allowlistPath: opts.allowlist,
    verbose: true,
  })
  const run: ScanRun = {
    scanned_at: new Date().toISOString(),
    scanner_version: VERSION,
    discovered_count: matches.length,
    parse_errors: [],
    summary: summarize(results),
    results,
  }
  printRun(run, { showScanned: false })
  return 0
}

const program = new Command()

program
  .name('papurion-mcp-scan')
  .description('Scan developer MCP server configurations for security risks.')
  .version(VERSION)

program
  .argument('[path...]', 'Config file or directory (default: auto-discover globals + cwd)')
  .option('-o, --output <format>', 'Output format: console, json, sarif', 'console')
  .option('-f, --file <path>', 'Write report to file')
  .option('--connect', 'Enable live STDIO probe (runs MCP servers, may be slow)', false)
  .option('--severity <level>', 'Minimum severity to display: critical|high|medium|low|info')
  .option('--fail-on <level>', 'Exit 1 if any finding meets this severity')
  .option('--allowlist <path>', 'Org allowlist JSON for shadow-MCP scanner')
  .option('--upload', 'Upload results to Papurion dashboard', false)
  .option('--api-key <key>', 'Papurion API key (required with --upload)')
  .option('--upload-endpoint <url>', 'Override upload endpoint')
  .option('--no-color', 'Disable colored output')
  .option('--verbose', 'Verbose stderr logging', false)
  .action(async (paths: string[], options: ScanCliOptions) => {
    try {
      const code = await runScanCommand(paths, options)
      process.exit(code)
    } catch (err) {
      console.error(chalk.red(err instanceof Error ? err.message : String(err)))
      if (options.verbose && err instanceof Error && err.stack) {
        console.error(chalk.gray(err.stack))
      }
      process.exit(2)
    }
  })

program
  .command('list')
  .description('List discovered MCP servers without scanning')
  .argument('[path...]', 'Config file or directory')
  .option('--no-color', 'Disable colored output')
  .action(async (paths: string[], options: ScanCliOptions) => {
    try {
      const code = await runListCommand(paths, options)
      process.exit(code)
    } catch (err) {
      console.error(chalk.red(err instanceof Error ? err.message : String(err)))
      process.exit(2)
    }
  })

program
  .command('verify <server>')
  .description('Deep verification of a specific server (forces --connect)')
  .option('--allowlist <path>', 'Org allowlist')
  .option('--no-color', 'Disable colored output')
  .action(async (serverName: string, options: ScanCliOptions) => {
    try {
      const code = await runVerifyCommand(serverName, options)
      process.exit(code)
    } catch (err) {
      console.error(chalk.red(err instanceof Error ? err.message : String(err)))
      process.exit(2)
    }
  })

program.parseAsync(process.argv).catch((err) => {
  console.error(chalk.red(err instanceof Error ? err.message : String(err)))
  process.exit(2)
})
