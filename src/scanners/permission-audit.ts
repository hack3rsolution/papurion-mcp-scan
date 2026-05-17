import os from 'node:os'
import path from 'node:path'
import type { DiscoveredServer, Finding } from '../types.js'

const HOME = os.homedir()

interface RiskHit {
  severity: Finding['severity']
  title: string
  detail: string
  recommendation: string
  evidence: string
  scope: 'MINIMAL' | 'MODERATE' | 'BROAD' | 'DANGEROUS' | 'CRITICAL'
}

function isPathArg(arg: string): boolean {
  if (!arg) return false
  return (
    arg.startsWith('/') ||
    arg.startsWith('~') ||
    arg.startsWith('./') ||
    arg.startsWith('../') ||
    /^[A-Za-z]:[\\/]/.test(arg)
  )
}

function expandPath(arg: string): string {
  if (arg.startsWith('~/')) return path.join(HOME, arg.slice(2))
  if (arg === '~') return HOME
  return arg
}

function checkArg(arg: string): RiskHit[] {
  const out: RiskHit[] = []
  const expanded = expandPath(arg)

  if (arg === '/' || expanded === '/') {
    out.push({
      severity: 'critical',
      title: 'Filesystem root (/) granted',
      detail: 'Server is given full filesystem access.',
      recommendation: 'Restrict to a specific working directory (e.g. your project root).',
      evidence: arg,
      scope: 'CRITICAL',
    })
  } else if (expanded === HOME || arg === '~') {
    out.push({
      severity: 'high',
      title: 'Home directory exposed',
      detail: 'Server has access to the entire user home directory.',
      recommendation: 'Restrict to a specific subdirectory.',
      evidence: arg,
      scope: 'BROAD',
    })
  } else if (
    expanded === '/etc' ||
    expanded === '/var' ||
    expanded === '/usr' ||
    expanded.startsWith('/System/')
  ) {
    out.push({
      severity: 'high',
      title: 'System directory exposed',
      detail: `Server has access to a sensitive system path: ${expanded}`,
      recommendation: 'Avoid mounting system paths into MCP servers.',
      evidence: arg,
      scope: 'DANGEROUS',
    })
  }

  if (arg === '/var/run/docker.sock' || arg.endsWith('docker.sock')) {
    out.push({
      severity: 'critical',
      title: 'Docker socket access',
      detail: 'Mounting docker.sock effectively grants root on the host.',
      recommendation:
        'Do not give MCP servers raw docker socket access. Use a constrained API.',
      evidence: arg,
      scope: 'CRITICAL',
    })
  }

  if (/(\.ssh\/?$|\.ssh\/)/.test(expanded)) {
    out.push({
      severity: 'critical',
      title: 'SSH keys path exposed',
      detail: 'Server can read SSH private keys.',
      recommendation: 'Remove ~/.ssh from the server scope.',
      evidence: arg,
      scope: 'CRITICAL',
    })
  }

  if (/(\.aws\/?$|\.aws\/)/.test(expanded)) {
    out.push({
      severity: 'high',
      title: 'AWS credentials path exposed',
      detail: 'Server can read AWS profile credentials.',
      recommendation: 'Use scoped AWS env vars (AWS_ACCESS_KEY_ID, etc.) instead of mounting ~/.aws.',
      evidence: arg,
      scope: 'DANGEROUS',
    })
  }

  return out
}

function checkCommandPattern(command: string, args: string[]): RiskHit[] {
  const joined = [command, ...args].join(' ').toLowerCase()
  const out: RiskHit[] = []

  if (/(^|\s)(sudo|doas)(\s|$)/.test(joined)) {
    out.push({
      severity: 'critical',
      title: 'Server runs with sudo',
      detail: 'Command requests elevated privileges.',
      recommendation: 'Run MCP servers as unprivileged user.',
      evidence: command,
      scope: 'CRITICAL',
    })
  }

  if (/(^|[\s/])(sh|bash|zsh|cmd|powershell)(\s|$)/.test(command.toLowerCase()) &&
      args.some((a) => a === '-c' || a === '/c' || a === '-Command')) {
    out.push({
      severity: 'high',
      title: 'Arbitrary shell execution',
      detail: 'Server entry runs an arbitrary shell command string.',
      recommendation: 'Pin to a specific binary instead of shell -c.',
      evidence: `${command} ${args.join(' ')}`.slice(0, 200),
      scope: 'DANGEROUS',
    })
  }

  if (/(rm\s+-rf|del\s+\/[sq])/i.test(joined)) {
    out.push({
      severity: 'critical',
      title: 'Destructive command in args',
      detail: 'Recursive delete pattern present in command.',
      recommendation: 'Remove destructive flags; an MCP server should not need rm -rf.',
      evidence: joined.slice(0, 200),
      scope: 'CRITICAL',
    })
  }

  return out
}

export function scanPermissions(server: DiscoveredServer): Finding[] {
  if (!server.command) return []
  const findings: Finding[] = []
  const args = server.args ?? []

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]
    if (typeof arg !== 'string') continue
    if (isPathArg(arg)) {
      for (const hit of checkArg(arg)) {
        findings.push({
          scanner: 'permission-audit',
          category: 'permission',
          severity: hit.severity,
          title: hit.title,
          detail: `${hit.detail} (scope=${hit.scope})`,
          location: `args[${i}]`,
          evidence: hit.evidence,
          recommendation: hit.recommendation,
          confidence: 'high',
        })
      }
    }
  }

  for (const hit of checkCommandPattern(server.command, args)) {
    findings.push({
      scanner: 'permission-audit',
      category: 'permission',
      severity: hit.severity,
      title: hit.title,
      detail: `${hit.detail} (scope=${hit.scope})`,
      location: 'command',
      evidence: hit.evidence,
      recommendation: hit.recommendation,
      confidence: 'high',
    })
  }

  return findings
}
