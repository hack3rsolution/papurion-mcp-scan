import fs from 'node:fs/promises'
import path from 'node:path'
import { globSync } from 'glob'
import type { DiscoveredServer, Ide } from '../types.js'
import { globalConfigSpecs, PROJECT_LOCAL_PATTERNS } from './paths.js'
import { parseMcpServersMap } from './parsers/generic.js'
import { parseVscodeMcp } from './parsers/vscode.js'
import { parseClaudeCodeConfig } from './parsers/claude.js'

export interface DiscoveryResult {
  servers: DiscoveredServer[]
  scanned_paths: Array<{ ide: Ide; path: string; found: boolean }>
  parse_errors: Array<{ path: string; error: string }>
}

function stripJsonComments(input: string): string {
  // Tolerant comment stripping for VSCode-style JSONC.
  // Removes // line comments and /* block */ comments outside of strings.
  let out = ''
  let inStr = false
  let strQuote = ''
  let inLineComment = false
  let inBlockComment = false
  let prev = ''

  for (let i = 0; i < input.length; i++) {
    const ch = input[i]
    const next = input[i + 1]

    if (inLineComment) {
      if (ch === '\n') {
        inLineComment = false
        out += ch
      }
      continue
    }
    if (inBlockComment) {
      if (ch === '*' && next === '/') {
        inBlockComment = false
        i++
      }
      continue
    }
    if (inStr) {
      out += ch
      if (ch === strQuote && prev !== '\\') {
        inStr = false
      }
      prev = ch
      continue
    }
    if (ch === '"' || ch === "'") {
      inStr = true
      strQuote = ch
      out += ch
      prev = ch
      continue
    }
    if (ch === '/' && next === '/') {
      inLineComment = true
      i++
      continue
    }
    if (ch === '/' && next === '*') {
      inBlockComment = true
      i++
      continue
    }
    out += ch
    prev = ch
  }
  return out
}

async function readJson(filePath: string): Promise<unknown> {
  const text = await fs.readFile(filePath, 'utf-8')
  try {
    return JSON.parse(text)
  } catch {
    // tolerate JSONC (vscode settings.json)
    return JSON.parse(stripJsonComments(text))
  }
}

async function parseFile(
  ide: Ide,
  filePath: string,
): Promise<{ servers: DiscoveredServer[]; error?: string }> {
  let parsed: unknown
  try {
    parsed = await readJson(filePath)
  } catch (err) {
    return { servers: [], error: err instanceof Error ? err.message : String(err) }
  }

  if (ide === 'vscode') {
    const v = parseVscodeMcp(filePath, parsed)
    if (v.length > 0) return { servers: v }
    // some users put mcpServers map even in vscode → fall through
  }

  if (ide === 'claude_code') {
    const c = parseClaudeCodeConfig(filePath, parsed)
    if (c.length > 0) return { servers: c }
  }

  const generic = parseMcpServersMap(filePath, ide, parsed)
  return { servers: generic }
}

async function exists(p: string): Promise<boolean> {
  try {
    await fs.access(p)
    return true
  } catch {
    return false
  }
}

export async function discoverFromGlobals(): Promise<DiscoveryResult> {
  const servers: DiscoveredServer[] = []
  const scanned_paths: DiscoveryResult['scanned_paths'] = []
  const parse_errors: DiscoveryResult['parse_errors'] = []

  for (const spec of globalConfigSpecs()) {
    for (const p of spec.paths) {
      const ok = await exists(p)
      scanned_paths.push({ ide: spec.ide, path: p, found: ok })
      if (!ok) continue
      const r = await parseFile(spec.ide, p)
      if (r.error) parse_errors.push({ path: p, error: r.error })
      servers.push(...r.servers)
    }
  }

  return { servers, scanned_paths, parse_errors }
}

export async function discoverFromDirectory(dir: string): Promise<DiscoveryResult> {
  const servers: DiscoveredServer[] = []
  const scanned_paths: DiscoveryResult['scanned_paths'] = []
  const parse_errors: DiscoveryResult['parse_errors'] = []
  const abs = path.resolve(dir)

  for (const [ide, patterns] of Object.entries(PROJECT_LOCAL_PATTERNS) as Array<
    [Ide, string[]]
  >) {
    for (const pattern of patterns) {
      const matches = globSync(pattern, { cwd: abs, dot: true, nodir: true })
      for (const m of matches) {
        const full = path.join(abs, m)
        scanned_paths.push({ ide, path: full, found: true })
        const r = await parseFile(ide, full)
        if (r.error) parse_errors.push({ path: full, error: r.error })
        servers.push(...r.servers)
      }
    }
  }

  return { servers, scanned_paths, parse_errors }
}

export async function discoverFromPath(input: string): Promise<DiscoveryResult> {
  const stat = await fs.stat(input).catch(() => null)
  if (!stat) {
    return {
      servers: [],
      scanned_paths: [{ ide: 'generic', path: input, found: false }],
      parse_errors: [],
    }
  }
  if (stat.isDirectory()) {
    return discoverFromDirectory(input)
  }
  // single file
  const ide = inferIde(input)
  const r = await parseFile(ide, input)
  return {
    servers: r.servers,
    scanned_paths: [{ ide, path: input, found: true }],
    parse_errors: r.error ? [{ path: input, error: r.error }] : [],
  }
}

function inferIde(filePath: string): Ide {
  const lower = filePath.toLowerCase()
  if (lower.includes('claude_desktop')) return 'claude_desktop'
  if (lower.includes('.claude/')) return 'claude_code'
  if (lower.includes('.cursor/')) return 'cursor'
  if (lower.includes('.vscode/') || lower.endsWith('settings.json')) return 'vscode'
  if (lower.includes('windsurf') || lower.includes('codeium')) return 'windsurf'
  return 'generic'
}
