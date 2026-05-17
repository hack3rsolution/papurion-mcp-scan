import os from 'node:os'
import path from 'node:path'
import type { Ide } from '../types.js'

function expandHome(p: string): string {
  if (p.startsWith('~/')) return path.join(os.homedir(), p.slice(2))
  if (p === '~') return os.homedir()
  return p
}

interface ConfigPathSpec {
  ide: Ide
  paths: string[]
}

function macAppSupport(): string {
  return path.join(os.homedir(), 'Library', 'Application Support')
}

function linuxConfig(): string {
  return process.env.XDG_CONFIG_HOME ?? path.join(os.homedir(), '.config')
}

function claudeDesktopPaths(): string[] {
  switch (process.platform) {
    case 'darwin':
      return [path.join(macAppSupport(), 'Claude', 'claude_desktop_config.json')]
    case 'win32':
      return [
        path.join(
          process.env.APPDATA ?? path.join(os.homedir(), 'AppData', 'Roaming'),
          'Claude',
          'claude_desktop_config.json',
        ),
      ]
    default:
      return [path.join(linuxConfig(), 'Claude', 'claude_desktop_config.json')]
  }
}

function vscodeGlobalPaths(): string[] {
  // VS Code stores user settings in different locations per OS.
  const home = os.homedir()
  switch (process.platform) {
    case 'darwin':
      return [
        path.join(macAppSupport(), 'Code', 'User', 'settings.json'),
        path.join(macAppSupport(), 'Code', 'User', 'mcp.json'),
        path.join(home, '.vscode', 'mcp.json'),
      ]
    case 'win32':
      return [
        path.join(
          process.env.APPDATA ?? '',
          'Code',
          'User',
          'settings.json',
        ),
        path.join(home, '.vscode', 'mcp.json'),
      ]
    default:
      return [
        path.join(linuxConfig(), 'Code', 'User', 'settings.json'),
        path.join(linuxConfig(), 'Code', 'User', 'mcp.json'),
        path.join(home, '.vscode', 'mcp.json'),
      ]
  }
}

export function globalConfigSpecs(): ConfigPathSpec[] {
  return [
    {
      ide: 'claude_code',
      paths: [
        expandHome('~/.claude/settings.json'),
        expandHome('~/.claude/settings.local.json'),
        expandHome('~/.claude.json'),
      ],
    },
    {
      ide: 'claude_desktop',
      paths: claudeDesktopPaths(),
    },
    {
      ide: 'cursor',
      paths: [expandHome('~/.cursor/mcp.json')],
    },
    {
      ide: 'vscode',
      paths: vscodeGlobalPaths(),
    },
    {
      ide: 'windsurf',
      paths: [
        expandHome('~/.windsurf/mcp.json'),
        expandHome('~/.codeium/windsurf/mcp_config.json'),
      ],
    },
  ]
}

export const PROJECT_LOCAL_PATTERNS: Record<Ide, string[]> = {
  claude_code: ['.claude/settings.json', '.claude/settings.local.json', '.mcp.json'],
  claude_desktop: [],
  cursor: ['.cursor/mcp.json'],
  vscode: ['.vscode/mcp.json', '.vscode/settings.json'],
  windsurf: [],
  generic: ['mcp.json', 'mcp.config.json'],
}
