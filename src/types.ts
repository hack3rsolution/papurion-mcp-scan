export type Ide =
  | 'claude_code'
  | 'claude_desktop'
  | 'cursor'
  | 'vscode'
  | 'windsurf'
  | 'generic'

export type Transport = 'stdio' | 'sse' | 'streamable-http' | 'unknown'

export interface DiscoveredServer {
  ide: Ide
  config_path: string
  server_name: string
  transport: Transport
  command?: string
  args?: string[]
  url?: string
  env?: Record<string, string>
  headers?: Record<string, string>
  raw: unknown
}

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'

export interface Finding {
  scanner: string
  category:
    | 'secret_exposure'
    | 'permission'
    | 'prompt_injection'
    | 'tool_poisoning'
    | 'transport_security'
    | 'shadow_mcp'
  severity: Severity
  title: string
  detail: string
  location?: string
  evidence?: string
  recommendation: string
  confidence?: 'high' | 'medium' | 'low'
}

export interface ScanResult {
  server: DiscoveredServer
  findings: Finding[]
  overall_severity: Severity
  risk_score: number
}

export interface ScanRun {
  scanned_at: string
  scanner_version: string
  results: ScanResult[]
  summary: Record<Severity, number>
  discovered_count: number
  parse_errors: Array<{ path: string; error: string }>
}

export interface ScanOptions {
  connect: boolean
  allowlist?: string
  verbose: boolean
  paths: string[]
}
