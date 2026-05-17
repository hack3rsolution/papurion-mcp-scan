import type { ScanRun, Severity, Finding } from '../types.js'

function sarifLevel(s: Severity): 'error' | 'warning' | 'note' | 'none' {
  switch (s) {
    case 'critical':
    case 'high':
      return 'error'
    case 'medium':
      return 'warning'
    case 'low':
      return 'note'
    default:
      return 'none'
  }
}

export function renderSarif(run: ScanRun): string {
  const ruleSet = new Map<string, { id: string; name: string; shortDescription: string }>()
  const results: unknown[] = []

  for (const r of run.results) {
    for (const f of r.findings) {
      const ruleId = `${f.scanner}:${slug(f.title)}`
      if (!ruleSet.has(ruleId)) {
        ruleSet.set(ruleId, { id: ruleId, name: f.title, shortDescription: f.detail })
      }
      results.push({
        ruleId,
        level: sarifLevel(f.severity),
        message: { text: `${f.title}\n${f.detail}\nRecommendation: ${f.recommendation}` },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: pathToUri(r.server.config_path) },
              region: { startLine: 1 },
            },
            logicalLocations: [{ name: `${r.server.server_name}.${f.location ?? ''}` }],
          },
        ],
        properties: {
          severity: f.severity,
          confidence: f.confidence ?? 'medium',
          ide: r.server.ide,
          server_name: r.server.server_name,
          transport: r.server.transport,
          category: f.category,
          evidence: f.evidence,
        },
      })
    }
  }

  const sarif = {
    $schema: 'https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: '@papurion/mcp-scan',
            informationUri: 'https://papurion.com',
            version: run.scanner_version,
            rules: Array.from(ruleSet.values()).map((r) => ({
              id: r.id,
              name: r.name,
              shortDescription: { text: r.shortDescription },
            })),
          },
        },
        results,
      },
    ],
  }
  return JSON.stringify(sarif, null, 2)
}

function slug(s: string): string {
  return s
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 64)
}

function pathToUri(p: string): string {
  if (p.startsWith('/')) return `file://${p}`
  return p
}

// avoid unused import warnings
export type _ = Finding
