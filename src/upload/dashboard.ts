import type { ScanRun } from '../types.js'

export interface UploadOptions {
  apiKey: string
  endpoint?: string
}

const DEFAULT_ENDPOINT = 'https://papurion-core.fly.dev/api/v1/mcp-scan/results'

export async function uploadResults(
  run: ScanRun,
  opts: UploadOptions,
): Promise<{ ok: boolean; status: number; message?: string }> {
  const endpoint = opts.endpoint ?? DEFAULT_ENDPOINT

  try {
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': opts.apiKey,
      },
      body: JSON.stringify(run),
    })
    if (!res.ok) {
      const text = await res.text().catch(() => '')
      return { ok: false, status: res.status, message: text.slice(0, 300) }
    }
    return { ok: true, status: res.status }
  } catch (err) {
    return {
      ok: false,
      status: 0,
      message: err instanceof Error ? err.message : String(err),
    }
  }
}
