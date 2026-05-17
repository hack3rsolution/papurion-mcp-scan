import type { ScanRun } from '../types.js'

export function renderJson(run: ScanRun): string {
  return JSON.stringify(run, null, 2)
}
