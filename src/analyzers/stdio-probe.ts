import { spawn } from 'node:child_process'
import type { DiscoveredServer } from '../types.js'

interface JsonRpcResponse {
  jsonrpc?: '2.0'
  id?: number | string
  result?: unknown
  error?: { code: number; message: string }
}

interface McpTool {
  name: string
  description?: string
  inputSchema?: unknown
}

export interface ProbeResult {
  ok: boolean
  tools: McpTool[]
  error?: string
}

const INIT_TIMEOUT_MS = 8000
const LIST_TIMEOUT_MS = 8000

function buildMessage(obj: unknown): string {
  const body = JSON.stringify(obj)
  return body + '\n'
}

export async function probeStdioServer(
  server: DiscoveredServer,
): Promise<ProbeResult> {
  if (!server.command) return { ok: false, tools: [], error: 'No command' }

  return await new Promise<ProbeResult>((resolve) => {
    let stdoutBuf = ''
    let resolved = false
    const child = spawn(server.command!, server.args ?? [], {
      env: { ...process.env, ...(server.env ?? {}) },
      stdio: ['pipe', 'pipe', 'pipe'],
    })

    const cleanup = (result: ProbeResult) => {
      if (resolved) return
      resolved = true
      try {
        child.kill('SIGTERM')
      } catch {}
      // hard kill after 1s
      setTimeout(() => {
        try {
          child.kill('SIGKILL')
        } catch {}
      }, 1000).unref()
      resolve(result)
    }

    const overallTimer = setTimeout(
      () => cleanup({ ok: false, tools: [], error: 'overall timeout' }),
      INIT_TIMEOUT_MS + LIST_TIMEOUT_MS + 2000,
    )
    overallTimer.unref?.()

    child.on('error', (err) => cleanup({ ok: false, tools: [], error: err.message }))
    child.stderr?.on('data', () => {
      // swallow stderr per spec
    })

    let initSent = false
    let listSent = false
    let initDone = false
    const tools: McpTool[] = []

    const sendInit = () => {
      const init = {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2024-11-05',
          capabilities: {},
          clientInfo: { name: 'papurion-mcp-scan', version: '0.1.0' },
        },
      }
      child.stdin?.write(buildMessage(init))
      initSent = true
    }

    const sendList = () => {
      const list = { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }
      child.stdin?.write(buildMessage(list))
      listSent = true
    }

    sendInit()
    const initTimer = setTimeout(
      () => cleanup({ ok: false, tools: [], error: 'initialize timeout' }),
      INIT_TIMEOUT_MS,
    )
    initTimer.unref?.()

    child.stdout?.on('data', (chunk: Buffer) => {
      stdoutBuf += chunk.toString('utf-8')
      let idx: number
      while ((idx = stdoutBuf.indexOf('\n')) !== -1) {
        const line = stdoutBuf.slice(0, idx).trim()
        stdoutBuf = stdoutBuf.slice(idx + 1)
        if (!line) continue
        let parsed: JsonRpcResponse
        try {
          parsed = JSON.parse(line)
        } catch {
          continue
        }
        if (parsed.id === 1 && parsed.result) {
          clearTimeout(initTimer)
          initDone = true
          // send notifications/initialized then tools/list
          child.stdin?.write(
            buildMessage({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} }),
          )
          sendList()
          const listTimer = setTimeout(
            () => cleanup({ ok: true, tools, error: 'tools/list timeout' }),
            LIST_TIMEOUT_MS,
          )
          listTimer.unref?.()
        }
        if (parsed.id === 2) {
          if (parsed.result && typeof parsed.result === 'object') {
            const r = parsed.result as { tools?: McpTool[] }
            if (Array.isArray(r.tools)) tools.push(...r.tools)
          }
          cleanup({ ok: true, tools })
          return
        }
        if (parsed.error) {
          cleanup({ ok: false, tools, error: parsed.error.message })
          return
        }
      }
    })

    child.on('exit', () => {
      if (!resolved) {
        cleanup({
          ok: false,
          tools,
          error: initSent && !initDone ? 'process exited before initialize response' :
                 listSent ? 'process exited before tools/list response' : 'process exited early',
        })
      }
    })
  })
}
