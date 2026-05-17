# @papurion/mcp-scan

> 개발자 머신의 MCP(Model Context Protocol) 서버 설정을 정적/동적 분석하여 보안 위협을 탐지하는 CLI.
> 한 줄 실행: `npx @papurion/mcp-scan`

## 무엇을 검사하나요?

| 스캐너 | 검사 항목 |
|--------|-----------|
| `secret-exposure` | 설정에 하드코딩된 API 키 / 토큰 / DB 연결 문자열 / 고엔트로피 시크릿 |
| `permission-audit` | 루트/홈/시스템 디렉토리 노출, Docker 소켓, SSH 키, sudo, shell -c, rm -rf |
| `prompt-injection` | 도구 설명·env·args에 숨어 있는 인젝션 지시문 / 제로폭 문자 / base64 우회 |
| `tool-poisoning` | 공식 패키지(@modelcontextprotocol/*) 와 Levenshtein 유사 typosquat |
| `transport-security` | HTTP(미암호화), 0.0.0.0 바인딩, 인증 헤더 없음, 흔한 dev 포트 |
| `shadow-mcp` | 조직 allowlist에 없는 비인가 MCP 서버 (`--allowlist` 제공 시) |

## 설치 / 실행

```bash
# 한 번에 실행 (권장)
npx @papurion/mcp-scan

# 전역 설치
npm install -g @papurion/mcp-scan
papurion-mcp-scan
```

요구사항: Node.js 20+.

## 주요 명령

```bash
# 1) 머신 전체 자동 스캔 (글로벌 + 현재 디렉토리)
papurion-mcp-scan

# 2) 특정 설정 파일/디렉토리만
papurion-mcp-scan ./my-project ~/Library/Application\ Support/Claude/claude_desktop_config.json

# 3) 발견된 서버만 나열 (스캔 안 함)
papurion-mcp-scan list

# 4) 단일 서버 심층 검증 (--connect 강제, 라이브 tools/list 호출)
papurion-mcp-scan verify <server-name>

# 5) JSON / SARIF 출력
papurion-mcp-scan --output json -f report.json
papurion-mcp-scan --output sarif -f mcp-scan.sarif

# 6) CI 게이트: high 이상 발견 시 exit 1
papurion-mcp-scan --fail-on high

# 7) 조직 allowlist 적용
papurion-mcp-scan --allowlist ./.papurion/mcp-allowlist.json

# 8) 라이브 STDIO 프로브 (서버를 실제로 실행하여 도구 설명 검사)
papurion-mcp-scan --connect

# 9) Papurion 대시보드 업로드 (옵트인)
papurion-mcp-scan --upload --api-key pak_xxxx
```

## 지원하는 설정 경로 (자동 탐색)

| IDE / 도구 | 경로 |
|-----------|------|
| Claude Code | `~/.claude/settings.json`, `~/.claude/settings.local.json`, `~/.claude.json` (per-project `projects.<path>.mcpServers` 포함), 프로젝트 `.claude/settings*.json`, `.mcp.json` |
| Claude Desktop | macOS `~/Library/Application Support/Claude/claude_desktop_config.json` · Win `%APPDATA%/Claude/...` · Linux `~/.config/Claude/...` |
| Cursor | `~/.cursor/mcp.json`, 프로젝트 `.cursor/mcp.json` |
| VS Code | `~/Library/Application Support/Code/User/{settings,mcp}.json` (`mcp.servers` 또는 `servers` 키), 프로젝트 `.vscode/mcp.json`, `.vscode/settings.json` |
| Windsurf | `~/.windsurf/mcp.json`, `~/.codeium/windsurf/mcp_config.json` |
| 범용 | `mcp.json`, `mcp.config.json`, `.mcp.json` |

## 출력 예시

```
🐉 Papurion MCP Security Scanner v0.1.0

📍 Scanning MCP configurations...
   ✓ [Claude Code] ~/.claude.json (3 servers)
   ✓ [Cursor]      ~/.cursor/mcp.json (2 servers)

═══════════════════════════════════════════════════════
 5 MCP servers found · 4 issues detected
═══════════════════════════════════════════════════════

🔴 CRITICAL — filesystem-root (Claude Code)
   🔴 Filesystem root (/) granted
      @ args[2]
      → Restrict to a specific working directory (e.g. your project root).

🔴 CRITICAL — github-typo (Cursor)
   🔴 GitHub personal access token hardcoded
      @ env.GITHUB_TOKEN
      evidence: ghp_****23
      → Move the secret to an environment variable or secret manager.
   🟠 Possible typosquat of @modelcontextprotocol/server-github
      evidence: @modelcontextprotocoll/server-github ↔ @modelcontextprotocol/server-github

🟠 HIGH — remote-http (Cursor)
   🟠 HTTP (unencrypted) MCP endpoint
      → Switch the server to HTTPS.

───────────────────────────────────────────────────────
 Summary: 2 critical · 1 high · 1 medium · 0 low · 0 info
═══════════════════════════════════════════════════════
```

## Allowlist 포맷

```json
{
  "version": "1.0",
  "org_name": "Acme Corp",
  "allowed_servers": [
    { "package": "@modelcontextprotocol/server-memory" },
    { "package": "@modelcontextprotocol/server-filesystem" }
  ],
  "updated_at": "2026-05-18T00:00:00Z"
}
```

## CI 통합 예시 (GitHub Actions)

```yaml
- run: npx @papurion/mcp-scan --fail-on high --output sarif -f mcp-scan.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: mcp-scan.sarif
```

## 안전한 기본값

- **STDIO 서버는 `--connect` 없이 실행하지 않습니다** — 기본은 정적 분석만.
- **시크릿 값 전체를 절대 출력하지 않습니다** — 항상 앞 4자 + `****` + 뒤 2자 미리보기.
- **외부 네트워크 호출 없음** — `--upload`를 명시해야 papurion 대시보드와 통신.

## 종료 코드

| 코드 | 의미 |
|------|------|
| 0 | 이슈 없음 또는 `--fail-on` 기준 미달 |
| 1 | `--fail-on` 기준 이상 finding 발견 |
| 2 | 실행 오류 (잘못된 옵션 등) |

## 개발

```bash
pnpm install
pnpm typecheck
pnpm build
node dist/index.cjs --help
```

## 라이선스

MIT
