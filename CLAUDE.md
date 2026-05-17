# @papurion/mcp-scan — CLAUDE.md

## 역할

개발자 머신의 MCP 서버 설정을 정적/동적 분석하여 보안 위협(프롬프트 인젝션, 시크릿 노출, 과도한 권한, tool poisoning, 전송 보안, shadow MCP)을 탐지하는 CLI.

- 단일 명령으로 실행: `npx @papurion/mcp-scan`
- 외부 API 호출 없이 동작이 기본 (Claude API / 대시보드 업로드는 옵트인)
- Node.js 20+ / ESM + CJS dual build

## 절대 금지

- **시크릿 전체 값을 화면 / 로그 / JSON에 노출 금지** — 앞 4자 + `****` 만 표시
- **STDIO 서버를 기본으로 실행 금지** — `--connect` 플래그 없이는 정적 분석만
- **사용자 동의 없이 외부 네트워크 호출 금지** — `--upload` 명시적 옵트인
- 무거운 프레임워크 추가 금지 (commander/chalk/glob 정도만)

## 코드 규칙

- TypeScript strict
- 모든 파일 읽기는 try/catch 후 부분 결과 허용 (한 파일 손상이 전체 실패로 이어지지 않음)
- `process.env.HOME` 우선, fallback `os.homedir()`
- 경로 정규화: 항상 `path.resolve` 후 비교
- 컬러 출력은 `--no-color` 또는 `NO_COLOR` env 존중

## 빌드/실행

- 빌드: `pnpm build` → `dist/index.cjs` + `dist/index.js`
- 로컬 실행: `node dist/index.cjs --help`
- 의도된 사용: `npx @papurion/mcp-scan` (npm publish 후)

## Git author

`Donghyun Lee <145419051+hack3rsolution@users.noreply.github.com>`
