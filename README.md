# BSOD-DX

[![CI](https://github.com/baobab00/bsod-dx/actions/workflows/ci.yml/badge.svg)](https://github.com/baobab00/bsod-dx/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Platform: Windows](https://img.shields.io/badge/platform-Windows-0078D7)

Windows 블루스크린(BSOD)과 하드웨어 오류를 진단하기 위한 로컬 MCP 서버입니다. Claude Desktop이나 Claude Code에 붙여서 사용합니다.

PC에서 BSOD가 나면 어떤 로그를 어떻게 봐야 할지 막막합니다. BSOD-DX는 관리자 권한 없이 안전하게 모을 수 있는 크래시 증거를 한 번에 수집해서 정리합니다. BugCheck 코드, WHEA 하드웨어 오류, 부팅 타임라인, 미니덤프 같은 자료를 정규화하고, 호스트 LLM이 내장 playbook에 따라 원인을 분석하도록 돕습니다.

서버는 직접 추론하지 않습니다. 사실만 모아서 정리하고, 환각을 막기 위해 핵심 신호를 코드로 계산합니다. 원인 분류와 리포트 작성은 호스트 LLM이 `/bsod-triage` 흐름과 내장 자료를 근거로 수행합니다.

## 핵심 특징

- WHEA CPER 디코딩으로 하드웨어 오류를 부품 단위(CPU 캐시, 메모리, PCIe)까지 특정합니다. 분류는 최근 일부가 아니라 수집 기간 내 전 레코드를 집계해 산출합니다.
- 결정론적 신호를 코드로 계산합니다. BugCheck 코드 분포, WHEA와 BSOD의 시간 상관, 하드웨어 및 드라이버 지표, 그리고 서버가 계산한 신뢰도 상한(`confidence`)과 근거(`evidence_basis`)를 모델 기억이 아니라 코드로 산출하므로 분석이 데이터와 어긋나지 않습니다. 크래시가 없는 머신에 거짓 지표를 만들지 않습니다.
- Windows 메모리 진단 결과(통과/오류)와 디스크 헬스(SMART)를 함께 수집해 하드웨어 확증에 활용합니다.
- 읽기 전용이며 관리자 권한이 필요 없습니다. 권한이 필요한 수집기는 실패 시 오류 대신 graceful skip으로 처리합니다.
- 네트워크를 사용하지 않습니다. manifest에 네트워크 권한을 선언하지 않으며 외부로 전송하는 코드도 없습니다.
- 외부 전달용 번들은 PII를 redaction 처리합니다.
- 보안 기능(HVCI, VBS, Secure Boot) 비활성화를 권고하지 않습니다. 불가피하게 언급할 때도 위험 경고와 함께 IT 경유로만 안내합니다.

## 도구

| 도구 | 언제 호출하나 | 무엇을 반환하나 |
|---|---|---|
| `collect_crash_evidence` | 진단을 시작할 때 가장 먼저 | 정규화 요약 JSON(환경, BugCheck 분포, WHEA 요약+부품 분포, 요약 타임라인, 변경점, 무결성, 메모리 진단, 스토리지 헬스, 결정론적 신호+신뢰도) |
| `decode_whea` | `whea.total`이 0보다 클 때 | CPER 디코딩 결과(severity, section 유형, 메모리 물리주소)와 부품 분포(`component_distribution`) |
| `analyze_minidump` | 범인 모듈이나 드라이버를 특정할 때 | typed `status`와 안내. 디버거가 있으면 `!analyze -v` 요약, 없으면 덤프 헤더 BugCheck. `all=true`면 여러 덤프의 재발 범인 집계 |
| `build_support_bundle` | IT나 지원팀에 증거를 넘길 때 | `dry_run=true`(기본)는 포함될 항목과 누출 프로필 미리보기; `dry_run=false`로 zip 생성(파일별 SHA-256+누출 매니페스트 동봉) |
| `drill_down` | 요약 너머의 원본 레코드가 필요할 때 | 스트림별 원본 레코드(페이지 단위) |

리소스로 playbook(`resource://bsod-dx/playbook`), BugCheck 코드 lookup(`resource://bsod-dx/bugcheck-codes`), WHEA section GUID lookup(`resource://bsod-dx/whea-section-guids`)을 제공합니다. 프롬프트는 `bsod-triage` 하나이며, 클라이언트에서 `/bsod-triage` 슬래시 커맨드로 노출됩니다.

자세한 설계는 [ARCHITECTURE.md](ARCHITECTURE.md)를 참고하세요.

## 설치

### Claude Desktop

`.mcpb` 번들을 만들어 더블클릭으로 설치합니다.

```bash
npm install
npm run pack
```

생성된 `bsod-dx.mcpb` 파일을 더블클릭하면 설치됩니다.

### Claude Code

빌드한 뒤 절대 경로로 등록합니다.

```bash
npm install
npm run build
claude mcp add bsod-dx -- node "<절대경로>/dist/index.js"
```

## 사용법

Claude Desktop이나 Claude Code에서 `/bsod-triage`를 실행하면 다음 순서로 진행됩니다.

1. `collect_crash_evidence`로 증거를 수집합니다.
2. WHEA가 있으면 `decode_whea`, 최신 덤프가 있으면 `analyze_minidump`를 호출합니다.
3. playbook과 BugCheck, WHEA lookup 리소스를 근거로 의미를 해석합니다.
4. 사실과 추정을 분리하고, 신뢰도와 증거 인용, 단계별 권고가 포함된 구조적 리포트를 작성합니다.

리포트는 사용자 언어로 작성됩니다.

## 개발

```bash
npm install
npm run build        # tsc 컴파일 후 ps와 resources를 dist로 복사, manifest 버전 stamp
npm run dev          # tsx watch (개발 실행)
npm run inspect      # MCP Inspector로 수동 점검
npm test             # 결정론 엔진(signals, redact, util) 테스트, 비-Windows에서도 동작
npm run test:ps      # CPER 디코더 골든 픽스처 테스트 (Pester 5, Windows)
npm run test:all     # node 테스트 + Pester
npm run schemas      # 도구 입력 스키마를 schemas/*.json 으로 export
```

CI는 `.github/workflows/ci.yml`(windows-latest)에서 typecheck, build, node 테스트, Pester, `.mcpb` pack을 게이트합니다.

수집기는 PowerShell 자식 프로세스입니다. `pwsh`(7 이상)를 우선 사용하고 없으면 `powershell.exe`로 폴백합니다. 모든 출력은 UTF-8 JSON으로 stdout에만 씁니다.

## 플랫폼

Windows 전용입니다. 비-Windows 환경에서는 각 도구가 명확한 메시지로 거부합니다.

## 참고

`analyze_minidump`의 모듈 및 스택 분석은 관리자 권한과 디버거(WinDbg, cdb)가 필요합니다. `C:\Windows\Minidump\*.dmp`가 관리자만 읽을 수 있기 때문입니다. 권한이 없으면 도구는 실패 대신 typed `status`(`unavailable_no_admin` 등)와 함께, 사용자가 직접 실행할 수 있는 권한 상승 복사 명령을 안내합니다. BugCheck 코드와 파라미터는 권한 없이도 이벤트 로그(1001)에서 `collect_crash_evidence`가 추출합니다.

## 라이선스

MIT. [LICENSE](LICENSE) 파일을 참고하세요.
