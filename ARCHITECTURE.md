# BSOD-DX 아키텍처

이 문서는 `bsod-dx`의 설계 개요와 동작 원리를 설명합니다. 사용 방법은 [README.md](README.md)를 참고하세요.

## 한눈에 보기

`bsod-dx`는 Windows 크래시와 하드웨어 오류 증거를 모아 정규화하는 로컬 MCP 서버입니다. 서버 자체는 추론하지 않습니다. 안전하게 수집할 수 있는 증거를 모아 정해진 형식의 JSON으로 정리하고, 환각을 막기 위해 결정론적 신호를 코드로 계산합니다. 원인 분류와 리포트 작성은 호스트 LLM(Claude Desktop, Claude Code)이 `/bsod-triage` 흐름과 내장 playbook, lookup table을 근거로 수행합니다.

설계의 핵심 원칙은 세 가지입니다.

1. 무권한, 무네트워크, 읽기 전용으로만 동작한다.
2. 의미 해석은 모델의 기억이 아니라 로컬 lookup table에 근거한다(deterministic-first).
3. 보안 기능 비활성화를 권고하지 않는다.

## 구성 요소

```
사용자
  │  /bsod-triage
  ▼
Claude Desktop / Claude Code   (호스트 LLM = 분석 주체)
  │  MCP (stdio)
  ▼
bsod-dx MCP 서버 (Node, TypeScript)
  │  자식 프로세스
  ▼
PowerShell 수집기 (.ps1)
  │
  ▼
System / Application 이벤트 로그, WMI/CIM, 레지스트리, Minidump
```

- 호스트 LLM: 도구를 호출하고 증거를 받아 리포트를 작성하는 분석 주체입니다. 서버에는 LLM이 없습니다.
- MCP 서버(Node): 도구, 리소스, 프롬프트를 등록하고 stdio로 통신합니다. PowerShell 수집기를 자식 프로세스로 실행하고 그 JSON 출력을 정규화합니다.
- PowerShell 수집기: 이벤트 로그와 WMI, 레지스트리, 미니덤프를 읽어 JSON으로 내보냅니다. 모든 출력은 UTF-8이며 `ConvertTo-Json -Compress`로 stdout에만 씁니다.

## 도구, 리소스, 프롬프트

도구(tools)

| 도구 | 역할 |
|---|---|
| `collect_crash_evidence` | 정규화 요약 수집(환경, bugcheck 분포, WHEA 요약+`component_distribution`, 요약 타임라인, 변경점, 무결성, `memory_diagnostics`, `storage`, `live_recovery`(GPU TDR/LiveKernelReports), 결정론적 신호+verdict 카드) |
| `decode_whea` | WHEA CPER 레코드를 부품 단위로 디코딩 + `component_distribution`. 기본적으로 collect와 같은 시간창(`time_window_days=30`) |
| `analyze_minidump` | 단일/배치(`all`). typed `status`(analyzed_full / header_only / unavailable_no_admin / unavailable_no_debugger / unavailable_timeout / no_dump, 단일은 잘못된 경로 시 invalid_dump_path) + `is_admin` + 복사 가이드 `suggestions`. 배치는 재발 모듈/bugcheck 집계 |
| `build_support_bundle` | 2단계: `dry_run=true`(기본)는 계획+누출 프로필만, `dry_run=false`로 zip 생성. 번들에 파일별 SHA-256+누출 매니페스트(`bundle_manifest.json`)와 무결성 플래그(`integrity_verified`/`needs_review`) |
| `drill_down` | 스트림별 원본 레코드 페이지 조회(`stream`/`filter`/`limit`/`offset`). 시간 기반 스트림(bugchecks/whea/timeline/codeintegrity)은 `time_window_days`로 collect와 동일 창(0=전체) |
| `validate_report` | 리포트 확정 직전 호출. 초안 verdict(분류·신뢰도·component)를 **새 수집으로 재도출**한 신호와 대조해 `valid`/`violations`/`clamped` 반환. confidence가 코드 산출 상한을 넘으면 낮추고, medium↑ 지표가 없는 hardware/driver 분류는 inconclusive로 클램프 |

`decode_whea`/`analyze_minidump`/`drill_down`은 선택적 `redact` 플래그가 있어 공유용으로 출력의 PII(사용자 경로/계정/PC명 등)를 마스킹할 수 있습니다(기본 false — 세션 내 분석엔 원본 필요). 모든 도구는 텍스트와 함께 `structuredContent`(형식 있는 데이터)를 반환하고, 실패 시 안정적 에러코드(`UNSUPPORTED_OS`, `NO_POWERSHELL`, `CONSTRAINED_LANGUAGE`, `COLLECTOR_TIMEOUT`, `OUTPUT_TOO_LARGE`, `PARSE_ERROR` 등)를 붙입니다.

리소스(resources)

- `resource://bsod-dx/playbook`: 진단 방법론과 하드웨어 대 소프트웨어 판별 로직
- `resource://bsod-dx/bugcheck-codes`: bugcheck 코드에서 이름과 전형 원인으로 가는 lookup
- `resource://bsod-dx/whea-section-guids`: CPER section GUID에서 부품으로 가는 lookup

프롬프트(prompt)

- `bsod-triage`: 수집, 디코딩, 분석을 오케스트레이션하고 정해진 리포트 형식으로 합성하도록 지시합니다. 클라이언트에서는 `/bsod-triage` 슬래시 커맨드로 노출됩니다.

## 데이터 흐름

1. 사용자가 `/bsod-triage`를 실행합니다.
2. 호스트 LLM이 `collect_crash_evidence`를 호출합니다.
3. 서버가 `collect.ps1`을 실행하고, 그 JSON을 받아 다음을 수행합니다.
   - 배열 필드 정규화(PowerShell의 단일 원소 직렬화 보정)
   - bugcheck 이름을 lookup table에서 채움
   - 결정론적 신호(`derived_signals`)를 TypeScript에서 계산
   - 상관 계산용 내부 필드 제거 후 최종 결과 반환
4. WHEA가 있으면 `decode_whea`, 최신 덤프가 있으면 `analyze_minidump`를 호출합니다.
5. LLM이 playbook과 lookup 리소스를 근거로 리포트 초안을 작성합니다.
6. 확정 직전 호스트가 `validate_report`를 호출하면 서버가 evidence를 다시 수집·재계산해 초안의 분류·신뢰도를 상한과 대조하고, 초과분의 클램프 값을 반환합니다.

## 결정론적 신호 (deterministic signals)

환각을 막기 위해, 다음 값은 모델이 아니라 코드가 계산합니다.

- `distinct_bugcheck_codes`: 서로 다른 bugcheck 코드 수
- `whea_present`: WHEA 레코드 존재 여부
- `whea_bsod_time_correlation`: BSOD 직전 15분 구간에 WHEA가 몰리는 정도(strong, weak, none)
- `hardware_indicator`, `driver_indicator`: 가중 합 점수로 산출한 high, medium, low 지표
- `confidence`: 서버가 계산한 신뢰도 상한(권고). bsod-triage 프롬프트가 호스트 LLM에 이보다 높은 신뢰도를 보고하지 않도록 **지시**하며(낮추는 것은 허용), 리포트가 서버 값을 그대로 인용하고 관계를 명시하게 해 위반이 드러나도록 합니다. 이제 `validate_report` 도구가 동일 근거로 상한을 재계산해 초과분을 클램프하므로 "프롬프트 지시뿐"은 아닙니다(체크 가능한 가드). 다만 stdio 수집 전용 서버는 호스트의 최종 메시지를 볼 수 없어, 그 도구를 호출하고 클램프를 적용하는 것은 여전히 호스트(또는 프롬프트)의 책임입니다([알려진 제약](#알려진-제약) 참고).
- `evidence_basis`: 각 지표 점수가 어떤 카운트에서 나왔는지의 감사 가능한 근거 목록.
- `caveats`: 신호를 신중히 읽어야 할 이유(부분 수집/타임아웃, 증거 빈약, 표본 분류 등).
- `notes`: 위 판단의 근거가 되는 사실 관찰(영문). 호스트 LLM이 사용자 언어로 옮겨 리포트에 인용합니다.
- `suspect_drivers`: **무관리자 증거만으로 좁힌 드라이버 용의자**(GPU TDR 드라이버, CodeIntegrity 차단 이미지, 크래시 직전 변경된 드라이버)를 정규화 키로 dedup·교차참조한 목록. 같은 이름이 여러 소스에 나타나면 코로보레이션(예: TDR `nvlddmkm` + 차단 `nvlddmkm.sys` → 1건). admin 전용 미니덤프 없이도 범인 가설을 제시. 점수가 아니라 집계된 사실.
- `card`: 위 값들로 코드가 생성한 **평문 verdict 요약**(leaning · confidence+상한 · 지표 · 핵심 사실 · 용의 드라이버 · 첫 캐비엇). 호스트가 리포트를 이 카드로 시작한 뒤 스키마로 확장하도록 하는 사람-우선 스캐폴드(다른 필드를 초과하지 않음).

지표 산출 시 다음을 지킵니다. (1) 크래시가 전혀 없는 머신에서는 "최근 드라이버 변경"이나 "WHEA 부재" 같은 약한 소프트웨어 신호만으로 지표를 올리지 않습니다(게이팅). (2) 드라이버류 코드만 여러 개 섞여 있을 때는 하드웨어 지표를 올리지 않습니다(플레이북 의도와 일치). (3) WHEA 볼륨은 corrected+recoverable+fatal로 보고 수집 기간으로 정규화합니다. 또한 Windows 메모리 진단이 "오류"를 보고하면(확정적 테스트 실패) 단독으로 하드웨어 지표를 high로 올립니다.

WHEA severity 집계는 이벤트 Level이 아니라 권위 있는 CPER ErrorSeverity 필드를 기준으로 계산합니다. 따라서 corrected 오류가 fatal로 잘못 집계되어 하드웨어 고장을 거짓으로 단정하는 일을 방지합니다.

### 신호 임계값 보정 (calibration)

점수 임계값(지표 컷포인트, WHEA 볼륨/버스트, 상관 창, 지배 코드 비율 등)은 `signals.ts`의 **`DEFAULT_THRESHOLDS`로 중앙화**되어 있고 `computeSignals(raw, thresholds)`가 오버라이드를 받습니다. 라벨된 코퍼스(`test/corpus/cases.mjs`: 골든 픽스처 + 큐레이션 합성 케이스, 각 case의 기대 출력 포함), 회귀 테스트(`test/calibration.test.mjs` — 기본 임계값이 모든 케이스를 재현하는지 고정), 민감도 스윕(`npm run calibrate` — 각 임계값을 변화시키며 출력이 바뀌는 케이스 수 보고)으로 구성됩니다. **다만 코퍼스가 합성·소규모라 이는 "정확도"가 아니라 "설계 의도의 안정성"을 측정합니다** — 실제 임계값 보정에는 트리아지된 실 크래시 데이터가 필요합니다([calibration/README.md](calibration/README.md)).

#### 보정 기여 파이프라인 (opt-in, no-network)

실데이터를 위 보정 장치에 먹이는 **선택적·무네트워크** 입력 경로입니다. `src/lib/calibration.ts`가 핵심이며, 신규 시스템이 아니라 `DEFAULT_THRESHOLDS`/`test/corpus/`/`npm run calibrate`에 데이터를 공급할 뿐입니다.

- **도구(`build_support_bundle` `purpose:"calibration"`)**: 전체 수집물을 redaction하는 대신, 알려진 안전 필드만 추리는 **화이트리스트 projection**(`projectCalibrationCase`)으로 작은 보정 케이스(JSON)를 만듭니다. 화이트리스트가 명명하지 않은 것(PC명·경로·시리얼·자유서식 산문)은 구조적으로 부재합니다. `verifyNoLeak`로 2차 자가검사하되 이는 *경계 검사*이지 무누출 보증이 아닙니다(일부 화이트리스트 필드는 자유서식). 플래그(`needs_review`) 시 파일을 쓰지 않습니다. 전송은 0 — 파일/인라인 JSON만.
- **정답 라벨(이슈 폼)**: 병목은 데이터가 아니라 *확인된 라벨*입니다. 확인된 `root_cause`는 신호 projection과 분리해 **Calibration case** 이슈 폼(드롭다운 root_cause/confirmation + observation_window)으로 수집합니다. 자유서식 `action_taken`은 이슈에만 남고 커밋 레코드엔 저장하지 않습니다.
- **수신 자동화(`calibration-intake.yml` + `scripts/calibration-intake.mjs`)**: 공개 경계에서 붙여넣은 JSON을 화이트리스트로 **재투영**(`reprojectCalibrationCase`)해 손으로 추가된 필드를 떨어내고, 무상태 누출 스캔 + 스키마 검증 후 `test/corpus/contributed/`에 케이스 + 붙여넣기용 초안 항목(`draftCorpusEntry`)을 기록하는 PR을 엽니다. 최소 권한(미신뢰 텍스트 처리 잡은 read-only) + 작성자 신뢰 게이트로 동작하며 **자동 머지 없음**. 코퍼스로의 승격은 사람이 `expect`를 검증해 `cases.mjs`에 옮기는 별도의 수동 단계입니다.

라벨이 보정할 수 있는 범위에는 구조적 한계가 있습니다(11종 root_cause가 hardware/driver 2축 스코어러로만 매핑되고, projection이 raw 타임스탬프/by_day를 버려 상관·버스트 노브는 재현 불가) — [calibration/README.md](calibration/README.md)에 문서화되어 있습니다.

## CPER 디코딩

WHEA-Logger 이벤트의 RawData에서 UEFI Common Platform Error Record를 직접 파싱합니다. 디코더는 `collect.ps1`과 `decode-whea.ps1`이 공유하는 단일 모듈 `ps/Cper.ps1`에 있으며(복붙 제거), GUID→부품 맵은 `whea-section-guids.json`에서 런타임에 만듭니다(리소스가 단일 진실 소스, 누락 시 내장 폴백).

- 헤더: SectionCount는 0x0A(u16), ErrorSeverity는 0x0C(u32, 값 0~3)
- section descriptor: 0x80에서 시작해 72바이트 간격, SectionOffset은 +0x00(u32), SectionType GUID는 +0x10
- Processor Generic section의 error type 바이트(section data +0x0A): 0=Unknown, 1=Cache, 2=TLB, 3=Bus, 4=Micro-arch
- Memory section: ValidationBits(u64) +0x00, ErrorStatus(u64) +0x08, **PhysicalAddress(u64) +0x10**(ValidationBits bit 1이 켜졌을 때만 유효), **ErrorType(u8) +0x48**(bit 14/0x4000일 때 유효 → `memory_error_type`, 예: single-bit vs multi-bit ECC). 메모리 섹션은 ValidationBits=0이거나 ErrorType이 No-error/Unknown이면 **placeholder로 보고 메모리 결함으로 집계하지 않습니다**(물리주소 bit이 아니라 *실 에러 데이터*로 게이트 — 주소만 없는 진짜 메모리 오류는 여전히 집계).

디코더는 신뢰 불가 바이너리를 파싱해 "ground truth"를 만드는 환각 방지 코어라, 골든 픽스처(정상 케이스)에 더해 **퍼즈 테스트**(랜덤·절단·기형 바이트 400개 + SectionOffset 스윕)가 *적대적* 입력에서도 디코더가 던지지 않고 부품/물리주소를 날조하지 않음을 고정합니다.

부품 분류는 최근 일부가 아니라 **수집 기간 내 전(全) 레코드를 섹션 단위로 집계**해 산출하며(`component_distribution` 예: `{cache: 590, memory: 2}`), 표본 상한을 넘으면 `classification_sampled`로 표시합니다. 레코드당 집계는 공유 헬퍼 `Get-RecordFaultComponents`가 담당해 (1) placeholder/미디코드(`unknown`) 섹션을 제외하고 (2) **cache←processor 계층을 접습니다** — 같은 레코드에 CPU cache 오류(Processor-Generic)와 그 머신체크(XPF_MCA/Processor-Specific) 섹션이 함께 보고되면 동일 결함의 두 표현이므로 구체적인 `cache`로 세어 `mixed` 오분류를 막습니다. BSOD 시간 상관에 쓰는 원시 WHEA 타임스탬프가 상한(5000)을 넘어 잘리면 `correlation_times_sampled`로 표시해 signals가 "상관이 과소평가될 수 있음" 캐비엇을 답니다. 골든 CPER 바이트 픽스처(`test/Cper.Tests.ps1`, Pester)가 오프셋·분류·severity 계약을 고정합니다.

minidump 헤더(`analyze_minidump`의 폴백)는 DUMP_HEADER64를 읽습니다. signature는 PAGEDU64, BugCheckCode는 0x38(u32), 64비트 파라미터는 0x40, 0x48, 0x50, 0x58입니다. `analyze_minidump`는 코드에 파라미터 템플릿이 있는 흔한 버그체크(0xA/0xD1/0x50/0x7E/0x1E/0x3B/0x9F/0x19/0x124/0x133)에 한해 p1–p4의 의미를 `bugcheck_params_decoded`로 라벨링합니다(값 해석만, 추론 없음). CodeIntegrity 3033/3077(차단/감사) 이벤트에서는 차단된 이미지의 **leaf 파일명**만 추출해 `integrity.blocked_images`로 노출합니다(경로 미노출, 로케일 독립). 차단 이미지는 종종 양성이므로 지표를 올리지 않고 note로만 표면화합니다.

## 추가 하드웨어 증거 (메모리 진단 · 스토리지)

- `memory_diagnostics`: Windows 메모리 진단 결과(이벤트 1101=정상, 1201=오류 발견)를 무권한으로 수집합니다. 통과/실패는 지속적 사실이므로 시간창에 제한하지 않습니다. "오류"는 확정적 DRAM 신호로 취급됩니다.
- `storage`: `Get-PhysicalDisk`로 HealthStatus·MediaType를 무권한 수집하고, `include_admin_collectors=true`일 때 StorageReliabilityCounter(wear, 미정정 오류, 온도, 가동시간)를 추가로 읽습니다. 비정상 health/마모/미정정 오류는 디스크 의심 노트로 표면화됩니다.
- `live_recovery`: **BSOD 없이 시스템이 살아남은 비치명 복구** 이벤트 — GPU TDR(Display 4101 복구/4102 미복구, 드라이버명 포함)과 LiveKernelReports 덤프(워치독/TDR 등). 치명 버그체크 관점이 놓치는 신호라 note로 표면화하되 지표는 올리지 않습니다(반복 TDR은 GPU 드라이버/하드웨어 단서).

## 안전 및 프라이버시 모델

- 읽기 전용, 무관리자: 관리자 권한이 필요한 수집기는 기본 비활성이며, 권한이 없으면 오류가 아니라 graceful skip으로 처리하고 `collection_meta`에 사유를 기록합니다. 핵심 CIM(ComputerSystem/OperatingSystem) 결과가 null이거나 System 이벤트 로그 읽기가 실패하면 `collection_meta.errors`와 `system_log_ok`로 드러내, 정상(증거 없음) 머신과 수집이 degrade된 상태를 구분할 수 있게 합니다.
- 무네트워크: manifest에 네트워크 권한을 선언하지 않습니다. 디버거 호출도 오프라인(cache 전용 symbol path)으로만 수행합니다. 소스에 네트워크 import/`fetch`/`Invoke-WebRequest` 등이 없음을 `test/no-network.test.mjs`가 정적으로 단언하며, 데이터 경로 전체는 [DATA-FLOW.md](DATA-FLOW.md)에 추적되어 있습니다. PowerShell I/O 레이어는 청크 경계의 멀티바이트(한글)를 StringDecoder로 보존하고, 셸의 LanguageMode를 프로브해 Constrained Language Mode/AppLocker를 감지하며, 타임아웃 시 프로세스 트리를 종료합니다.
- redaction: `build_support_bundle`은 기본적으로 텍스트 요약의 PII(PC명, 계정, 도메인, IP, email, MAC, 사용자 경로)를 마스킹하고 redaction 리포트를 함께 만듭니다. 머신 시리얼/UUID는 텍스트 요약에는 없지만 바이너리(`.nfo`/`.evtx`/`.dmp`)에는 들어 있고 이들은 마스킹할 수 없으므로, 번들의 누출 매니페스트가 파일별로 무엇이 노출되는지 SHA-256과 함께 명시합니다. staging 폴더는 성공·실패 모든 경로에서 `finally`로 정리합니다.
- 화이트리스트 projection(보정 기여): `build_support_bundle` `purpose:"calibration"`은 redaction(블랙리스트)이 아니라 **화이트리스트 projection**입니다 — 명명된 안전 필드만 복사하므로 모르는 필드는 애초에 담기지 않습니다(블랙리스트는 빠뜨리면 새지만 화이트리스트는 그렇지 않음). 공개 경계(intake)에서 한 번 더 재투영해 손으로 추가된 필드를 제거하고, `verifyNoLeak`(경계 검사) + 사람 검토 PR이 백스톱입니다. 위 "보정 기여 파이프라인" 및 [DATA-FLOW.md](DATA-FLOW.md) 참고.
- 보안 비활성화 금지: HVCI, VBS, Secure Boot 끄기, bcdedit 보안 변경, Driver Verifier, BIOS 플래시 등을 해결책으로 권고하지 않습니다. 불가피하게 언급할 때는 위험 경고와 함께 IT 경유로만 안내합니다.

## 알려진 제약

설계상·환경상 남는 한계입니다. 숨기지 않고 출력과 문서에 드러냅니다.

- **`analyze_minidump`는 기본(무관리자) 배포에서 제한적입니다.** `C:\Windows\Minidump\*.dmp`가 관리자 전용이라, 권한이 없으면 모듈/스택 분석 대신 typed `status`(`unavailable_no_admin` / `unavailable_no_debugger` / `unavailable_timeout` / `header_only` / `no_dump` / `analyzed_full`)와 권한 상승 복사 가이드(`suggestions`)를 반환합니다. BugCheck 코드/파라미터는 `collect_crash_evidence`가 이벤트 1001에서 무권한으로 제공하고, `derived_signals.suspect_drivers`가 무관리자 신호(GPU TDR·CodeIntegrity 차단·최근 드라이버 변경)를 교차참조해 *드라이버 용의자 가설*까지 제시하므로, 모듈/스택 detail이 없을 뿐 진단이 막히지는 않습니다. 미니덤프 스택으로 범인을 *확정*하려면 별도의 명시적 권한 상승 컴패니언이 필요하며, 이는 의도적으로 보류된 범위입니다.
- **결정론 신호의 임계값은 보정된 측정이 아니라 휴리스틱입니다.** `hardware_indicator`의 high≥4, WHEA 볼륨 임계(기간 정규화), 15분 상관 창 등은 레이블된 크래시 데이터셋이 없어 절대값이 검증되지 않았습니다. 대신 `confidence`(서버 계산 상한), `evidence_basis`(점수 근거), `caveats`, 그리고 크래시 게이팅으로 과신을 억제합니다. 신호는 사전확률(prior)로 읽고 항상 원증거와 함께 해석해야 합니다. 임계값은 이제 `DEFAULT_THRESHOLDS`로 중앙화·주입 가능하고 라벨 코퍼스 + `npm run calibrate` 민감도 스윕으로 변화를 추적하지만(위 "신호 임계값 보정"), 코퍼스가 합성·소규모인 동안에는 정확도가 아니라 의도 안정성 측정이며 실제 보정엔 트리아지된 실데이터가 필요합니다.
- **세션 내 `collect_crash_evidence` 출력은 redaction되지 않습니다.** 분석에 필요하므로 PC명·보드·드라이버명·수집 에러 메시지가 호스트 LLM(및 트랜스크립트)으로 원문 전달됩니다. `decode_whea`/`analyze_minidump`/`drill_down`은 선택적 `redact`를 지원하고, 외부 전달은 `build_support_bundle`(텍스트 요약 redaction + 바이너리 누출 매니페스트)을 사용합니다.
- **`confidence` 상한은 코드로 체크 가능하지만 하드 인터셉트는 아닙니다.** `validate_report` 도구가 초안 verdict를 새 수집으로 재도출한 상한과 비교해 초과분을 클램프하므로, 더 이상 "프롬프트 지시뿐"은 아닙니다. 다만 서버는 stdio 수집 전용이라 호스트의 최종 메시지를 볼 수 없어, validate_report를 호출하고 그 클램프를 적용하는 것은 여전히 호스트(또는 bsod-triage 프롬프트)의 책임입니다. 즉 갭이 "메커니즘 부재"에서 "호스트가 호출해야 함"으로 좁혀졌습니다.

## 테스트와 배포

- 테스트: 결정론 엔진/도구 레이어 단위 테스트(node — signals/redact/util/tools: `classifyRun`·`normalizeRaw`·`platformGuard`)와 **서버 스모크 테스트**(`dist/index.js`를 stdio로 띄워 도구/프롬프트/리소스 등록 + 무인자 호출 + `manifest.json` 일치 검증), CPER 디코더 골든 바이트 픽스처(Pester). node 테스트는 `test/**/*.test.mjs` 자동 디스커버리(0개면 실패)로 수집합니다. CI는 windows-latest에서 typecheck → lint → build → 스키마 드리프트(`git diff --exit-code schemas/`) → node → Pester → `.mcpb` pack을 게이트합니다.
- 배포: `v*` 태그를 밀면 release 워크플로가 빌드·테스트 후 **devDependency를 prune해 lean `.mcpb`**(약 2MB대)를 만들고, 버전이 박힌 파일명과 SHA-256 체크섬으로 GitHub Release를 발행합니다. 런타임에는 `dist/` + 런타임 `node_modules` + `manifest.json` + `package.json` + `icon.png`만 필요하며, `src/`·`test/`·dev 도구는 `.mcpbignore`로 제외됩니다.

## 저장소 구조

```
src/
  index.ts                # MCP 서버 엔트리(stdio), 등록
  tools/                  # 도구 6종(collect/decode_whea/analyze_minidump/build_support_bundle/drill_down/validate_report)
  prompts/bsodTriage.ts   # 오케스트레이션 프롬프트
  resources/              # playbook(md), bugcheck-codes(json), whea-section-guids(json)
  ps/                     # PowerShell 수집기 + 공유 디코더(Cper.ps1)
  lib/                    # powershell, platform, schema, signals, redact, lookup, calibration, util, paths, version
test/                     # 결정론 엔진 테스트(node) + golden CPER 픽스처(Cper.Tests.ps1, Pester)
  corpus/                 # 보정 코퍼스(cases.mjs) + contributed/ 기여 인박스(승격 전 사람 검토)
schemas/                  # 도구 입력 JSON Schema export (npm run schemas)
scripts/                  # copy-assets, sync-version, export-schemas, make-icon, calibrate, calibration-intake, run-tests
.github/ISSUE_TEMPLATE/   # calibration-case.yml (보정 케이스 기여 폼) 등
.github/workflows/        # ci.yml (PR/push 게이트), release.yml (v* 태그 → Release), calibration-intake.yml (이슈 → 기여 PR)
.github/dependabot.yml    # 주간 npm/actions 업데이트 (semver-major 무시)
.mcpbignore               # .mcpb 번들에서 src/test/dev 도구 제외
```

버전은 `package.json` 단일 소스입니다. 런타임은 `lib/version.ts`가 읽고, 빌드 시 `sync-version`이 `manifest.json`에 stamp하며, `collect.ps1`은 `-CollectorVersion` 인자로 받습니다.

코드 내부의 주석, 지침, lookup 데이터, 신호 notes는 모두 영문입니다. 사용자에게 보이는 최종 리포트만 호스트 LLM이 사용자 언어로 작성합니다.
