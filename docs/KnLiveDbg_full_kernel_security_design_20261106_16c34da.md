# KnLiveDbg 전체 커널 분석·보안 조사 플랫폼 고도화 설계

## 최신 구현 재평가와 은닉 코드 탐지·원인 분석의 통합 설계

| 구분 | 기준 |
|---|---|
| 작성·외부 자료 확인일 | **2026-11-06, 한국 표준시 기준** |
| 저장소 | `kernullist/kn-live-dbg` |
| 검토한 main | **`16c34da0e8e66a0d5f1d39ed54b1cd69d89765c3`** |
| 해당 커밋 시각 | 2026-10-29 19:57:54 UTC / **2026-10-30 04:57:54 KST** |
| 직전 검토 기준 | `17991819badb926c7d6e113abee6eded4e5ba0f9`; 현재 기준은 21개 커밋 앞섬 |
| 배포본과 개발본 | 문서가 식별하는 배포 기준은 `v0.0.36 / 6646461`; 아래 평가는 **개발 main**에 대한 것 |
| 목적 | Windows x64 커널 전반의 구조·수명·실행·I/O·장애를 분석하고, 은닉 게임핵·악성코드의 관측과 원인 추적 능력을 강화 |
| 산출물 성격 | 정적 코드·문서 검토, 일차 자료 조사, 제한된 독립 테스트, 구현 가능한 후속 설계 |
| 이번에 수행하지 않은 검증 | Windows 전체 빌드, 드라이버 로드, Driver Verifier, 실게임·실악성코드 실행, 실호스트 LA57·VTL1·VMI 검증 |

커밋과 비교 기준은 연결된 GitHub에서 확인했다. 커밋 날짜, 문서의 한국 날짜, 이번 작성일은 서로 다르다. 과거 보고서나 저장소에 기록된 테스트를 이번 작업에서 다시 실행한 것으로 취급하지 않는다. [R01] [R02] [R03] [R04]

> **핵심 결론**
>
> 이제 가장 중요한 일은 새로운 기능 이름을 늘리는 것이 아니다. 이미 추가한 관측 소스, 주소 모델, 이미지 재검증, 증거 파일, 그래프와 작업 상태를 **라이브 수집 → 판정 근거 보존 → 관계 연결 → 종료 후 재검증**이라는 하나의 실제 조사 경로로 완성해야 한다.
>
> 동시에 “커널의 모든 것”을 명령 개수가 아니라 **각 분석 영역에서 무엇을 발견하고, 어떤 상태와 수명을 확인하며, 실행·변경·장애 원인을 어디까지 설명할 수 있는가**로 정의해야 한다.

---

## 목차

1. [현재 수준과 이번 설계의 결론](#s01)
2. [이전 제안의 반영 상태: 재구현하지 말아야 할 것](#s02)
3. [코드에서 확인한 우선 개선점](#s03)
4. [전체 커널 분석 범위: 22개 영역](#s04)
5. [위협 모델과 관측 신뢰 경계](#s05)
6. [목표 아키텍처와 네 가지 완결 조사 경로](#s06)
7. [대상·객체·주소 공간·시간의 공통 정체성](#s07)
8. [관측 소스와 읽기·변환 증거의 통합](#s08)
9. [타입·심벌·실행 중 객체 검증](#s09)
10. [주장별 증명 정책과 일곱 종류의 검사 범위](#s10)
11. [라이브 이미지 검증과 신뢰 가능한 참조](#s11)
12. [영속 사건 저장소와 시간 관계 그래프](#s12)
13. [공정한 스케줄링과 순간 은닉 관측](#s13)
14. [은닉 커널 코드 탐지 설계](#s14)
15. [은닉 유저 코드·게임핵·악성코드 탐지 설계](#s15)
16. [실제 실행·쓰기 관측: ETW·PT·VMI·TTD](#s16)
17. [I/O·대기·교착·성능·크래시 원인 분석](#s17)
18. [백엔드 통합과 플랫폼 지원 행렬](#s18)
19. [능동적 AI 조사와 도구 자체의 안전성](#s19)
20. [최신 기술 동향과 채택 판단](#s20)
21. [구현 작업 패키지와 의존 관계](#s21)
22. [회귀·대조군·실전 검증 설계](#s22)
23. [독립 비교 평가와 세계 최고 수준의 판단 기준](#s23)
24. [우선 실행 순서와 완료 조건](#s24)
25. [최종 권고](#s25)

부록 A. [이번 독립 테스트의 방법과 결과](#appendix-a)<br>
부록 B. [검토 범위와 근거 관리](#appendix-b)<br>
부록 C. [신규 계약 예시](#appendix-c)<br>
부록 D. [저장소·외부 출처](#appendix-d)

---

<a id="s01"></a>
## 1. 현재 수준과 이번 설계의 결론

### 1.1. 객관적인 현재 위치

현재 KnLiveDbg는 단순한 메모리 덤퍼나 드라이버 목록 검사기가 아니다. 문서와 확인한 코드에는 커널·프로세스 메모리 관측, 이미지 바이트 비교, 다중 뷰 대조, 실행 참조 해석, 증거 보존 및 제한된 오프라인 재생을 연결하는 상당한 기반이 있다. 최신 변경은 기본 쓰기 차단, 주소 폭 전달, 독립적인 관측 소스, 타입 패키지, 이미지 검증 recipe, 단일 증거 그래프와 작업 상태 조회까지 확장했다. [R03] [R05] [R06]

그러나 다음 세 단계는 분리해서 평가해야 한다.

| 단계 | 현재 판단 | 판단 근거 |
|---|---|---|
| 기능·계약의 존재 | 폭넓게 구현됨 | 실제 소스, 공개 CLI 계약, 소유 테스트와 스키마가 존재 |
| 하나의 조사 흐름으로 통합 | **부분 구현** | 일부 라이브 읽기와 fallback은 통합 receipt가 없고, 이미지 recipe·그래프·trace는 각각 제한된 경로로 동작 |
| 다양한 실환경에서의 탐지·원인 분석 우위 | **입증 전** | 최신 checkpoint 상당수는 드라이버를 로드하지 않은 소유·합성 테스트이며, 독립 실표본 비교는 별도 과제 |

이 구분은 프로젝트를 낮게 평가하기 위한 것이 아니다. 테스트 가능한 계약을 만든 진전은 실제로 크다. 다만 계약 하나의 통과를 “커널 전체 분석 완료”나 “실전 은닉 코드 탐지율 향상”으로 합산할 수 없다. 저장소도 이 경계를 명확히 남기고 있다. [R04] [R05]

### 1.2. 가장 가치가 큰 다음 성과

다음 질문을 실제 한 세션에서 답하고, 세션 종료 뒤에도 재현하도록 만드는 것을 목표로 삼는다.

**보안 조사:** “이 드라이버 또는 익명 실행 영역은 어떤 객체에서 참조되며, 어떤 프로세스와 관계가 있고, 관측한 실행·변경은 무엇인가? 그 연결 중 사실과 가설은 각각 무엇인가?”

**커널 진단:** “이 스레드는 왜 진행하지 못하는가? 관련 IRP·장치·잠금·DPC·다른 스레드의 수명이 같은 시간 구간에 존재했는가? 단순 정체인지, 자원 부족인지, 구조 손상인지, 악성 변경인지?”

**증거 재검증:** “당시 읽은 바이트·타입·참조 이미지·정규화 규칙·관측 공백만으로 원래 결론을 재현할 수 있는가? 새 규칙으로 재분석하면 무엇이 달라지는가?”

### 1.3. 우선순위

첫째, `!hiddenproc` 확인 작업의 고정 접두부 문제와 라이브 읽기의 출처 유실부터 해결한다. 둘째, 현재 dump 전용 이미지 recipe를 라이브 sweep에 연결한다. 셋째, 단일 번들의 사실 그래프를 수명과 시간 경계가 있는 다중 관측 그래프로 확장한다. 넷째, 정적 참조로 해결되지 않는 사건에만 실제 실행·쓰기 관측을 추가한다. 마지막으로 동일한 조건의 실표본·정상 워크로드에서 이를 평가한다.

**성능은 단순 편의가 아니라 탐지 품질의 일부다.** 긴 검사로 짧은 실행 영역을 보지 못하거나, 일부 대상만 영구적으로 뒤로 밀리면 기능 자체가 존재해도 목표를 달성하지 못한다. 따라서 정확성·안전성·관측 지연·공정성을 함께 설계한다.

<a id="s02"></a>
## 2. 이전 제안의 반영 상태: 재구현하지 말아야 할 것

현재 `FEATURE_PLAN.md`는 이전 전체 커널 설계를 W01–W15로 채택하고, 부분 구현과 남은 작업을 구별한다. 아래 표는 그 문서만의 요약이 아니라 이번에 읽은 인터페이스·핵심 구현과 대조한 후속 작업 기준이다. [R05]

| 영역 | 현재 확인한 구현 | 아직 끝나지 않은 부분 | 이번 설계의 방향 |
|---|---|---|---|
| W01 Capability | `--capabilities`, 선택된 compiled contract와 command route | 실제 대상에서의 가용성·지원 조합 검증 | 실행 중 probe와 검증 이력 연결 |
| W02 주소·정체성 | `AddressSpaceDescriptor`, 일부 hunting·IRP·replay의 주소 폭 전달 | 모든 scanner, VM/VTL/root epoch, 실 LA57 | 정체성 분리 및 전 경로 전달 |
| W03 관측 소스 | native kernel, 소유 process handle, bundle, full dump | fallback receipt, 다른 user reader, DbgEng, typed translation | 읽기와 변환 전체의 공통 증거 경로 |
| W04 Schema | GUID/age 검사, 해시 기반 타입 패키지, CLI parser child | 라이브 타입 소비자 격리, 객체 불변식, 승인 배포 | 타입 해석과 객체 유효성 검증 연결 |
| W05 Proof | 고유 주소 구간 coverage, 이미지 범위 일치·차이 proof | 일반 객체·cross-view·인과 관계 proof | 주장별 필수 증거 정책 |
| W06 저장소 | `.kncase`, immutable inventory, 두 종류의 continuation | journal, 재개 가능한 index build, 전역 중복·보존 정책 | append-only 사건 저장과 복구 |
| W07 이미지 replay | 보존 PE, 정규화 recipe, 원정책 재생과 현재 재분석 | native sweep publication, secondary view, 참조 승인 | 라이브에서 오프라인까지 완결 |
| W08 Scheduler | capture class urgency와 지연 histogram | image/reference/layout의 통합 기한·실부하 검증 | 전체 단계의 관측 부채와 공정성 |
| W09 Graph | 단일 `.kncase`의 사실·정적 참조 그래프 | cross-bundle join, 객체 계열, 시간 질의 | 수명 한정 관계 그래프 |
| W10 커널 규칙 | 프로세스 수명으로 한정한 cross-view | 후보 공정성, 다른 객체 계열, raw-read replay | 불변식과 효과 기반 탐지 |
| W11 사용자 실행 | X0/X1 구분, PSS 시각·스레드 정보 보존 | thread-pool·WOW64·JIT·게임 객체 수명 | runtime별 검증 어댑터 |
| W12 I/O | 완료 함수 없는 요청도 포함한 단일 IRP 관측 그래프 | dispatch/completion 전이, wait/lock graph | I/O와 대기 원인 분석 |
| W13 Trace/VMI | normalized sample import, code hash·loss·context | raw decoder, live producer, 신뢰·실행 검증 | 선택적 실제 관측 백엔드 |
| W14 안전성 | kernel default-write-off, 확인된 gate 전이, MCP operation ID | observe/collect 분리, TLS·주체별 권한, 영속 operation | 수집·변경을 명시적으로 통제 |
| W15 평가 | family/group/artifact leakage 및 분모 평가 도구 | 실제 허가 corpus, 독립 ground truth, 외부 비교 | 제품 주장과 연결된 실증 평가 |

특히 다음을 다시 미구현으로 쓰면 안 된다. **실행 영역 카탈로그, 모듈 내부 목적지 검사, 게임 메인 이미지 검사, 희소 증거 보존, 필터 후 pagination, process-handle 소유권, 기본 쓰기 차단, normalized trace import는 이미 기반이 존재한다.** 이번의 과제는 적용 범위와 증명·운영 계약을 완성하는 것이다. [R03] [R05] [R06] [R09] [R16]

<a id="s03"></a>
## 3. 코드에서 확인한 우선 개선점

아래에서 **확인된 동작**, **설계상 제한**, **추가 검증할 위험**을 구별한다. 모든 항목을 취약점이나 실제 악성코드 회피 성공으로 해석해서는 안 된다.

### F01. 숨은 프로세스 확인 작업이 PID 접두부에 고정된다 — P0

**확인한 위치:** `HiddenProcessScanner.cpp::HiddenProcessScanner::Scan`, `HiddenProcessScanner.h`.

발견 결과는 PID를 키로 하는 `std::map`에 모인다. 후보 벡터도 이 순서로 만들어지고, 확인 루프는 `i >= 128`이면 `BudgetExceeded`로 남긴다. 클래스에는 다음 스캔으로 이어지는 후보 커서가 없다. 따라서 **같은 후보 집합이 128개를 초과해 계속 유지되면 뒤쪽 후보는 매 스캔에서 확인되지 않는 구조**다. 결과에 unverified를 남기는 것은 올바르지만, 그 공백을 해소할 진행 보장이 없다. [R10] [R11]

이번에 해당 선택 규칙을 모델링했다. 고정 후보 257개, 검사 10회, 회당 128개에서 한 번이라도 선택된 후보는 128개, 한 번도 선택되지 않은 후보는 129개였다. 이는 Windows 실환경에서 후보 257개를 만들었다는 뜻이 아니라 **소스에서 도출한 선택 정책의 재현**이다. 부록 A에 범위를 명시했다.

**수정 설계:** 대상 세대별 pending queue를 유지하고, 확인한 마지막 PID 또는 안정적인 정렬 키에서 다음 batch를 시작한다. 신규·고위험 후보에 우선 몫을 주되 오래 기다린 후보의 몫을 보장한다. 같은 batch 안에서 fresh before → fresh inventories → fresh after를 완수하도록 예산을 예약한다. 전 회차의 before sample을 새 회차의 after와 묶어 동일 수명 검증으로 인정하지 않는다.

현재 5초 예산은 before 표본, fresh inventory, after 표본이 공유한다. before 단계가 예산을 소비한 경우 확인 결과가 모두 unverified로 끝날 가능성도 별도 측정해야 한다. batch 크기를 고정 128로만 두지 말고, 최근 비용에 따라 줄이되 전체 후보의 최장 대기 시간을 보고한다.

2026-12-24 개발 브랜치에서 [비교 후 읽기](ARCHITECTURE.md#hidden-process-boundary-service)의 순서를 별도로 관리한다. 첫 읽기를 순환해도 비교 후 남는 시간이 매회 짧으면 같은 일부 후보만 두 읽기를 마칠 수 있다. 두 번째 읽기까지 기한 안에 마친 후보를 뒤로 보내고, 미완료 후보의 대기 시간을 다음 회차로 이어 간다. [출력](COMMAND_REFERENCE.md#hidden-process-comparison-coverage)은 첫 읽기, 두 번째 읽기와 두 경계 완료를 구분한다. [고정·변동 집합 대조](VALIDATION.md#hidden-process-boundary-service-on-2026-12-24)에서 수명 정보가 읽히지 않아도 시도 수와 실패 사유가 유지되는지 확인했다. 같은 PID가 다음 회차에도 있다는 사실만으로 이전 수명의 표본을 재사용하지 않는다.

후속 구현에서는 [짧은 회차의 순환 검사](ARCHITECTURE.md#short-process-qualification-windows)를 위해 두 읽기 단계의 순서를 다음 회차까지 이어 간다. 앞선 호출이 제때 끝났는데 마지막 호출만 늦으면 해당 후보의 자리를 유지한다. 처음부터 지연되면 다음 후보에게 차례를 넘긴다. 비교 실패와 복구 시점이 계속 겹칠 때는 앞서 관측한 두 완료 회차 사이의 진행 횟수와 서로소인 간격으로 다음 우선 배정을 늦춘다. 그동안 일반 대기 후보를 처리한다. [출력 항목](COMMAND_REFERENCE.md#short-process-qualification-windows)에 각 단계의 시작 위치와 추가 대기 횟수를 기록한다. [주기적 중단 시험](VALIDATION.md#short-process-qualification-windows-on-2026-12-24)은 제어한 소스의 결과이며 실제 부하에서의 완료 기한은 남아 있다.

2026-12-28 개발 브랜치에서는 [두 읽기에 필요한 예산](ARCHITECTURE.md#budget-for-paired-process-reads)을 계산할 때 같은 연결과 예산에서 두 회차 연속으로 비교에 예산의 절반을 넘게 썼는지 확인한다. 두 비교 모두 예산 안에 끝났으면 더 짧은 비용을 남겨 두고 기한 전에 읽기 쌍을 마칠 수 있는 후보 수로 줄인다. 한 쌍도 들어가지 않는 예상치나 비교만으로 예산을 소진한 회차는 일반 순환을 한 명으로 제한하는 근거로 쓰지 않는다. [보고서](COMMAND_REFERENCE.md#budget-for-paired-process-reads)에서 기본 상한과 적용한 상한을 대조할 수 있다. [지연·주기적 중단 검증](VALIDATION.md#paired-process-reads-on-2026-12-28)은 고정 비용의 모의 시험이며 실제 호스트에서의 관측 기한은 아직 확인하지 않았다.

**완료 조건:** 고정 257·1,025 후보에서 모든 후보가 순환 선택됨, 생성·종료·PID 재사용 중 stale lifetime 결합 없음, 실패가 반복되는 앞쪽 후보가 정상 후보를 막지 않음, 취소와 예산 부족에도 정확한 미검증 분모 유지.

### F02. 주소 계약의 구현과 범위 문서가 어긋난다 — P1

현재 `KmonHuntIndex::Observe`는 `context.AddressSpace.UserRange/KernelRange`로 admission을 검사한다. 반면 `KMON_DETECTION_COVERAGE.md`의 “현재 사건 주소 모델” 문장은 user/kernel 범위를 LA48 상수로 설명한다. `ARCHITECTURE.md`는 선택된 경로의 descriptor 이관과 남은 전역 검증을 더 정확히 구분한다. [R16] [R17] [R03]

이것은 **모든 LA57 지원이 완료됐다는 증거도, hunting 전체가 아직 LA48 고정이라는 증거도 아니다.** 실제 지원 상태를 기능 × reader × decoder × source × 주소 폭으로 분해해 자동 생성해야 한다. 문서는 그 산출물을 링크하고, legacy 가정과 실제 runtime descriptor를 분리한다.

독립 테스트에서 원본 blob과 일치하는 `AddressSpaceDescriptor.h`의 경계 검사 41개는 통과했다. 이 결과는 헤더의 산술·admission 계약만 검증하며 실제 Windows LA57의 mapping, 심벌, driver, 세션 공간 지원을 입증하지 않는다. [R07]

### F03. 읽기 결과의 구조화가 끝까지 유지되지 않는다 — P0

`ObservationSource.h`는 실패·부분 읽기·미캡처·충돌·정책 거부를 구분한다. 그러나 parser 호환 함수는 다시 `bool + vector<byte>`로 변환한다. 이 안전한 all-or-none parser 계약 자체는 유지해야 한다. 문제는 **그 변환 전에 원본 read receipt를 별도로 보존하지 않는 호출 경로**다. [R08]

`NativeObservationSource`는 장치 epoch와 주소 descriptor를 확인하지만 원래 native status를 얻지 못한다. 새 `ProcessObservationSource`는 소유한 복제 핸들과 Win32 오류를 보존하지만, 현재 통합은 사용자 이미지 읽기의 handle branch에 한정된다. native fallback까지 하나의 원본 관측 이력으로 게시하지는 않는다. `HiddenProcessScanner`의 선택된 reader는 아직 `Device.ReadMemory`를 직접 호출한다. [R09] [R12] [R10] [R03]

**수정 설계:** parser에 전달되는 byte view와 증거용 `ReadReceipt`를 분리한다. 성공·실패·fallback을 모두 같은 Operation ID 아래 기록하되, 서로 다른 소스의 바이트를 하나의 원자적 읽기로 합치지 않는다. `ReadExact`가 false여도 “어느 source에서 어느 범위가 왜 거절됐는가”는 남아야 한다. NTSTATUS·Win32·HRESULT는 각각 domain과 raw code를 보존한다.

2026-12-28 개발 브랜치에서는 [프로세스 필드 읽기와 PID 조회](ARCHITECTURE.md#process-field-read-receipts)를 검사 회차별로 기록한다. 값이 완전해도 전송 길이나 상태가 모순되거나 기한을 넘기면 판정에 쓰지 않는다. 명시적으로 저장한 로컬 JSON에만 요청 범위와 구간을 남긴다. 원래 상태를 모르는 응답은 성공 코드로 바꾸지 않는다. [모의 검증](VALIDATION.md#process-field-receipts-on-2026-12-28)의 범위는 이 읽기 경로까지다. 핸들·CID 목록 수집, 실제 장치에서의 비용과 다른 수집기의 전환은 남아 있다.

2026-12-28 개발 브랜치에서 [프로세스 목록 조회](ARCHITECTURE.md#process-inventory-calls)도 같은 작업 ID에 연결했다. 시스템 정보 조회는 버퍼 크기 관련 실패만 재시도하며 각 NTSTATUS와 요청 크기, 반환 길이를 보존한다. Toolhelp 열거의 마지막 Win32 오류와 핸들 종료 결과는 별도로 남긴다. 취소·기한 초과·연결 변경 뒤에는 해당 목록을 반영하지 않는다. 핸들 소유자와 CID는 수집 함수의 반환값과 완전성, 관측·반영 건수까지 기록한다. [검증](VALIDATION.md#process-inventory-calls-on-2026-12-28)은 모의 API를 사용했다. 두 수집 함수 내부의 개별 읽기와 실제 장치 부하는 별도 과제다.

2026-12-28 개발 브랜치에서 프로세스 교차 비교에 사용하는 [핸들 소유자·CID 메모리 읽기](ARCHITECTURE.md#memory-reads-inside-process-inventories)도 회차의 작업 ID로 연결했다. 두 수집기가 호출 131,071회와 요청량 16MiB를 공유한다. 실패와 부분 읽기에도 요청량 전부를 부과한다. 한도를 넘기거나 연결이 바뀌면 해당 목록을 반영하지 않는다. 필드 읽기와 PID 조회의 기록 공간은 별도로 유지한다. [모의 검증](VALIDATION.md#supplementary-memory-reads-on-2026-12-28)은 두 한도와 실패 처리를 다뤘다. 다른 명령의 읽기 전환과 전체 수집기의 시간·대기열 예산, 실제 장치 시험은 남아 있다.

2026-12-28 개발 브랜치에서 프로세스 교차 비교의 [검사 한도](ARCHITECTURE.md#process-scan-limits)를 탐색과 후보 확인에 함께 적용했다. KMON은 검사 예정 시각부터 대기와 준비를 포함해 10초를 계산한다. 두 시스템 정보 버퍼의 파싱에는 합계 1초, 읽기·조회에는 262,144회와 요청량 256MiB를 배정했다. 기한을 넘긴 호출이 반환돼도 결과를 뒤늦게 목록에 반영하지 않는다. 핸들 스냅숏은 크기 관련 오류만 재시도하며 매번 상태와 반환 길이를 기록한다. [검증 범위](VALIDATION.md#process-scan-limits-on-2026-12-28)는 모의 호출과 합성 시계다. 다른 수집기 전환, 장치 내부 비용과 실제 부하 검증은 남아 있다.

2026-12-28 개발 브랜치에서 [PID 조회 응답](ARCHITECTURE.md#process-lookup-replies)의 장치 호출과 구조 검증을 분리했다. 프로세스 교차 비교에서는 연결 세대와 버전 협상을 확인하고 호출 전에 응답 공간 40바이트를 검사 예산에 반영한다. 호출에 실패하면 반환 길이와 원래 Win32 오류만 기록하고 응답을 해석하지 않는다. 호출이 성공해도 크기, PID, 예약 필드나 주소 형식이 맞지 않으면 기존 출력값을 보존한다. [응답 검증](VALIDATION.md#process-lookup-replies-on-2026-12-28)은 장치가 보고한 루트의 실제 매핑이나 객체 수명을 증명하지 않는다. 장치 내부의 읽기와 주소 변환 단계 기록은 남아 있다.

### F04. 이미지 재검증은 구현됐지만 라이브 판정과 아직 별개다 — P0

현재 recipe는 정확한 참조 PE, 정규화, 순서가 있는 읽기를 보존하고 원정책 replay와 `/current` 재분석을 구분한다. 이는 중요한 진전이다. 다만 공개 경로는 dump source의 AMD64 direct-mapping 단일 범위 1..4,096바이트이며, native monitor sweep의 자동 publication과 secondary-view recipe는 남은 작업이다. [R13] [R14] [R03]

**수정 설계:** 이미지 변경 판정이 나온 바로 그 읽기 sequence를 수집한다. 판정 뒤 새로 읽은 바이트로 recipe를 재구성하지 않는다. image sweep, reference qualification, normalization, compare 및 재확인의 원래 읽기를 recorder decorator로 기록하고, sweep의 각 결과를 동일 policy version으로 재생한다. 변경 바이트뿐 아니라 일치 판정을 지지한 범위와 제외 구간도 보존한다.

**완료 조건:** 라이브에서 탐지한 변경이 원본 프로세스 종료와 원래 디스크 파일 교체 뒤에도 재현됨. 원본 reference가 빠지면 정상이나 과거 verdict로 대체하지 않고 unmet requirement를 반환함.

### F05. 사실 그래프는 단일 증거 파일 범위다 — P1

`EvidenceGraph`는 단일 `.kncase`에서 process/address-space, memory range, static address reference를 생성한다. node/edge ID와 원본 span 관계가 있으며, 정적 분기를 실행으로 과장하지 않는다. 그러나 여러 번들의 process–driver–device–thread–memory 관계를 join하는 조사 그래프는 아니다. [R15] [R18]

다음 단계는 임의의 동일 주소 연결이 아니라, **대상·수명·시각·source·layout 조건을 충족할 때만 생성하는 관계**다. 우선 같은 boot·같은 process generation·같은 mapping observation epoch의 관측부터 연결하고, cross-source/cross-VM은 별도 인증과 대응표가 있을 때만 허용한다.

### F06. Capability 출력은 코드 목록이지 현장 가용성 판정이 아니다 — P1

현재 출력은 `target_probed=false`, `availability=not_probed`, `inventory_complete=false`를 명시한다. 이 정직한 계약은 유지해야 한다. 여기에 runtime probe와 증거가 없는 상태를 곧바로 `supported=true`로 바꾸면 안 된다. [R06]

새 지원 행렬은 컴파일됨, source 열림, 레이아웃 확인됨, 샘플 읽힘, 의미 검증됨, 해당 환경에서 회귀 통과를 각각 다른 상태로 다룬다. 드라이버 로드 성공 하나가 전체 커널 분석 가용성을 대표하지 않게 한다.

### F07. 시간 정렬과 fresh scope를 대상별로 확장할 필요가 있다 — 검증 과제

`KmonHuntIndex`는 도착 시각과 원본 관측 시각을 나누고 늦은 receipt를 보존한다. 다만 current view의 전역 `LastMs`보다 오래된 관측은 `historical_only`로 내려간다. 현재는 보수적인 정책이지만 서로 다른 소스·대상의 지연이 섞일 때, 다른 대상의 더 최신 관측 때문에 아직 유효한 독립 대상이 current view에서 제외될 수 있다. [R17]

이는 현재 영속 증거가 모두 손실된다는 판정은 아니다. **전역 순서 정책을 다중 source로 확장할 때의 조건부 위험**이다. 시계 도메인별 watermark와 entity/version별 마지막 상태를 분리하고, 동일 entity의 rollback만 막는 테스트를 추가한다. 다른 source tick을 숫자만으로 비교하지 않는다.

### F08. 안전성과 관측 의미가 해결된 부분을 되돌리지 않는다

기본 write-off, MCP operation ID와 late outcome, 저장 RIP·APC·PSS를 X0/X1로 표시하는 변경은 유지해야 한다. 반면 raw `!kmon iotrace`의 publication-before-entry와 unload 수명 문제, 네트워크 전송 보호, fully offline AI의 egress 통제는 아직 별도 문제다. **쓰기 기본값이 고쳐졌다는 이유로 raw interposition이나 원격 서비스 전체가 안전해진 것은 아니다.** [R03] [R19] [R05]

<a id="s04"></a>
## 4. 전체 커널 분석 범위: 22개 영역

“모든 것을 분석”하는 목표를 다음의 확장 가능한 범위로 구체화한다. 아래 신규 목표는 **현재 모두 구현되어 있다는 뜻이 아니다.** 현재 자산은 확인한 command/capability·architecture·coverage의 계열을 재사용하며, P1/P2는 제안 우선순위다. [R03] [R06] [R16]

| ID | 분석 영역 | 재사용할 기반 | 새로 답해야 할 질문·구현 범위 | 주 관측 경로 / 우선순위 |
|---|---|---|---|---|
| D01 | CPU·레지스터·인터럽트 | CR/MSR/IDT·CPU별 검사 | CPU별 문맥과 실행 epoch, ISR/DPC 지연, 실제 지원 레지스터 | native + 정지 KD + 선택적 trace / P1 |
| D02 | 스케줄러·스레드 | thread/CID/APC 관측 | ready·running·waiting 전이, CPU starvation, priority 관계 | ETW + typed snapshot / P1 |
| D03 | 잠금·대기·교착 | 타입·스레드 읽기 | 소유·대기 간선, lock 종류별 의미, 시간상 동시 cycle | 정지 KD 또는 이벤트+스냅샷 / P1 |
| D04 | 가상 메모리 | VAD/PTE/주소 변환 | root epoch, protection 전이, alias, hidden allocation, pagefile 공백 | native/dump typed source / P0 |
| D05 | 물리 메모리·PFN | physical runs/PFN/orphan page | PFN 소유 관계, 재사용·큰 페이지·split·해제 추적 | RAM 한정 read + qualified translation / P1 |
| D06 | Pool·할당 수명 | pool PE·잔재·tag 검사 | allocation provenance, live/free 구분, 손상과 은닉의 대안 해석 | pool schema + 소유 fixture / P1 |
| D07 | Object Manager·핸들 | object·handle·device backref | 객체 종류·수명·참조 관계, 이름 없는 객체와 namespace | typed object graph / P1 |
| D08 | 프로세스·job·silo | hiddenproc·process layout | process generation, namespace 격리, job/silo별 열거 범위 | qualified multi-view / P0→P1 |
| D09 | 드라이버·로더·코드 | module integrity·driver object | load generation, entry/section/dispatch와 코드 provenance | live recipe + image/object graph / P0 |
| D10 | PnP·전원·WDF | device stack·driver 기반 | 장치 관계·상태 전이, remove/power 정체, framework callback 소유 | PnP/Power ETW + build schema / P2 |
| D11 | IRP·Fast I/O·완료 | pending IRP·minifilter | request lifetime, 전송·대기·취소·완료, 장치별 지연 | 이벤트 provider + bounded snapshot / P1 |
| D12 | 파일시스템·필터·캐시 | minifilter·backing·CloudFiles | 파일 identity와 rename/delete/section/cache 관계, 필터 영향 | file/section graph + 승인 수집 / P1 |
| D13 | Registry·hive | hive callback·잔재 | key/value 정책 변화, callback·서비스·driver 연계 | CM 이벤트 + hive typed state / P1 |
| D14 | 네트워크·WFP·NDIS | WFP filter/callout·정책 검사 | flow/endpoint/프로세스·드라이버 연결, 차단 정책 효과 | 공개 WFP/ETW + 선택적 구조 읽기 / P1 |
| D15 | IPC·공유 메모리 | ALPC/WNF·handle·PFN 관계 | endpoint·section·view·요청 관계, 실제 송수신과 단순 공유 구분 | typed graph + 승인 이벤트 / P1 |
| D16 | 예약 실행 | callback/DPC/timer/work item/NMI | pending/registered/executed 구분, callback 제거·정상 unload 설명 | build별 root + execution references / P1 |
| D17 | win32k·입력·그래픽스 | inputstack·graphics pointer | 올바른 session, adapter/context별 callback·present 경로 | session-qualified reader + ETW / P2 |
| D18 | CI·VBS·token·보안 상태 | CI/VBS/token·BYOVD | 정책 버전과 실제 변화, 프로세스 보호·권한의 정당한 수명 | policy events + exact identity / P1 |
| D19 | Hyper-V·VTL·partition | posture·덤프·capability 기반 | 관측 가능한 VTL/partition, VTL0와 다른 신뢰 영역 | 권한 있는 별도 backend / P2 |
| D20 | DMA·장치·펌웨어 | DMA posture·firmware handler | IOMMU 정책·장치 상태와 침해 흔적, firmware 자체의 별도 분석 | read-safe platform metadata + lab adapter / P2 |
| D21 | 크래시·WHEA·자원 장애 | dump·DbgEng·심벌 | crash/hang/누수·메모리압력·디스크 지연 원인과 대안 가설 | KD dump + ETL/TraceProcessor / P1 |
| D22 | 커널에 연결된 사용자 runtime | image/VAD/PTE/TLS/KCT/PSS·manifest | JIT·thread pool·WOW64·게임 객체 수명, 커널↔사용자 관계 | typed runtime adapters + optional trace / P1 |

각 영역의 완성도는 **발견 → 타입/정체성 확인 → 현재 상태 → 수명/시간 변화 → 관계 → 원인 후보 → 재검증**으로 나눈다. 조회 명령만 있으면 “발견·현재 상태” 단계이고, 함수 포인터를 찾았다고 “실행·원인”까지 지원하는 것은 아니다.

범위는 Windows x64를 중심으로 유지한다. x64 커널 아래 WOW64 대상의 포인터 저장 폭은 별도로 다룬다. ARM64/ARM64EC 전체 지원은 향후 backend·decoder·schema의 명시적 확장으로 두고, 현재 x64 코드의 단순 주소 폭 옵션으로 선언하지 않는다.

<a id="s05"></a>
## 5. 위협 모델과 관측 신뢰 경계

### 5.1. 분석 대상과 관측자를 같은 신뢰 수준으로 보지 않는다

| 환경 | 기본 관측 | 그 관측만으로 보증할 수 없는 것 | 설계 대응 |
|---|---|---|---|
| 일반 사용자 코드·인젝션 | kernel/native + 사용자 API + image reference | 모든 짧은 실행을 보았다는 보증 | 이벤트와 시분할 관측, 손실·재방문 시각 표시 |
| 커널 권한 공격자 | 여러 kernel 구조·PTE·이미지·이벤트 | 센서와 모든 view가 함께 조작되지 않았다는 보증 | 종속 그룹 기록, 외부 snapshot/trace와 비교 |
| 하이퍼바이저·다른 VTL | guest가 허용받은 상태 | 실제 fetch와 guest read가 같다는 보증, VTL1 내용 | 권한 있는 별도 신뢰 영역 provider |
| DMA·펌웨어 | OS에 보이는 매핑·정책·후속 변화 | 모든 DMA 접근의 발신자나 SMM/SPI 내용 | 플랫폼 전용 수집과 독립 검증, unsupported 명시 |
| 수집기·분석기 자체 손상 | 저장 hash·로그 | 원본 관측의 진실성 | 보호된 관리면·외부 receipt·독립 재수집 |

Microsoft의 VSM 문서는 VTL에 따른 메모리·권한 분리를 설명한다. 따라서 VTL0의 커널 읽기 기능이 있다고 VTL1이나 더 높은 신뢰 영역을 읽을 수 있다고 가정하지 않는다. [E10]

### 5.2. 독립성·무결성·진실성은 다르다

동일 kernel data structure를 API와 직접 read로 두 번 확인한 것은 서로 다른 관측 경로지만 완전히 독립된 ground truth는 아니다. SHA-256이 일치하면 보존한 바이트의 동일성을 확인할 수 있지만, 악성 수집기가 처음부터 거짓 바이트를 제공하지 않았다는 증거가 되지는 않는다.

외부 VMI도 무조건 신뢰하는 oracle이 아니다. hypervisor·host·acquisition plugin의 정체성, VM snapshot과 VTL 범위, 암호화 메모리의 가시성, 시간 및 code-version 대응을 함께 기록해야 한다. 분석의 한계는 결과의 부록이 아니라 각 claim의 입력 조건이다.

### 5.3. 운영 목표를 두 개로 나눈다

**조사 워크벤치**는 높은 권한, 다양한 backend, 원본 증거, 선택적 실험을 제공한다. **상시 보안 센서**는 최소 권한·안정된 지원 계약·낮은 관측 지연·제한된 부작용을 우선한다. 하나의 바이너리 또는 UI가 두 역할을 제공하더라도, 커널 권한과 동작 모드는 분리해야 한다.

게임 보안에서는 이상 관측을 바로 제재 사유로 사용하지 않는다. 의심·검증된 변조·실행·행위·운영 정책 위반의 수준을 분리하고, 허용된 정상 도구와 오류·호환성 문제를 반증할 경로를 둔다.

<a id="s06"></a>
## 6. 목표 아키텍처와 네 가지 완결 조사 경로

### 6.1. 기존 구현을 유지하며 경계를 정리한다

다음은 **목표 구조**다. 상자 하나가 현재 파일 하나에 대응하거나 전부 새로 필요한 것은 아니다. `ObservationSource`, `ObservationModel`, `ExecutableImageVerifier`, `EvidenceBundle`, `EvidenceGraph`는 이 구조로 점진적으로 옮길 기존 자산이다. [R03] [R05]

```text
Console / typed MCP / authenticated remote / offline CLI
                          |
                Investigation Orchestrator
             capability + policy + operation ledger
                          |
        +-----------------+------------------+
        |                 |                  |
  Native readers     Dump / KD source    ETL / trace / VMI
        +-----------------+------------------+
                          |
               Qualified Observation Broker
           source / identity / budget / sparse receipt
                          |
       +------------------+----------------------+
       |                  |                      |
  Schema broker      Image verifier        Event normalizers
       |                  |                      |
       +---------- Typed facts + raw read sets ---+
                          |
         Durable journal + content-addressed evidence
                          |
           Temporal entity graph + claim policies
                          |
         Explain / refute / next observation / replay
```

커널 드라이버는 WDM 기반의 작고 검증 가능한 privileged primitive와 필요한 문서화된 수집 계약에 집중한다. PE/PDB/JSON/규칙 해석, 관계 분석, AI는 사용자 모드의 격리 가능한 작업자에서 수행한다. 디버거 명령 문자열을 공통 사실 모델 대신 사용하는 것은 임시 호환 경로로 제한한다.

### 6.2. 기능별 완료 대신 조사 경로별 완료를 만든다

**VS1 — 정상 이미지 내부 변경 조사.** 라이브 이미지의 정확한 정체성 확인 → 비교 및 안정성 재확인 → 원래 읽기·정규화·참조 PE 보존 → 참조한 callback/IAT/vptr 연결 → 프로세스 종료 뒤 replay → 허용된 hotpatch 여부와 남은 미확인 요소 설명.

**VS2 — 소유 이미지 없는 커널 실행 영역 조사.** 페이지 발견 → 효과적인 권한·root·소속 범위 검증 → 여러 관측 source의 차이 확인 → callback/driver/device/thread 참조 연결 → 관련 유저 코드와 관계 후보 → 필요한 경우 독립적인 실행 관측 → 같은 증거로 오프라인 보고.

**VS3 — 스레드 정체와 I/O 원인 분석.** 스레드 대기 → 관련 객체·IRP·장치 스택 → 시간상 유효한 pending/dispatch/completion 관측 → owner/wait graph → 병목 또는 교착 가설 → 반증 가능한 설명과 원본 ETL/덤프 근거.

**VS4 — 짧게 나타난 사용자 코드 조사.** 지원되는 event trigger → 먼저 바이트와 mapping identity 보존 → image/private/mapped/JIT 분류 → callback·스레드풀·실행 문맥과 관계 → 손실 구간을 포함한 사건 이력. 이벤트가 없더라도 공정한 주기 검사에서 발견한 영역을 같은 흐름으로 보낸다.

각 VS는 성공 사례와 정상 대조군뿐 아니라 **원본 소멸, identity 변화, 심벌 부재, 큐 초과, 부분 읽기, 종료 중단**에서 올바르게 불완전한 결과를 반환해야 완료다.

### 6.3. 공유 코어와 수집기별 책임

공유 코어가 주소·정체성·읽기·타입·범위·증거·정책을 소유하고, scanner는 domain enumeration과 명시된 불변식만 소유하도록 한다. `!hunt`, `!kmon`, offline 명령이 각각 유사한 PE/identity/coverage 판단을 따로 구현하지 않게 한다.

한 번에 거대한 파일 재배치를 수행하지 않는다. 기존 함수에 recorder와 typed adapter를 붙이고 대조 테스트를 통과한 뒤, 중복 로직을 제거한다. 파일 분리는 기존 결과를 유지하는 회귀 계약이 확보된 기능 단위로 진행한다.

<a id="s07"></a>
## 7. 대상·객체·주소 공간·시간의 공통 정체성

### 7.1. 키와 제약을 분리한다

현재 process key와 optional assertion의 비추이성 처리는 좋은 출발점이다. 향후 여러 source와 VM을 연결할 때 다음 구분을 추가한다. 아래 명칭은 신규 계약 제안이다. [R03] [R17]

| 정체성 | 필수 목적 | 동일성으로 오인하면 안 되는 값 |
|---|---|---|
| `TargetIdentity` | host/VM/boot 또는 정확한 offline snapshot을 식별 | 수집 PC의 PID, 파일 경로, IP |
| `SourceConnectionIdentity` | reader 인스턴스와 연결 교체를 검출 | 대상 boot identity 또는 수집 신뢰 수준 |
| `AddressSpaceIdentity` | 대상·VTL·프로세스·root·관측 epoch | CR3 물리 주소 하나, PID 하나 |
| `ProcessIdentity` | 대상 boot 안의 PID와 생성 세대 | 재사용 가능한 PID, 이미지 이름 |
| `ThreadIdentity` | process generation + TID + 생성 세대 | TID 또는 thread-start 주소 |
| `ObjectObservationIdentity` | 타입·주소·관측 구간·확인한 수명 제약 | pool 주소 또는 object 이름 |
| `MappingIdentity` | AS identity + VA 구간 + 관측한 mapping generation | 같은 VA, 같은 PFN |
| `CodeVersionIdentity` | 유효 범위의 code hash와 매핑·시각 | signer, module basename, 섹션 이름 |
| `LayoutIdentity` | PE/PDB/provider/package 버전과 hash | Windows major version만 일치 |
| `EvidenceIdentity` | 원본 입력과 해석 정책을 식별 | “최근 결과”, 파일 수정 시각만 |

현재 descriptor는 주소의 모양을 다루며 실제 mapping validity를 입증하지 않는다. 호스트 가상 주소 폭, 대상 코드 아키텍처, 구조체의 포인터 저장 폭, physical address width도 서로 다른 값이다. 예를 들어 WOW64의 32비트 callback 슬롯을 x64 시스템 주소 모델로 읽되 슬롯을 8바이트라고 가정해서는 안 된다. [R07] [R03]

### 7.2. cross-source join은 명시적 증거가 필요하다

단순히 `BootId` 문자열이 같거나 PID·생성 시각이 같다고 서로 다른 source를 합치지 않는다. 외부 provider가 주장하는 boot ID는 별도의 issuer namespace 안에 둔다. 같은 대상이라는 대응은 승인된 collector session, VM identity, snapshot manifest 또는 수집 시점에 확보한 대응 receipt로 설정한다.

관계 생성은 세 단계로 한다.

1. **동일성 후보:** 주소·이름·내용 등 검색용 유사성. 사실 간선이 아니다.
2. **한정된 동일성:** 동일 대상·세대·구간에서 일치한 제약. 이 범위에 한해서만 join한다.
3. **수명 기반 동일성:** 실제 object reference, provider 발급 request generation, 정지 epoch 등으로 더 강하게 한정된 관계.

동일성 증거가 약해지면 연결을 삭제하거나 과거 사실을 덮어쓰지 않고, 새 관계의 상태를 보류하고 원래 관측은 유지한다.

### 7.3. 시계 도메인과 시간 구간

모든 사건은 `event_time`, `capture_begin/end`, `arrival_time`, `publication_time`을 구분한다. 각 값에는 clock domain, 변환 근거와 오차 범위를 붙인다. 같은 PC의 QPC·FILETIME과 외부 VM의 TSC를 단순 정수로 정렬해서 인과 관계를 만들지 않는다.

관측 순서가 확정되지 않으면 부분 순서를 유지한다. “A 다음에 B를 저장했다”는 “A가 B를 발생시켰다”가 아니다. ETW sequence 손실, CPU별 buffer ordering, source 재시작, boot 변경은 관계 유효 구간을 끊는다.

2026-11-29 개발 구현에서 KMON은 원본 `.kncase`의 최종 이름을 정한 호출 전후의 QPC를 기록한다. 오프라인 조회는 원본 바이트, 볼륨·파일 식별자와 로컬 보호 영수증을 확인하고, 같은 게시 프로세스와 부팅에서 구간이 분리된 파일의 게시 순서를 반환한다. 다른 시계 도메인 간 게시 순서와 대상 사건의 인과관계에는 별도 근거가 필요하다. [게시 시각 조회](TIMELINE_COMMAND_USAGE.ko.md#원본-증거-파일이-게시된-순서-확인)

같은 날 추가한 KMON 도착 영수증은 hunt 인덱스가 받은 tick을 읽기 전후의 QPC, 인덱스 세대와 도착 순번을 원본 바이트에 연결한다. 오프라인 조회는 한 세대 안의 수신 순서와 측정 구간의 선후를 각각 산출한다. 인덱스 초기화로 세대가 바뀌면 순번 비교를 중단한다. 영수증이 없는 기존 원본에서도 호출자가 제공한 tick과 인덱스가 추정한 tick을 구별한다. [도착 시각 조회](TIMELINE_COMMAND_USAGE.ko.md#관측이-kmon-인덱스에-도착한-순서-확인)

KMON 실행 참조의 `event_filetime`은 검증 워커의 관측 시각이다. `/event-times`는 원본에 연결한 별도 영수증에서 참조가 처음 관측된 시각의 출처를 읽는다. 네이티브 ETW 헤더, 스캔 시작, 큐 등록, 호출자 제공 값을 구별한다. 헤더가 이미 도착한 뒤 측정한 큐 QPC의 상한으로 한 이벤트가 다른 참조의 검증보다 앞섰는지 판정할 수 있다. 두 이벤트 자체의 물리적 선후, 외부 VM과의 시각 변환, UTC 오차에는 추가 근거가 필요하다. [참조 관측 시각과 검증 시각 확인](TIMELINE_COMMAND_USAGE.ko.md#참조-관측-시각과-검증-시각-확인)

ETW 수신 기록에서 나온 여러 실행 참조는 링이 순번을 부여할 때 발행한 식별자로 연결한다. 같은 수집 프로세스·부팅·링 식별자·구독 세대 안에서만 수신 순번을 비교한다. 같은 키를 가진 원본들의 헤더가 다르면 선택한 입력 전체에서 그 키를 충돌로 표시한다. 수신 순번 사이의 간격과 실제 원천 이벤트 손실은 각각의 근거로 판정한다. [같은 ETW 수신 기록에서 나온 참조 찾기](TIMELINE_COMMAND_USAGE.ko.md#같은-etw-수신-기록에서-나온-참조-찾기)

### 7.4. ABA와 스냅샷의 한계

전후 포인터가 같다는 검사는 유용하지만, 그 사이에 해제·재할당되어 같은 값이 된 상황을 모두 배제하지 않는다. 두 번의 일치 read를 object reference나 원자적 snapshot으로 표시하지 않는다.

동일한 주소에서 다른 generation의 바이트가 관측되면 과거 간선은 그 당시 구간에 남긴다. 현재 간선을 새 세대에 복사하지 않는다. 멀티페이지 구조가 일관되게 읽혔는지와 객체 수명이 보장됐는지는 별도 필드로 둔다.

네이티브 이미지 비교의 `--between`은 두 번의 읽기 사이에 수집한 원본 한 건을 추가로 검증한다. 세 기록의 수집 제어자 서명, 대상·부팅, 프로세스 생성 세대, 주소 구간과 QPC 도메인이 일치해야 한다. 중간의 `VirtualQueryEx`가 반환한 영역과 비교 구간이 겹치면 그 바이트 범위와 원본 쿼리 위치를 보존한다. `MEM_FREE`는 겹친 부분에서 예약이 한 번 이상 끊겼다는 근거다. `MEM_RESERVE`는 해당 부분이 커밋되지 않았던 시점을 보여 준다. 같은 이미지 상태만 관측한 경우에는 그 사이의 해제·재할당 가능성이 남는다. [중간 매핑 관측 사용법](TRACE_IMPORT.md#check-an-intervening-mapping-observation)

KMON 실행 영역 카탈로그는 같은 프로세스의 시작 주소와 길이가 일치하는 관측을 비교한다. 중간 관측에 PFN, 할당 기준 주소 또는 backing object가 빠져도 그 세대에서 마지막으로 확인한 값과 출처를 보존한다. 이후 다른 값이 관측되면 새 세대를 열고 이전 값과 관측 시각을 기록한다. 중간 관측 자체에는 해당 필드가 미확인으로 남는다. PFN이 바뀌었다는 사실만으로 할당 해제 시점이나 원인을 확정할 수는 없다. [실행 영역 세대 판정](ARCHITECTURE.md#executable-region-mapping-generations)

현재 구현은 KMON을 시작할 때마다 카탈로그 식별자를 발급한다. 검증기가 전체 4 KiB 페이지를 참조와 대조한 경우, 당시의 카탈로그 표본과 원본 파일 해시를 별도 영수증에 묶어 보존한다. 오프라인 조회에서 서로 다른 실행의 세대 1을 구별할 수 있다. 영수증이 없는 과거 자료, 수집기 사이의 매핑 수명, 관측 사이에 일어난 할당 해제와 재사용은 미확인으로 남는다. [실행 페이지의 관측 세대 비교](TIMELINE_COMMAND_USAGE.ko.md#실행-페이지의-관측-세대-비교)

같은 카탈로그 세대에서도 두 번의 읽기가 서로 다른 바이트를 반환할 수 있다. `/page-content`는 같은 프로세스와 가상 주소 범위로 검증된 두 원본의 전체 페이지를 비교하고, 차이가 연속되는 각 구간과 양쪽 원본의 읽기 위치를 반환한다. 세대가 달라도 두 원본의 바이트는 같을 수 있다. 관측 사이의 코드 버전, 쓰기 시각과 실행 여부를 확정하려면 별도 증거가 필요하다. [기록된 페이지의 바이트 차이 확인](TIMELINE_COMMAND_USAGE.ko.md#기록된-페이지의-바이트-차이-확인)

실행 페이지를 검증하면서 사용자 프로세스에 수행한 `VirtualQueryEx`의 반환 영역과 상태, 호출 전후 시각을 원본과 매핑 영수증에 연결한다. 원본 참조에 할당 기준 주소가 있고 이후 조회가 `MEM_FREE`를 반환해도 두 관측을 각각 보존한다. 이 조회에서 비어 있던 페이지와 조회 시각의 범위를 확인할 수 있다. 같은 주소가 언제 해제되고 다시 할당됐는지 알려면 추가 수명 증거가 필요하다. [관측된 할당 기준 주소 비교](TIMELINE_COMMAND_USAGE.ko.md#관측된-할당-기준-주소-비교)

검증기는 먼저 읽은 페이지의 세대를 보존한 다음, 같은 프로세스 핸들에서 확인한 `MEM_FREE` 또는 `MEM_RESERVE` 구간과 겹치는 실행 영역의 세대를 닫는다. 원본 참조에 기준 주소가 없으면 읽기의 기준 주소는 미확인으로 남는다. 이후 `MEM_COMMIT` 조회는 자체 호출 구간과 기준 주소를 남긴다. 앞선 참조나 조회와 기준 주소가 달라졌으면 해당 페이지의 세대를 닫고, 이후 읽기부터 새 세대를 부여할 수 있다. 늦게 전달된 조회보다 나중에 시작한 세대는 유지한다. 프로세스 이력이 남아 있는 동안에는 카탈로그에서 종료된 레코드가 밀려나도 해당 페이지의 종료 시각을 보존한다. [카탈로그의 시간·범위 처리](ARCHITECTURE.md#executable-region-mapping-generations)

오프라인 비교는 같은 세대의 원본 참조에 기록된 기준 주소와 두 읽기 사이에 완전히 들어오는 조회의 값을 대조한다. 앞선 읽기의 검증이 끝난 뒤 조회가 시작되고, 조회가 끝난 뒤 다음 읽기의 수집이 시작돼야 한다. 선택적 할당 영수증이 없어도 보호된 원본 참조의 충돌은 확인할 수 있다. 이미 발행한 원본에는 수집 당시의 세대 번호가 남는다.

KMON 오프라인 비교는 같은 프로세스의 같은 4 KiB 페이지를 읽은 두 원본 사이에서 검증된 할당 조회를 찾는다. 앞 수집이 끝난 뒤 조회를 시작하고 뒤 수집을 시작하기 전에 조회를 마쳤으며 반환 영역이 페이지 전체를 덮으면, `mapping_history`에 원본 ID와 영수증 해시, 조회 구간, 상태, 겹친 주소 범위를 남긴다. 과거 원본의 세대 번호가 같아도 `MEM_FREE` 관측으로 예약의 중단을 확인할 수 있다. 중간 기록이 없거나 확정할 수 없는 구간의 수명은 미확정으로 둔다. [두 페이지 읽기 사이의 매핑 관측](TIMELINE_COMMAND_USAGE.ko.md#두-페이지-읽기-사이의-매핑-관측-찾기)

<a id="s08"></a>
## 8. 관측 소스와 읽기·변환 증거의 통합

### 8.1. 기존 인터페이스를 버리지 않고 recorder를 붙인다

현재 `IObservationSource`의 4KiB primitive, sparse state, 명시적 residency consent, cancellation 검사, source binding은 유지한다. 여기에 source를 감싸는 `RecordingObservationSource`를 추가하고 모든 성공·실패 요청을 원본 순서로 기록한다. [R08]

`ReadObservationExact/Range`는 parser가 유효한 완전 바이트만 받도록 계속 동작한다. 하지만 반환값이 false일 때도 recorder는 이미 시도한 요청과 실패 이유를 보존한다. **안전한 parser의 all-or-none 의미와 포렌식 증거의 partial 보존을 양립**시키는 방식이다.

### 8.2. 통합해야 할 추가 계약

| 계약 | 입력·출력 | 설계 요점 |
|---|---|---|
| `ReadReceipt` | source/target/AS/operation, range, sparse spans, status, time | 실제 사용한 source를 보존; 실패를 zero bytes로 만들지 않음 |
| `TranslationReceipt` | root identity, walk entries, entry 주소, page size, effective permission, PFN | 중간 page-table read도 증거와 예산에 포함 |
| `FallbackReceipt` | 앞선 실패, 다음 source, 선택 이유, permission | native fallback을 원래 API의 성공처럼 감추지 않음 |
| `ReadSet` | ordered receipts, exact denominator, content versions | 같은 위치의 상충 바이트를 임의로 하나로 합치지 않음 |
| `OperationBudget` | 전체 bytes/I/O/parser time/queue age, cancellation | 개별 read budget을 반복해 전체 한도를 우회하지 못하게 함 |
| `SideEffectReceipt` | residency·세션·probe·일시 정지의 가능성/실제 요청 | read-only와 무부작용을 구분 |

`MmCopyMemory`는 부분 복사와 실패를 반환할 수 있고 가상 읽기가 residency를 바꿀 수 있다. 일반 물리 메모리 읽기와 MMIO/펌웨어 주소 공간도 다르다. 따라서 관측 모드를 단순히 “write IOCTL을 안 보낸다”로 정의하지 않는다. [E11]

### 8.3. 원래 오류와 provenance를 유지한다

`NTSTATUS`, `Win32`, `HRESULT`, parser rejection을 하나의 bool 또는 문자열로 통합하지 않는다. 새 transport DTO에는 `status_domain`, `raw_status`, `requested`, `transferred`, `driver_abi`, `source_epoch`를 둔다. 로그는 ASCII 기반 식별자와 16진 원시 status를 포함해 자동 비교할 수 있게 한다.

기존 ABI 17과의 호환을 고려해 새 필드·IOCTL을 확장할 때 version flag와 구조체 크기를 검증한다. “ABI 숫자가 같음”만으로 의미가 같은지 판정하지 않는다. 현재 default-write-denied flag를 검사하는 접근을 다른 계약 변경에도 적용한다. [R03]

### 8.4. 실제 읽기 집합과 비교 범위를 분리한다

PE 헤더, PDB identity, relocation table, 코드 범위, indirect slot을 읽는 데 사용한 전체 read set과 최종 비교 범위는 다르다. 읽기량·저장량·비교량을 별도로 집계한다. 재확인을 위한 중복 읽기를 비교 완료량에 더하지 않는다.

상위 PTE 하나의 실패는 하위 범위의 출처·권한 해석에 영향을 줄 수 있다. 이 경우 데이터가 읽혔더라도 “주소 번역 미검증” 상태를 유지한다. 반대로 일부 스캔 실패가 별도로 완전히 읽힌 양성 사실까지 지워서는 안 된다.

### 8.5. 단일 API 호출의 중단을 보장하지 않는다

기존 cancellation은 호출 전후에 검사하는 협력적 방식이다. 이후의 budget propagation도 이미 실행 중인 kernel IOCTL을 안전하게 강제 중단한다는 약속으로 확대하지 않는다. 일정 시간 이상 응답하지 않는 작업은 UI·관리면에서 `running_or_unknown`으로 보이고, 격리 가능한 parser·분석 worker는 별도로 종료 가능하게 한다.

source 수명은 RAII 또는 명시적 lease로 관리한다. device close·source 교체·monitor stop이 동시에 발생할 때 recorder, queued read, writer가 어떤 객체를 보유하는지 문서화하고 race 테스트로 검증한다.

<a id="s09"></a>
## 9. 타입·심벌·실행 중 객체 검증

### 9.1. PDB가 맞아도 객체가 맞는 것은 아니다

현재 GUID/age 확인, artifact/provider hash, `.knschema`, CLI parser 격리는 이미 존재한다. 다음 단계는 추출한 필드 배치를 **실제로 읽은 target image와 object observation에 결합하는 것**이다. [R03] [R05]

객체별 schema 계약은 다음을 포함한다.

```text
TypeSchema
  exact image/PDB/provider/package identities
  field path + storage size + bit semantics
  root size + embedded bounds + unsupported paths
  runtime invariants + required anchors
  supported source/build matrix + fixture evidence IDs
```

runtime invariant는 “포인터가 커널 주소처럼 생겼다”보다 강해야 한다. object type 일치, 소유 process/thread generation, reciprocal list 관계, 허용된 state 값, 관련 count와 범위, 동일 관측 구간의 재확인을 사용한다. 서로 다른 OS 빌드에서 같은 필드 이름이 존재하더라도 의미가 같다고 자동 승인하지 않는다.

### 9.2. 객체 계열별 세 단계 결과

`decoded_candidate`는 배치대로 읽은 후보, `qualified_observation`은 필요한 구조 불변식을 통과한 관측, `lifetime_bound`는 해당 방법으로 실제 수명을 한정한 관측이다. PDB 또는 raw hash만으로 마지막 단계로 승격하지 않는다.

일부 필드가 없는 경우 그 필드를 요구하지 않는 검사는 계속 수행한다. 예를 들어 optional cancel/state가 없다고 IRP의 유효한 completion 참조 관측을 통째로 잃지 않도록 한다. 반대로 필수 owner generation이 없으면 그 owner와의 관계는 보류한다.

### 9.3. 모든 신뢰하지 않는 parser의 실행 경계

현재 schema CLI의 restricted child는 유용하지만 모든 live SymbolEngine 소비자가 격리된 것은 아니다. 또 restricted token·low integrity·job object는 filesystem allowlist나 네트워크 차단 그 자체가 아니다. [R03]

최종 구조는 artifact broker가 승인한 파일 핸들이나 content-addressed 사본만 parser에게 제공하도록 한다. parser worker는 네트워크를 사용하지 않고 controller handle·자격 증명·광범위 환경 변수를 상속하지 않는다. child output을 신뢰하지 말고 parent에서 스키마·크기·식별자를 다시 확인한다. worker 실패 시 live reader가 in-process parsing으로 조용히 되돌아가면 안 된다.

### 9.4. 레이아웃 변경 탐지와 테스트 생성

PE/PDB pair마다 주요 타입의 size·field path·bit width를 정규화해 저장하고 이전 승인 버전과 비교한다. 변경이 있는 collector만 `needs_validation`로 내려간다. 소유 fixture는 C++ `offsetof`·`sizeof`와 독립 읽기 oracle을 제공한다.

심벌이 없는 내부 구조를 지원하려면 “추정 layout”을 명시적 후보 provider로 분리한다. 추정 결과는 code candidate 발견에는 사용할 수 있으나, validated callback 채널이나 확정 object membership의 필수 증거로 사용하지 않는다.

<a id="s10"></a>
## 10. 주장별 증명 정책과 일곱 종류의 검사 범위

### 10.1. 기존 image proof를 일반화한다

현재 image recipe proof는 일치·차이에 대해 별도의 필수 조건을 평가한다. 이 접근을 모든 발견으로 확대하되, 처음부터 범용 정리 증명기를 만들 필요는 없다. **버전이 있는 결정적 규칙과 명시적 필수 관측**을 먼저 구현한다. [R03] [R14]

예시 claim은 다음과 같다.

| Claim | 최소 필요 근거 | 이것만으로는 충분하지 않음 |
|---|---|---|
| 관측된 이미지 범위가 참조와 다름 | 정확한 identity·정규화·비교 구간·안정된 차이 | 해시 하나, 파일 이름, 한 번 실패한 read |
| 유효 callback이 해당 코드로 연결됨 | 검증된 slot 의미·원본 slot/read·경로 재확인 | 임의의 포인터 값, module range 포함 여부 |
| 두 process view가 같은 수명에서 불일치 | fresh complete inventories·일치하는 lifecycle 경계 | 다른 시각의 PID 목록 차이 |
| 두 관측이 같은 mapping의 변화임 | target/AS/process/root epoch와 mapping 제약 | 같은 VA/PFN |
| 해당 시점의 CPU 실행 표본 | 인정된 producer·CPU/문맥·시각·code-version 연결 | PSS·저장 RIP·thread start |
| 특정 write가 실제 반영됨 | source가 제공하는 write 관측 계약·전후 상태·대상 identity | 접근 권한, page fault, WriteVM 미관측 |
| 대기 cycle이 교착 원인 후보임 | 동시 유효 wait/owner 간선·lock 의미·해제 가능성 검토 | 과거 스냅샷을 합쳐 만든 순환 |

claim 결과는 `supported`, `contradicted`, `unfulfilled`, `not_applicable`를 가진다. `supported`는 명시한 범위의 주장만 지지한다. 코드 차이가 확인돼도 maliciousness나 writer를 자동 채우지 않는다.

### 10.2. 일곱 ledger를 전체 조사에 적용한다

| Ledger | 핵심 질문 | 집계 규칙 |
|---|---|---|
| Discovery | 후보를 어디서 얼마나 발견했는가? | 열거 집합·제외 대상·hard cap·재개 여부 |
| Address | 어느 주소를 실제로 읽고 비교했는가? | 고유 구간 union, 실패·제외·미방문 분리 |
| Temporal | 어떤 시간 동안 무엇을 관측했는가? | 이벤트 손실 구간, 표본·스캔 재방문 공백, clock domain |
| Semantic | 어떤 타입·정규화·정책 의미가 확인됐는가? | 필수 layout·runtime invariant·exclusion 기록 |
| Persistence | 어떤 원본이 실제로 저장됐는가? | 예약·읽기·저장·검증을 별도 단계로 집계 |
| Replay | 원래 결론을 재현했는가, 새로 분석했는가? | original policy와 current policy 구분 |
| Trust | 원본을 누가 어떤 권한 영역에서 수집했는가? | checksum·인증·외부 trust anchor를 혼동하지 않음 |

바이트 ledger의 완전성은 시간 ledger의 완전성이 아니다. 100MiB를 모두 한 번 읽었더라도 그 뒤의 5분간 발생한 짧은 실행을 관측했다고 볼 수 없다. 반대로 특정 한 페이지에서 정확한 변경을 확인했다면 전체 이미지가 partial이어도 그 구간의 양성 주장은 유지한다.

### 10.3. coverage 계산의 불변식

요청한 고유 주소 집합을 D라 하고 그 안의 비교 성공 C, 실패 F, 제외 S, 미방문 U를 겹치지 않게 정의한다. 동일한 policy 범위에서 다음을 검사한다.

```text
D = C union F union S union U
|D| = |C| + |F| + |S| + |U|
```

여러 read attempt가 같은 바이트를 재확인하면 read traffic은 늘지만 `|C|`는 늘지 않는다. 서로 다른 snapshot·정규화 policy·대상 세대를 합쳐 위 등식을 만들지 않는다. schema와 reader가 같은 분모를 공유해야 한다.

범위 목록이 잘렸는데 카운터가 맞는다고 `complete`를 표시하지 않는다. 빈 범위 또는 관심 없는 대상은 `not_applicable`과 `not_attempted`로 구분한다. 현재의 고유 interval 계산은 유지하고, exact denominator가 없는 legacy artifact는 추가 보증 없이 그대로 해석한다. [R03]

### 10.4. `next_best_observation`의 결정 방식

추가 관측은 위험 점수만으로 고르지 않는다. 현재 가설을 가장 잘 구별하는 정보, source의 독립성, 휘발성, 예상 비용, 권한·부작용을 함께 고려한다. 예를 들어 “참조 파일이 달라서 비교 불가”인 사건에서 더 많은 함수 prologue를 읽는 것보다 정확한 참조 artifact를 확보하는 것이 먼저다.

계획 결과에는 어떤 조건을 해소하려는지, 어떤 대안 가설을 반증하려는지, 허용된 동작 모드와 실패 시 잔여 미확인 항목을 함께 기록한다.

<a id="s11"></a>
## 11. 라이브 이미지 검증과 신뢰 가능한 참조

### 11.1. `LiveVerificationTransaction` 제안

현재 verifier와 recipe를 재사용하는 신규 transaction을 제안한다.

```text
Pin target/source identity and reference artifact
  -> record original qualification reads
  -> record normalized comparison reads
  -> record stability and mapping rechecks
  -> build typed comparison + explicit exclusions
  -> publish immutable read set / reference / recipe
  -> replay with the same policy
  -> expose scoped proof and graph links
```

대상 process handle을 보유하는 동안에도 mapping은 바뀔 수 있다. 따라서 process identity가 일치한다는 이유로 recipe의 여러 읽기를 같은 code version으로 합치지 않는다. 전후 page mapping·code bytes·header identity가 충돌하면 `inconsistent_capture`로 남긴다.

각 slice의 원본을 남긴 뒤 여러 slice를 `SweepManifest`로 묶는다. sweep 전체를 원자적 snapshot이라고 부르지 않으며, slice별 관측 시각과 전체 경과 시간을 표시한다. 대형 PE에서는 CAS reference를 공유해 매 페이지마다 같은 전체 PE를 복제하지 않는다.

### 11.2. 참조의 세 가지 신뢰 수준

| 수준 | 의미 | 가능한 결론 |
|---|---|---|
| R-local | 현재 로컬 파일과 identity가 대응함 | 해당 로컬 참조와의 일치/차이 |
| R-retained | 동일 참조 바이트를 저장하고 hash·policy를 고정함 | 사후 재현 가능한 일치/차이 |
| R-approved | 승인된 배포본·빌드 manifest·서명 정책과 연결됨 | 해당 승인 정책 기준의 변경 여부 |

이미지 로드에 `/reference`를 사용하면 콜백의 로컬 파일 스트림과 참조 파일의 대응을 기록한다. `/retain <비공개 저장소>`를 함께 지정하면 수집기가 같은 참조 핸들에서 읽은 바이트를 SHA-256 이름으로 보관하고 저장소 정책 해시와 사본 검증 시각을 원본 행에 남긴다. `/retained` 재생은 이벤트 영수증, 당시 저장소의 보호 정책, 사본의 길이·SHA-256을 확인한 경우에 참조 바이트를 `R-retained`로 표시한다. 콜백 참조가 밀려나 스트림 동일성을 판정할 수 없는 경우에도 사본은 검증할 수 있다. 배포 승인 여부는 승인 정책의 증거로 따로 판단한다. [수집 시 대조한 파일 보관](TIMELINE_COMMAND_USAGE.ko.md#수집-시-대조한-파일-보관)

서명은 해당 파일의 배포자·체인·정책 맥락에 대한 정보이며, 현재 메모리 코드의 정상성이나 그 드라이버의 악용 불가능성을 대신하지 않는다. 공격 후 교체된 로컬 파일과 메모리가 서로 일치하는 경우도 `R-local match`와 `approved match`를 구분해야 한다.

이미지 로드 하나를 보관한 뒤에도 배포본을 대조할 수 있다. 현재 `main`의 `assess-timeline-publisher.py`는 보관본을 재생해 참조 전체를 다시 읽고, 별도로 확보한 배포자 루트와 지정한 UTC 시각을 기준으로 TUF 대상 경로를 검증한다. 서명된 길이와 해시가 모두 일치하면 그 참조에 `R-approved`를 부여한다. 로드와의 연결에는 수집 당시 확인한 `same_stream` 관계도 필요하다. 이벤트 시각의 배포 정책, 메모리 페이지와 허용된 hotpatch 여부는 별도 판정으로 남는다. [보관한 참조와 서명된 배포본 대조](TIMELINE_COMMAND_USAGE.ko.md#보관한-참조와-서명된-배포본-대조)

운영 조직의 배포 승인 규칙은 별도 TUF 대상에서 검증한다. 두 기관이 서명한 파일 길이·해시와 원본 참조가 모두 일치하면, 운영자가 지정한 그룹과 원본 이벤트 FILETIME을 서명된 배포 경로·정책 버전·적용 기간에 대조한다. 이벤트 때 메타데이터가 이미 만료됐거나 서명된 규칙이 요청한 최소 버전에 미달하면 미확정으로 남긴다. 호스트의 그룹 가입과 실제 설치, 규칙을 이벤트 전에 배포했다는 사실에는 각각 배포 시스템의 기록이 필요하다. [로드 시각의 배포 승인 규칙 확인](TIMELINE_COMMAND_USAGE.ko.md#로드-시각의-배포-승인-규칙-확인)

보관한 PE의 Windows 서명도 수집 원본이 사라진 뒤 확인할 수 있다. `windows-signature`는 재생 호스트에서 PE의 기본 내장 서명 또는 지정한 카탈로그의 멤버십을 검증하고, 실제 서명 인증서를 별도로 확보한 인증서 해시와 대조한다. 결과에는 파일 전체의 보관 해시, Windows의 서명 검증 결과, 수집 당시의 스트림 관계가 함께 남는다. 배포 조직이 승인한 파일 전체와의 일치는 서명된 배포 목록으로 판정한다. [보관한 이미지의 Windows 서명자 확인](TIMELINE_COMMAND_USAGE.ko.md#보관한-이미지의-windows-서명자-확인)

### 11.3. 정규화의 개선 원칙

PE 섹션 RVA와 파일 오프셋, base relocation, loader가 수정하는 영역, 지원된 동적 재배치, IAT/API-set/forwarder의 의미를 정확한 policy로 처리한다. 실행 섹션 이름이 `.text`인지가 아니라 속성과 실제 매핑을 본다. 지원하지 않는 정규화 영역을 넓게 지워 오탐을 줄이는 방식은 허용하지 않는다.

secondary image view는 직접 매핑 기준과 별도 recipe version으로 지원한다. 입력·변환 근거가 없으면 현재 live verifier의 결과를 사후 recipe가 재생했다고 표시하지 않는다. 현재 코드가 direct basis를 명시하고 secondary basis를 보류하는 계약은 보존한다. [R13] [R14] [R03]

### 11.4. hotpatch와 정상 instrumentation

새 `AuthorizedChangeManifest`는 정확한 이미지 hash, policy epoch, 범위, 변경 전후 hash 또는 검증 가능한 변환, 발급자, 만료 조건을 포함하도록 설계한다. “같은 모듈로 점프한다”, “Microsoft 경로다”, “서명돼 있다” 같은 광범위한 허용은 사용하지 않는다.

정상 instrumentation·overlay·JIT에 대해 근거 있는 예외를 적용할 수 있지만, 원본 관측은 유지한다. 예외는 탐지 출력을 조정하는 정책이지 증거 수집을 삭제하는 규칙이 아니다.

<a id="s12"></a>
## 12. 영속 사건 저장소와 시간 관계 그래프

### 12.1. 현재 inventory 확장을 인정한다

기존 설계의 `/inventory`는 4,096개를 넘는 파일의 구성 목록을 고정하고 목록 커서와 결과 커서를 구분한다. [R03] [R05] 현재 main의 `inventory /resume`은 중단된 빌드를 이어 갈 수 있다. 일반 조회의 집계 범위는 현재 창이다. `evidence /inventory <index> /closure`는 전체 목록의 원본을 다시 읽고 중복, 누락, 상충하는 수집 기록과 게시 바이트 수를 대조한다.

2026-12-14 현재 main의 [사건 목록 보관·복구 도구](COMMAND_REFERENCE.md#archive-and-restore-case-inventories)는 쓰기를 멈춘 v1 목록 1~4개의 해시를 확인한다. 목록에 포함된 `.kncase`와 `.knledger`의 원본 바이트가 같으면 한 번만 저장한다. 이름과 각 목록에서의 등장 순서는 모두 보존한다. 복구 시 새 디렉터리의 식별자에 맞춰 인덱스를 다시 만들고, 원본 바이트와 수집별 집계를 대조한다. 합산 결과가 맞아도 개별 원본의 누락은 그대로 표시한다.

현재 main의 [직접 이미지 보관](COMMAND_REFERENCE.md#include-direct-images-in-a-case-archive)은 `recipe.knverify`와 해당 해시의 참조 파일을 최대 64쌍까지 선택한다. 이미지 기록만 보관하거나 사건 목록과 함께 보관할 수 있다. 같은 보관 파일에 들어갔다는 사실로 두 자료의 대상이나 관측 시각이 같다고 판단하지 않는다. 복구하면 선택 순서대로 새 컬렉션을 만들고 참조 파일을 공유한다. 각 저널의 원본과 종료 기록, 파생 인덱스를 대조한 뒤 당시 정책으로 재생한 결과까지 확인한다. 원래 판정을 기록하지 않은 이전 형식은 그 상태를 유지한다.

현재 main의 [이미지 수집 보고서 보관](COMMAND_REFERENCE.md#keep-acquisition-reports-in-a-case-archive)은 수집에 실패해 판정 파일이 없는 경우에도 당시 보고서의 원본 바이트를 보존한다. 판정을 기록한 경우 보고서와 판정 파일의 해시를 각각 확인하고, 작업 식별값과 당시 결과를 대조한다. 같은 보고서를 여러 번 선택하면 복원 시 선택마다 원장을 만들고 원본 해시별 건수를 따로 집계한다. 보관본을 정상적으로 복원해도 수집 실패와 중단 상태는 유지된다.

현재 main에서는 [사건 복원 시 반복 관측 예산](COMMAND_REFERENCE.md#limit-routine-bytes-during-case-recovery)을 지정할 수 있다. 복원할 입력을 고른 뒤 보고서·판정 파일·참조 파일의 해시가 같은 수집본 중 번호가 가장 작은 컬렉션을 보호한다. 다른 입력을 빼고 한 건만 복원하면 그 범위 안에서 보호할 원본을 다시 정한다. 여러 컬렉션의 공통 참조는 가장 높은 보존 등급에 한 번만 합산하고, 원장과 이전 형식의 사건 파일은 별도로 계산한다.

반복 사본이 한도를 넘으면 임시 복원 경로를 만들기 전에 멈춘다. 복원 계획은 한도와 집계 결과의 해시를 고정한다. 복사를 마치면 네이티브 판독기로 실제 소유자와 보존 등급, 원장별 바이트를 확인하고 예상과 일치해야 최종 이름으로 게시한다. [기본 집계 범위](VALIDATION.md#case-restore-retention-checks)는 선택한 복원본 한 곳이다.

기존 저장소와 [한도를 공유](COMMAND_REFERENCE.md#share-a-case-restore-allowance-with-existing-stores)하려면 쓰기를 멈춘 저장소를 최대 세 곳까지 `--budget-store`로 지정한다. 각 저장소에서 보호할 원본을 따로 판정하므로 같은 반복 사본이 서로 다른 저장소에 있으면 각각 합산한다. 보존이 끝난 컬렉션만 소유하던 파일은 합계에서 빠진다. 이 계산으로 기존 컬렉션의 보존을 종료하거나 파일을 지우지 않는다.

복원 계획에 지정 순서와 각 저장소의 식별값, 목록과 집계 결과의 해시를 묶는다. 이어 쓰기 전에 이 값을 대조하고, 게시와 검증이 끝날 때까지 기존 저장소의 잠금을 유지한다. [검증 범위](VALIDATION.md#shared-case-restore-allowance)는 지정한 로컬 저장소와 해당 호출 시점에 한정된다. 호출 사이의 여유 공간을 예약하지 않는다.

현재 main의 [사건 보관본 복원 계획](COMMAND_REFERENCE.md#restart-a-case-archive-restore)은 복사를 시작하기 전에 보관본과 판독기 해시, 복원 대상, 비공개 임시 저장소의 식별값과 보호 정책을 고정한다. 원본 수집 경로가 사라져도 보관본과 계획의 검증값을 별도로 보관했다면 확정된 파일과 부분 파일의 바이트를 대조한 뒤 이어 쓸 수 있다. 같은 참조 파일은 한 번만 복원하고, 사건 목록의 중복 항목은 각각 복원한다.

[재개 시험](VALIDATION.md#planned-case-archive-restore)에서는 새 디렉터리의 식별자에 맞춰 산출한 인덱스와 남은 청크를 비교한다. 확정된 이미지 저널은 모든 파일을 검증한 뒤 재사용한다. 게시 응답을 받지 못한 경우 같은 계획으로 최종 디렉터리를 다시 검증할 수 있다. 복원이 완료돼도 원본별 누락 기록은 유지한다.

현재 main은 [중단된 사건 복원 조회](COMMAND_REFERENCE.md#inspect-an-interrupted-case-restore)로 임시 복원본의 원본 파일과 다음 파일의 기록된 부분, 인덱스, 저널을 대조한다. 파일의 모든 바이트를 썼더라도 최종 이름으로 확정되기 전에는 완료 건수에서 제외한다. 임시 복원본의 전체 검증이 끝난 상태와 실제 게시가 끝난 상태를 구분한다.

재개할 때에는 남아 있는 인덱스 조각과 매니페스트, 부분 파일을 먼저 대조한다. 뒤쪽 조각이 손상되면 앞쪽 누락분도 채우지 않는다. [중단 및 복구 시험](VALIDATION.md#inspecting-interrupted-case-restores)은 쓰기를 멈춘 복원본을 대상으로 하며, 현재 파일 상태만으로 이전 입출력 오류의 원인을 단정하지 않는다.

현재 main의 [사건 보관본 합치기](COMMAND_REFERENCE.md#combine-sealed-case-archives)는 동일한 판독기로 만든 v1·v2·v4 보관본 2~4개를 순서대로 묶는다. 원본 디렉터리가 사라져도 각 보관본의 해시와 길이를 재구성해 확인한 뒤 전체 또는 지정한 입력 하나를 복원할 수 있다. 같은 내용의 파일은 한 번만 저장하고 목록과 이미지 선택의 순서는 유지한다. [합본 검증](VALIDATION.md#combined-case-archives)에서는 사건과 원장이 서로 다른 입력에 있을 때 합산 수치가 일치해도 각 입력의 누락 기록과 합본의 부분 상태를 유지했다. 공유 바이트와 입력별 고유 바이트는 보존 판단을 위한 집계값이며 원본 삭제를 승인하지 않는다.

[사건 목록 검증](VALIDATION.md#case-inventory-archive-recovery)과 [이미지 복구 검증](VALIDATION.md#direct-images-in-case-archives)은 Windows에서 합성 자료를 사용했다. 실시간 쓰기, 다른 부속 기록, 보관본의 자동 보존 정책, 수집자 인증과 전원 장애 복구는 별도로 검증해야 한다.

### 12.2. append-only 사건 저장소

새 저장 구조는 다음을 제안한다.

```text
collection/<id>/
  session-manifest
  journal-segments/
  objects/<content-digest>
  readsets/
  recipes/
  facts/
  claims/
  indexes/<generation>/
  closure-manifest
```

`.kncase`, `.knverify`, `.knindex`는 기존 입력 adapter로 계속 읽는다. 새 저장소의 승인된 root manifest가 artifact·readset·정규화·claim 버전을 참조한다. 파일 하나가 존재한다는 이유만으로 publication이 완료됐다고 판단하지 않는다.

**commit 순서:** raw object 저장·검증 → readset/recipe/fact 저장 → journal commit → index 반영. index는 파생 데이터이므로 재구축 가능해야 한다. commit 전의 고아 chunk는 미완료로 남고, 임의로 정상 사건에 포함되지 않는다.

중단 복구 시 이미 완료된 segment의 checksum과 schema를 확인하고 마지막 committed offset부터 재개한다. 파일 시스템 atomic rename을 전원 장애의 모든 저장 보증과 동일시하지 않는다. 실제 매체·flush·crash recovery 조건을 테스트한다.

### 12.3. 보존과 privacy

증거의 보존 예산은 우선순위별로 분리한다. 고위험 원본의 최초 보존, 이미 committed된 사건의 참조 artifact, 검사 실패 분모, 저가치 반복 관측을 동일 FIFO에서 경쟁시키지 않는다. 삭제는 도달 가능한 manifest root와 retention policy를 고려한 GC로 수행하며 삭제 이유와 영향을 남긴다.

메모리·심벌·경로에는 자격 증명과 개인정보·비공개 게임 코드가 들어갈 수 있다. 로컬 암호화, 주체별 접근권한, 외부 전송 전 최소화·승인, redaction 파생본과 원본의 연결을 설계한다. 자동 공개 업로드나 바이너리·메모리의 기본 외부 전송은 하지 않는다.

현재 main의 [보존 종료 영향 조회](COMMAND_REFERENCE.md#collection-retirement-impact)는 기록이 끝났고 아직 보존 중인 컬렉션 하나를 대상으로 한다. 저장소 기록을 멈춘 뒤 `!kmon store <artifact-root> /impact <collection-id>`로 원본 경로별 소유자와 이미지·승인 기록·IRP의 참조 관계를 확인한다. 같은 원본을 여러 번 기록해도 한 경로로 집계한다. 종료 뒤에도 남는 선언을 따라가며 그 입력까지 보존 대상으로 표시한다.

선언 깊이는 저장소 안에서 확인한 참조 관계를 나타낸다. 실제 삭제 순서나 회수할 디스크 공간은 이 값으로 결정할 수 없다. 원본과 선언이 일치하지 않거나 참조 여부가 불확실하면 관련 행과 함께 `partial`을 반환한다. 검증이 끝나지 않은 저장소에서는 행과 합계를 내보내지 않는다. 조회 결과와 페이지 토큰은 비공개로 관리하고 보존 종료와 삭제는 각각 별도 정책으로 검토한다.

반복 관측 예산을 초과해 보존을 종료한 뒤에는 [파일 정리 정책 생성기](COMMAND_REFERENCE.md#select-files-after-routine-retirement)에 종료 영수증과 종료 후 목록의 모든 페이지를 전달할 수 있다. 생성기는 영수증의 원본 해시와 저널 식별자, 종료 당시의 예산 차감량, 현재 목록의 경로별 소유·참조 상태를 대조한다. 여러 컬렉션이 공유했던 원본은 모든 이전 소유자의 반복 관측 종료 영수증을 검토한 경우에만 후보로 둔다.

한 번에 한 영수증과 최대 128개 원본을 기존 GC 정책에 기록한다. 이 단계에서는 파일을 삭제하지 않는다. 실제 정리 전에는 선택한 원본의 해시와 보존 기간, 남은 참조를 다시 검사한다. 작업 후에는 새 목록을 만들어 이전까지 참조되던 입력을 다시 평가한다.

현재 main의 [저장소 비교](COMMAND_REFERENCE.md#compare-stopped-stores)는 기록을 멈춘 로컬 저장소 2~4곳을 함께 잠그고 이미지·IRP 원본의 바이트를 검증한다. 같은 내용이 한 저장소의 여러 경로에 있을 때와 여러 저장소에 있을 때의 중복량을 나눠 집계한다. 결과에는 내용별로 보존 중인 소유자의 가장 높은 우선순위, 보존이 끝난 경로 수, 실패 기록과 참조 횟수를 표시한다.

목록 검증에 실패한 저장소가 하나라도 있으면 합계와 행을 내보내지 않는다. 다른 저장소의 원본과 해시가 같아도 누락된 로컬 입력은 미해결로 남는다. 저장소별 보존 정책은 그대로 유지하며 비교 결과로 독립된 백업 수나 회수할 공간을 판정할 수 없다. 결과와 페이지 토큰은 비공개로 관리한다.

현재 main의 [저장소 간 입력 대조](COMMAND_REFERENCE.md#find-missing-inputs-in-other-stores)는 `/compare`에 `/gaps`를 추가해 사용한다. 이미지·승인 기록과 IRP가 요구한 입력 중 로컬 경로에 없거나 선언과 다른 파일을 찾는다. 각 저장소의 같은 상대 경로에서 선언된 해시와 형식, 길이를 대조한다. 선언이 내부 내용의 해시를 지정했으면 외부 파일의 해시로 대신할 수 없다.

하나의 파일을 여러 기록이 요구해도 후보 파일 수와 바이트는 저장소별 경로당 한 번만 집계한다. 다른 곳에 일치하는 파일이 있어도 원래 저장소의 누락 상태를 유지한다. 후보 파일 자체의 입력 누락과 보존 상태도 표시한다. 조회는 파일을 복사하거나 정리 정책을 바꾸지 않는다.

현재 main에서는 파일 정리 정책에 [다른 저장소의 입력 보호](COMMAND_REFERENCE.md#protect-inputs-in-other-stores)를 선택할 수 있다. `--guard-stores`로 일반 비교 결과를 지정하면 기존 파일 선택 조건에 대상 저장소와 다른 저장소 1~3곳의 디렉터리 식별값을 순서대로 묶는다. 파일을 정리할 때마다 같은 순서로 `/peer`를 지정한다. 정책 파일에서 경로를 읽어 열지 않는다.

사전 확인과 적용, 재시도 때마다 지정한 저장소를 함께 잠그고 현재 목록을 읽는다. 다른 저장소에서 빠졌거나 선언과 다른 입력을 채울 수 있는 파일이 하나라도 있으면 미처리 묶음 전체를 보존한다. 저장소 식별값이 바뀌거나 다른 저장소의 선언을 읽을 수 없어도 정리를 거부한다. 삭제 의도와 결과에는 당시 검사한 저장소별 목록 해시를 남긴다.

파일 정리 정책의 보호 범위는 지정된 저장소와 해석 가능한 직접 참조까지다. 기존 로컬 정책의 범위는 유지한다.

현재 main의 [저장소 간 입력 경로 조회](COMMAND_REFERENCE.md#trace-input-chains-across-stores)는 `/compare`에 `/chains`를 추가해 사용한다. 저널에서 확인한 이미지·승인 선언과 목록에서 읽은 미등록 파일·IRP의 참조를 함께 추적한다. 같은 내용의 파일이라도 저장소마다 필요한 입력이 다를 수 있으므로 경로와 저장소를 구분한다.

각 선언은 입력이 모두 확인된 후보 하나가 필요하다. 한 파일이 요구한 모든 선언을 충족해야 그 파일의 경로가 완성된다. 후보가 여럿이면 한 갈래에서 저장소를 건너는 최대 횟수가 적은 후보를 먼저 선택한다. 동률이면 의존 경로가 짧은 후보를 고르고 다시 동률이면 저장소와 파일 순서를 따른다. 순환 참조만으로는 입력을 확인할 수 없다.

다른 저장소까지 합쳐 모든 선언을 충족해도 로컬의 누락 상태는 남긴다. 선택한 다른 저장소의 파일은 여러 번 참조해도 경로와 용량을 한 번씩 집계한다. 이 조회는 파일을 수정하거나 정리를 승인하지 않는다. 서로 다른 선언이 같은 경로에 다른 내용을 요구할 수도 있다. 모든 저장소의 자동 탐색과 일관된 복구본의 재생 검증은 남아 있다.

현재 main의 [공유 경로 검사](COMMAND_REFERENCE.md#check-shared-paths-across-stores)는 `/compare /paths`로 각 상대 경로의 요구 조건을 모두 만족하는 파일이 있는지 확인한다. 예를 들어 두 저장소의 조회 기록이 각각 온전해도 같은 경로의 입력에 서로 다른 해시를 요구할 수 있다. 전체 파일과 내부 데이터의 해시는 구분하며 길이와 형식은 선언에 명시된 경우에만 비교한다. 유효한 저널이 지정한 원본은 저장소와 경로별로 한 번씩 요구 조건에 넣는다.

조건이 충돌하면 필드별로 근거가 되는 기록 두 개를 표시한다. 충돌이 없어도 모든 조건을 함께 만족하는 파일을 찾지 못하면 해당 경로를 미충족으로 남긴다. 다른 저장소 덕분에 입력을 모두 찾은 경우에도 로컬 누락과 파일 버전 차이를 보고한다. 읽을 수 없는 목록과 수집하지 않은 참조가 있으면 전체 충족을 확정하지 않는다. 이 결과는 파일 병합이나 삭제를 승인하지 않으며 실제 재생 여부는 별도로 검증해야 한다.

현재 main의 [저장소 통합 복구 시험](COMMAND_REFERENCE.md#rehearse-recovery-across-stores)은 쓰기를 중지한 로컬 저장소 2~4곳의 확정 원본과 저널을 별도 비공개 작업 공간에 임시로 복원한다. 같은 컬렉션 ID와 동일한 이력은 한 번만 반영하고 출처를 모두 남긴다. 같은 ID에 서로 다른 이력이 있거나 한 경로의 파일 내용이 다르면 복구를 거부한다. 종료되지 않았거나 보존이 끝난 컬렉션, 게시 대기 중인 세그먼트, 확인할 수 없는 입력이 있어도 성공으로 처리하지 않는다.

원래 인덱스는 복사하지 않는다. 복구본의 세그먼트에서 인덱스를 다시 생성한 뒤 별도 프로세스가 전부 재사용하는지 확인한다. 저널이 참조한 횟수와 컬렉션별 경로, 전체 경로, 내용별 바이트 수를 각각 대조하고 다른 저장소의 도움 없이 의존 관계가 완성되는지 확인한다. 저널에 등록되지 않은 파일도 관측 목록에는 남기되 등록된 원본의 분모와 구분한다.

선택한 직접 이미지 캡처와 슬라이스·스윕, IRP 기록은 원래 정책으로 다시 판독하고 결과 해시와 저널 소속을 별도로 보고한다. 불완전한 관측이 그대로 재현될 수도 있다. 직접 이미지의 경우 [복구 시험](VALIDATION.md#direct-image-replay-during-store-recovery)에서 관리 대상 `.kncapture`와 레시피가 가리키는 `.knblob`의 크기와 해시를 확인한다. 캡처와 참조 파일을 기록한 컬렉션 목록은 각각 구한다. 다른 컬렉션이 참조 파일을 공유해도 해당 컬렉션에 캡처가 등록됐다고 추정하지 않는다. 원래 판정이 없으면 `not_recorded`로 남기고, 저장된 판정을 재현하지 못하면 선택 재생을 실패로 처리한다.

현재 main에서는 복구 시험이나 설치 시 [이미지 수집 보고서 재생](COMMAND_REFERENCE.md#verify-recovered-image-source-reports)을 선택할 수 있다. `--replay`에 목록의 `.knsource` 경로를 지정하면 보고서의 원본 해시와 초기화 결과를 확인한다. 판정을 기록한 경우 해당 작업의 판정 파일과 참조 파일까지 대조한다. 수집을 중단한 뒤 판정이 재현돼도 원래 중단 상태를 유지한다. 초기화에 성공한 뒤 참조 파일을 열지 못한 경우에도 실패를 그대로 집계한다.

[복구 검증](VALIDATION.md#image-source-replay-during-store-recovery)에서는 선택한 보고서 경로 수와 원본 해시별 수를 구분한다. 같은 보고서를 여러 컬렉션에 보관하면 확정된 원장마다 한 건의 보관 시도가 남는다. 저널에 속하지 않는 보고서는 원장 집계에서 제외한다. 복구한 원장만으로 기록되지 않은 실시간 시도 수를 알 수 없다.

복구본을 제거하고 입력 저장소의 식별값과 목록을 다시 확인한 뒤 결과를 반환한다. 이 시험은 영구 병합이나 전원 장애 복구의 보장이 아니다.

현재 main의 [복구본 설치와 재검증](COMMAND_REFERENCE.md#install-and-verify-a-recovered-store)은 같은 복원 절차로 새 비공개 저장소를 만든다. 기본 보호 방식은 EFS다. 원본이 허용하고 운영자가 명시한 경우에만 ACL 단독 방식을 쓴다. 게시 직전에 대상과 같은 부모 아래에 만든 임시 디렉터리의 볼륨·파일 ID·생성 시각을 다시 확인한다. 확인한 핸들로 기존 대상을 덮어쓰지 않고 이름을 바꾼다. 최종 경로에서 다시 읽은 결과까지 일치해야 설치 성공과 검증용 SHA-256을 반환한다.

검증값은 저장소의 정체성, 보호 정책, 상대 경로별 기본 데이터 스트림의 크기와 해시, 인덱스, 목록, 판독기와 순서가 있는 재생 결과를 묶는다. 운영자는 검증값과 재생 목록을 복구본과 분리해 보관한다. 원본 경로가 없어도 복구본의 파일과 인덱스를 다시 대조하고 같은 기록을 재생할 수 있다. 이때 인덱스를 자동 복구하지 않는다. 원본별 출처와 결합 당시의 분모는 설치 보고서에 남긴다.

설치 도중 중단되거나 결과 전달에 실패하면 임시 경로나 최종 경로가 남을 수 있다. 도구는 기존 디렉터리를 지우거나 다음 시도에 재사용하지 않는다. 원본과 복구본은 작업 동안 쓰기를 중지해야 한다. 이 검증은 원본 삭제 권한을 부여하지 않으며 전원 장애 후의 내구성이나 수집 주체의 신뢰성을 보증하지 않는다.

현재 main의 [게시 중단 복구](COMMAND_REFERENCE.md#resume-a-prepared-store-installation)는 복구본 검증과 최종 이름 게시를 두 단계로 나눈다. 준비 단계에서는 원본의 저널과 파일, 새 인덱스, 선택한 기록의 재생 결과를 대조한다. 검증이 끝나면 별도 비공개 루트에 체크포인트를 새 파일로 기록한다. 운영자는 준비 보고서와 체크포인트의 SHA-256을 파일과 분리해 보관한다.

재개할 때는 원본 저장소를 열지 않는다. 체크포인트의 해시와 형식, 판독기, 양쪽 비공개 루트의 정책, 대상 경로와 부모 디렉터리의 정체성을 확인한다. 임시 경로만 남았으면 복구본 해시와 재생 결과를 대조한 뒤 기존 대상을 대체하지 않고 게시한다. 최종 경로만 남았으면 검증 결과만 돌려준다. 두 이름이 함께 있거나 둘 다 없으면 작업을 중단하고 남은 파일을 보존한다.

체크포인트가 확정되기 전의 복사 중단, 준비 결과와 독립적으로 보관한 검증값의 유실, 저장 매체 손상에는 이 재개 절차를 적용할 수 없다. 프로세스 중단과 전원 장애의 검증 범위를 구별한다.

현재 main의 [초기 복사 재개](COMMAND_REFERENCE.md#restart-an-evidence-store-copy)는 첫 원본을 옮기기 전에 새 비공개 복구 경로와 별도의 복사 계획을 만든다. 계획에는 순서가 정해진 원본 저장소의 정체성과 보호 정책, 입력 목록의 해시, 대상과 임시 경로, 판독기, 게시 기록 이름과 재생 항목을 묶는다. 운영자는 계획의 SHA-256을 별도로 보관한다. 같은 계획으로 복사할 때마다 원본 전체를 다시 확인하며 한 번에 한 작업만 계획 파일을 연다.

파일별로 확정된 사본을 원본과 대조한다. 임시 파일은 실제로 남은 바이트를 처음부터 원본과 비교한 뒤 일치하는 마지막 위치에서 이어 쓴다. 새로 쓸 바이트 수를 제한한 경우 진행량을 반환하고 멈출 수 있다. 진행량에는 이번 호출에서 재사용한 바이트와 새로 쓴 바이트를 구별해 표시한다. 원본 검증과 인덱스 생성에 드는 작업량은 이 쓰기 한도에 포함되지 않는다.

현재 main에서는 게시용 체크포인트를 쓰기 전까지 [중단된 저장소 복사 조회](COMMAND_REFERENCE.md#inspect-an-interrupted-evidence-store-copy)로 진행량을 확인할 수 있다. 원본 저장소의 순서와 복사 계획 해시를 고정하고 확정된 파일 수, 임시 파일에 남은 원본 바이트, 검증된 인덱스 항목 수를 각각 계산한다. 임시 파일의 길이가 원본과 같아도 최종 이름으로 확정되기 전에는 완료 파일로 세지 않는다.

조회와 재개 모두 남은 파일 전체를 먼저 검사한다. 앞쪽에 빠진 항목이 있어도 뒤쪽의 부분 파일과 인덱스까지 대조한다. [중단 복구 시험](VALIDATION.md#interrupted-store-copy-inspection)에서는 뒤쪽 인덱스가 손상된 경우 앞쪽 누락분을 쓰지 않고 중단했다. 조회는 재생이나 인덱스 생성을 수행하지 않으며 게시를 승인하지 않는다.

이미 복사한 세그먼트도 순서와 해시 연결, 원본 소속을 다시 검사한다. 기존 인덱스 항목을 원본에서 다시 계산한 값과 대조하고 빠진 항목은 재생성한다. 재검증과 재생이 끝나야 게시용 체크포인트를 확정한다. 그 전까지는 원본 저장소를 유지해야 한다. 프로세스 종료 시험은 전원 장애나 저장 매체 고장에 대한 검증을 대신하지 않는다.

현재 main에서는 계획에 따라 복사한 뒤 체크포인트를 기록하고 준비 결과를 받기 전에 프로세스가 종료되면 [준비 결과 복구](COMMAND_REFERENCE.md#recover-a-lost-preparation-reply)를 요청할 수 있다. 별도로 보관한 복사 계획 해시와 동일한 판독기, 원래 순서의 입력 저장소가 필요하다. 최종 경로에 파일이나 디렉터리가 없어야 하며 임시 복구본과 체크포인트는 모두 남아 있어야 한다.

원본 세그먼트와 트랜잭션에서 인덱스 항목을 다시 계산한다. 복구본의 파일과 잠금 파일, 인덱스, 소유 관계, 참조 수와 재생 결과를 대조하고 체크포인트에 기록됐어야 할 바이트를 계산한다. 기존 체크포인트가 그 값과 정확히 일치할 때만 준비 보고서와 검증값을 반환한다. 검증 중 빠진 파일을 만들거나 복구본을 게시하지 않는다. 게시하려면 검증값을 독립적으로 보관한 뒤 별도로 재개한다.

현재 main의 [복구 전후 보존 비교](COMMAND_REFERENCE.md#compare-retention-before-and-after-recovery)는 `--retention`을 지정하면 원본 저장소별로 종료 세그먼트의 해시와 마지막 쓰기 시각, 컬렉션의 우선순위와 등급별 보존량을 기록한다. 같은 저널 이력이 여러 곳에 있으면 각 원본의 파일 시각을 따로 남긴다. 복구본에서는 같은 경로를 가장 높은 우선순위로 한 번만 집계한다. 실패 기록은 별도로 합산하고 소유자가 없는 파일은 관측 목록에만 포함한다.

복사 계획은 원본별 관측값의 해시를 고정한다. 준비가 끝나면 체크포인트에 원본 관측값과 복구본 검증값을 함께 기록한다. 게시 시에는 원본 경로를 열지 않고 보관한 관측값의 컬렉션 ID와 마지막 세그먼트 해시를 복구본과 대조한다. 체크포인트 없이 복구본만 검증할 때는 현재 사본의 값만 확인한다.

파일 시각은 사건 발생 시각을 입증하지 않는다. 복구 과정에서 사본의 시각을 원본 시각으로 되돌리지 않으며 최소 보존 기간은 해당 저장소의 로컬 파일 시각으로 계산한다. 준비 이후 사본의 종료 시각이 달라지면 내용이 같아도 게시와 검증을 중단한다. 기존 검증값에는 이 조건이 포함되지 않는다.

현재 main의 [IRP 복구 집계](COMMAND_REFERENCE.md#count-irp-observations-after-recovery)는 둘 이상의 저장소에서 복원한 IRP 기록을 대상으로 한다. `--irp-coverage selected`는 지정한 경로를 재생하고 전체 경로 중 선택하지 않은 건수도 표시한다. `--irp-coverage all`은 나머지 IRP 경로까지 이름순으로 추가한다. 이미지 등 다른 재생 경로를 포함해 128개를 넘으면 복사 전에 중단한다. v4 계획과 체크포인트에 선택 방식과 경로 순서를 고정한다.

집계 기준은 경로와 원본 캡처 두 가지다. 같은 캡처가 독립 파일과 판정 보고서 안에 각각 있으면 경로는 두 건이고 원본은 한 건이다. 복구 시 판정 보고서와 현재 정책의 평가를 각각 확인하고, 참조 파일과 캡처 파일의 저널 소속을 따로 표시한다. [복구 시험](VALIDATION.md#irp-observations-after-recovery)에서는 순회 중단과 요청 취소를 구분했다. 서로 다른 관측에 같은 IRP 주소가 보여도 요청 수명은 미확인으로 남긴다. 완료나 취소를 판정하려면 17.1절의 별도 이벤트 증거가 필요하다.

현재 main의 [저널 통합 복구 예산](COMMAND_REFERENCE.md#limit-routine-bytes-in-a-recovered-store)은 임시 복구 시험이나 실제 설치 시 복구본의 반복 관측 원본을 집계한다. 같은 이력과 경로가 여러 입력에 있으면 합친 뒤 한 번만 센다. 반대로 각 입력에 하나씩 있던 수집 보고서는 합친 뒤 반복 사본으로 분류될 수 있다. [검증 시험](VALIDATION.md#journal-recovery-allowances)에서는 두 경우 모두 원본 파일 크기와 저널 소유 관계를 따로 확인했다.

`--budget-store`로 지정한 저장소는 복구본과 별개로 최대 세 곳까지 합산한다. 원본 저장소를 계속 보관할 경우에도 이 옵션에 명시한 곳만 별도로 합산하며 게시와 재검증 때 다시 연다. 복사 계획과 체크포인트에는 한도와 지정 순서, 각 저장소의 관측값을 고정한다. 입력 대조가 끝나면 해당 저장소들을 다시 잠그고 파일이 그대로인지 확인한다.

지정한 저장소만으로 한도를 넘으면 복구 경로를 만들기 전에 멈춘다. 통합 결과는 실제로 복원한 뒤 검사하며 한도를 넘으면 새 체크포인트를 쓰거나 최종 이름으로 게시하지 않는다. 임시 복구본이 남을 수 있다. 복사 도중에는 총 보존량 검증을 완료로 표시하지 않으며, 이 한도로 디스크 여유 공간을 예약하거나 원본을 삭제하지 않는다.

현재 main의 [여러 저장소에 공통으로 적용하는 반복 관측 예산](COMMAND_REFERENCE.md#share-a-routine-budget-across-stopped-stores)은 지정한 로컬 저장소 2~4곳의 반복 관측 원본을 합산한다. 한 저장소에서 같은 경로를 공유할 때는 보호 등급이 가장 높은 소유자에게 한 번만 계산한다. 다른 저장소에 있는 사본은 각 저장소의 보존량에 포함한다. 실패 기록은 이 예산에서 제외한다.

합계가 목표를 초과하면 보존 기간과 단일 종료 한도를 충족하는 컬렉션 중 종료 파일 시각이 가장 이른 한 건을 선택한다. 시각이 같으면 컬렉션 ID의 숫자값과 저장소 식별 해시 순으로 결정한다. 사전 확인과 적용 시 모든 저장소를 함께 잠근 뒤 목록과 보존량, 종료 파일 시각, 선택 순서를 다시 검사한다. 정책 검토 뒤 다른 저장소의 보존 상태가 바뀌었다면 새 목록으로 다시 판단한다.

종료 영수증에는 작업 전후 합계와 대상 컬렉션 단독 소유분을 남긴다. 같은 정책과 저장소 순서로 재시도하면 기존 영수증을 확인한다. 보존 종료만으로 파일을 삭제하지 않는다. 이 영수증으로 파일 정리 후보를 자동 선택할 때는 같은 저장소를 정책 순서대로 다시 비교해 다른 저장소의 입력도 보호한다.

### 12.4. 관계 그래프의 새 범위

현재 single-bundle `EvidenceGraph`는 유지한다. 그 위에 `TemporalFactStore`와 `JoinPolicyRegistry`를 추가한다. 권장 객체는 process, thread, address space, mapping, code version, driver, device, file, section, callback registration, IRP/request, wait object, policy, evidence다.

관계 종류도 구별한다.

| 간선 | 뜻 | 기본 증거 |
|---|---|---|
| `contains / owns` | 관측 범위에서 구조적으로 소유·포함 | typed fields와 identity |
| `references` | 해당 슬롯·명령 바이트가 주소를 참조 | raw bytes·layout·재확인 |
| `mapped_from` | image/section/file과 mapping의 관계 | qualified backing identity |
| `changed_between` | 같은 정체성의 두 관측 사이 변화 | 양 끝점과 미관측 시간 구간 |
| `observed_executing` | 승인된 execution source의 표본 | CPU·문맥·시각·code version |
| `observed_write` | source 계약이 지지하는 쓰기 관측 | target lifetime·write semantics |
| `temporal_candidate` | 시간상 인접하여 조사 가치가 있음 | clock-qualified intervals |
| `derived_from` | 해석이 어떤 원본에서 나왔는가 | evidence/recipe/policy IDs |

`temporal_candidate`를 `observed_write`로 자동 승격하지 않는다. 동일 hash와 PFN은 내용·물리 페이지 관계이지 통신 방향이나 치트 행위자를 확정하는 근거가 아니다.

P07의 이미지 로드 경로에서 `mapped_from`은 커널 콜백 한 건에 기록된 이미지 매핑과 backing 파일 객체를 연결한다. `!timeline graph`는 원본 행의 SHA-256, 링 순번, FILETIME, PID, 부분 매핑 여부를 보존한다. 조사자는 해당 행과 로컬 보호 영수증으로 프로세스 종료 후에도 간선을 재검증할 수 있다. 경로가 같거나 객체 주소가 재사용되어도 다른 콜백은 별도 관측이다. `!timeline live on /image-files`로 시작하면 드레인 시 보관된 원본 파일 객체에서 볼륨 일련번호와 128비트 파일 ID를 조회한다. 성공한 전체 응답과 관측 시간이 확인된 경우에만 해당 이벤트의 파일 ID 간선을 만든다. 참조 손실과 조회 실패는 원본 행에 남는다. 이후 KMON 페이지의 backing과 관측 사이의 매핑 수명은 별도 증거가 필요하다. [이미지 로드 원본 검증 절차](TIMELINE_COMMAND_USAGE.ko.md#이미지-로드-원본-검증)

P07과 U01의 프로세스 이미지 검증은 Windows가 프로세스 생성에 사용한 실행 파일도 식별한다. `--verify-process-image`는 검증 원본의 핸들을 유지한 채 Windows에 생성 이미지와 같은 파일인지 질의한다. 일치가 확인되면 볼륨 일련번호와 128비트 파일 ID, PID와 생성 시각, 참조 파일과 검증 레시피의 SHA-256을 함께 보존한다. `replay-image-source`는 프로세스 종료 후에도 발급 계정과 PC에서 이 관계를 재검증한다. 파일 ID가 재사용될 수 있어 간선은 해당 관측에 한정한다. DLL의 생성·해제 이력이나 이후 KMON 페이지의 파일까지 연결하려면 각 매핑을 식별하는 증거가 더 필요하다. [프로세스 생성 파일 확인 절차](TIMELINE_COMMAND_USAGE.ko.md#프로세스-생성에-사용된-파일-확인)

동일성 증거가 양쪽에 남은 경우 P07은 KMON 할당 조회와 프로세스 생성 파일 관측을 연결한다. `replay-image-source`의 `/kmon-query` 옵션은 원본 KMON 번들, 매핑 영수증, 할당 조회 영수증의 해시 연결을 검증하고 조회 핸들에서 측정한 PID·생성 시각과 수집 부팅 ID를 생성 파일 관측과 대조한다. 결과에는 각 원본의 해시와 해당 필드를 찾을 수 있는 JSON 포인터가 남는다. 이미 해제된 주소의 조회도 대상 프로세스를 확인할 수 있다. 그 주소의 파일 소속과 매핑 수명을 판정하려면 추가 관측이 필요하다. [KMON 조회 대상 프로세스 확인](TIMELINE_COMMAND_USAGE.ko.md#kmon-할당-조회가-가리킨-프로세스-확인)

P06과 P07은 이 대조 결과를 이미지·KMON 수집 디렉터리와 독립적으로 보존한다. 비공개 보관 파일에는 당시의 표준 출력과 그 결과가 인용한 원본이 들어간다. 두 수집 디렉터리를 제거한 뒤에도 발급 환경에서 네이티브 판독기를 다시 실행해 바이트 단위로 같은 결과가 나오는지 확인한다. 기록 당시 빠진 영수증은 미확인 상태로 남는다. 보관 중단 후에는 남은 파일의 해시를 확인하고 이미 완전한 원본을 재사용한다. [보관 및 복구 절차](COMMAND_REFERENCE.md#archive-and-replay-a-kmon-process-comparison)

P02·P06·P07의 KMON 대조에서 `/kmon-query-inputs`는 번들과 영수증 두 건을 읽은 순서대로 각 파일의 크기, 실제 전송량, Win32 오류와 원본 해시를 기록한다. 빈 파일과 파일 없음이 구별되며, 선행 자료가 검증되지 않아 열지 않은 영수증도 결과에 남는다. 크기 한도로 읽지 않은 파일은 별도로 기록한 해시를 확인한 뒤 보관하고, 재생 시 당시의 읽기 한도를 다시 적용한다. [파일별 읽기 결과](COMMAND_REFERENCE.md#check-which-kmon-input-files-the-reader-could-read)

원본에 전송량 0으로 남은 파일 잠금이나 크기 한도 때문에 당시 판독을 그대로 재현할 수 없을 때도, 해당 입력을 명시하면 원래의 실패 영수증과 그 전에 읽은 증거를 함께 보관할 수 있다. 보관본은 원본 표준 출력의 해시, 실패한 파일의 역할, 재생 시 파일이 없었던 결과를 구분해 제공한다. 그 영수증 한 건을 제외한 모든 출력 바이트가 일치해야 `partially_reproduced`가 된다. 읽지 못한 파일의 내용과 해당 페이지의 파일 소속은 미확인 상태로 남는다. [실패 영수증 보관 및 검증](COMMAND_REFERENCE.md#preserve-a-historical-kmon-read-failure)

P06·P07의 이미지 로드 보관 경로는 원본 JSONL에서 선택한 행, 수집 영수증, 당시 저장소 정책과 참조 파일을 한 보관 파일에 담는다. 보관 시 검증한 전체 JSONL의 해시와 행 번호는 별도 영수증에 연결한다. 원래 저장소 없이 발급 계정과 PC의 다른 비공개 저장소에서 같은 이벤트를 재생할 수 있다. 수집 저장소와 현재 사본의 정책은 각각 확인하며, 참조를 보관했어도 당시 스트림 비교가 미확인이면 재생 결과에도 그 상태가 남는다. [이미지 로드 한 건 보관 및 재생](TIMELINE_COMMAND_USAGE.ko.md#이미지-로드-한-건-보관-및-재생)

### 12.5. 사건의 상태와 설명

사건은 `open → investigating → supported/refuted/inconclusive → archived`로 관리하되 새 반증으로 다시 열 수 있다. 원본 사실은 불변이고 해석은 policy version별로 추가한다. 사용자가 “왜 이 드라이버가 관련됐는가?”를 물으면 경로를 이루는 모든 간선의 evidence ID·시각·신뢰 제약을 반환한다.

그래프의 BFS가 성공했더라도 전체 target coverage가 완전해진 것은 아니다. page 수, graph node 한도, traversal budget은 query scope이고 관측 범위와 별도로 표시한다.

<a id="s13"></a>
## 13. 공정한 스케줄링과 순간 은닉 관측

### 13.1. 기존 capture 정책에서 전체 pipeline으로 확장

현재 capture worker는 첫 캡처·후속 캡처의 urgency와 bounded turns, queue age 및 service histogram을 제공한다. 250ms/1,000ms 같은 값은 정책 임계치이며 측정된 SLO나 hard deadline이 아니다. 이 구분은 유지한다. [R03] [R05]

다음에 통합할 것은 discovery, identity qualification, reference verification, image sweep, page capture, persistence의 전체 지연이다. 각각이 잘 동작해도 앞 단계의 대기 때문에 사건을 놓칠 수 있기 때문이다.

### 13.2. 관측 부채를 스케줄러의 입력으로 사용

대상별로 `first_seen`, `last_success`, `last_attempt`, `pending_since`, `expiry_risk`, `remaining_work`, `failure_class`를 저장한다. 반복 실패를 성공한 재방문처럼 계산하지 않는다. 새로운 observation이 왔다고 오래 기다린 pending의 최초 대기 시각을 계속 뒤로 미루지 않는다.

2026-12-24 개발 브랜치에서 프로세스 교차 검사의 [성공 간격](ARCHITECTURE.md#hidden-process-success-revisits)을 따로 측정한다. 같은 연결에서 PID·객체·생성 시각이 일치한 활성 표본을 다시 확인하면 직전 성공의 끝에서 이번 관측의 시작과 끝까지를 각각 잰다. 실패나 보류가 이어지면 이전 성공 이후의 경과 시간을 [별도 항목](COMMAND_REFERENCE.md#hidden-process-success-revisits)에 남긴다. 이전 수명이 계속 유지됐다고 추정하지 않는다. [모의 시험](VALIDATION.md#hidden-process-success-revisits-on-2026-12-24)은 마지막 성공이 있는 후보에 한정해 이 간격을 검증했다. 이 단계에서는 재시도 순서를 바꾸지 않았다.

후속 구현에서 [재시도 순서](ARCHITECTURE.md#hidden-process-retry-scheduling)에 이전 성공 시각을 사용한다. 성공 기록이 없으면 PID가 후보로 남은 동안의 [최초 대기 시간](COMMAND_REFERENCE.md#hidden-process-retry-scheduling)을 사용한다. 두 읽기 단계에서 각각 네 자리 중 세 자리는 대기 순서를 지킨다. 나머지는 재시도와 신규 후보에게 배정한다. 두 회마다 반복되는 실패와 겹치지 않도록 우선 재시도 간격을 2·3·5·9·17·33회차로 늘린 뒤 64회차와 63회차를 번갈아 적용한다. 일반 차례는 그대로 유지한다. [변경 전후 대조](VALIDATION.md#hidden-process-retry-scheduling-on-2026-12-24)에서 간헐적 실패가 반복되던 후보들의 최초 성공을 확인했다. 실제 부하에서의 장치별 비용과 기한은 아직 미확정이다.

우선순위는 다음 요인을 함께 사용한다.

- 휘발성: 짧은 이벤트·신규 mapping·callback 변경의 최초 read.
- 증거 가치: 현재 claim의 핵심 부족 입력을 해소하는지.
- 공정성: 오래 보지 못한 process·driver·범위에 최소 service를 보장하는지.
- 비용과 실패: 영구 unsupported와 일시 실패를 구별해 재시도 폭주를 막는지.

신규 고위험 후보가 계속 들어와도 배경 최초 순회와 오래된 미확인 후보가 완전히 굶지 않아야 한다. 반대로 거대한 정상 이미지 tail 때문에 최초 휘발성 바이트 캡처가 밀리지 않아야 한다.

### 13.3. 기한은 대상 관측과 내부 처리로 나눈다

`event→first read`, `candidate admission→qualification`, `read→durable publication`, `image first seen→first sweep`를 각각 측정한다. queue wait만 짧고 target revisit가 긴 상태를 성공으로 보지 않는다. 정상 동작·실패 attempt·종료 drain 통계도 분리한다.

초기 SLO는 특정 host와 고정 부하군에서만 정한다. 예를 들어 “승인된 부하 W에서 첫 페이지 캡처의 P99가 목표 L 이하”처럼 workload·분모·제외 조건을 명시한다. 값을 먼저 정해 보고에서 실패 범위를 제거하는 방식으로 목표를 맞추지 않는다.

개발 브랜치에서는 [연속된 검사 회차의 후보 목록](ARCHITECTURE.md#process-candidate-turnover)을 비교한다. 직전 회차에서 최초 성공을 기다리던 PID, 성공 뒤 다시 확인하지 못한 PID, 직전 회차에 성공한 PID가 이번 목록에서 빠지면 각각 한 번씩 센다. [집계](COMMAND_REFERENCE.md#process-candidate-turnover)에는 이번 검사 시작까지의 경과 시간과 양쪽 목록의 완전성을 기록한다. 목록에서 빠진 원인이나 실제 종료 시각은 알 수 없다. [모의 대조](VALIDATION.md#process-candidate-turnover-on-2026-12-24)는 목록이 비어도 직전 대기를 확인할 수 있는지 검증한다. 이 비교만으로는 마지막 회차에 남은 대기와 조사 전에 사라진 대상을 알 수 없다.

KMON은 분석 작업자가 끝난 시각을 기준으로 [마지막 후보 목록](ARCHITECTURE.md#process-candidates-at-kmon-shutdown)을 집계한다. 최초 확인 대기는 이번 대기가 시작된 시각부터, 이전에 성공한 후보는 마지막 성공 시각부터 잰다. [종료 기록](COMMAND_REFERENCE.md#process-candidates-at-kmon-shutdown)에는 최장 간격과 구간별 건수가 남는다. 이 간격은 관측을 끝낸 시점에서 잘리며 PID가 계속 살아 있었다는 근거로 쓸 수 없다. [모의 검증](VALIDATION.md#process-candidates-at-kmon-shutdown-on-2026-12-24)에서는 같은 장치 연결로 다시 시작해도 이전 회차의 대기가 섞이지 않는지 확인한다.

2026-12-28 개발 브랜치에서는 [세션 전체의 후보 대기](ARCHITECTURE.md#candidate-gaps-across-a-kmon-session)를 첫 회차와 이후 진입 집합으로 구분한다. 최초 성공 전 대기, 재방문, 목록 이탈, 이전 수명과의 불일치 및 종료까지의 시간을 합산한다. 각 후보 목록의 크기에 유지 시간을 곱한 값의 합과 대조한다. [분석기](COMMAND_REFERENCE.md#candidate-gaps-across-a-kmon-session)에서 최대 공백 한도를 지정하면 최초 성공이 없는 후보가 하나라도 있을 때 통과하지 않는다. [고정·변동 집합 검증](VALIDATION.md#candidate-gaps-across-a-kmon-session-on-2026-12-28)에서 매회 교체되는 후보가 검사 전에 사라지는 경우를 따로 확인했다. 후보 목록에 오르지 않은 프로세스의 수명은 이 측정의 범위 밖이다.

[자체 프로세스 모듈의 반복 측정](BENCHMARK_CORPUS.md#measure-gaps-between-module-observations)에서는 수집 전에 세대별 최장 미관측 시간의 한도를 등록할 수 있다. 준비부터 첫 조사 대상 편입까지, 편입부터 첫 관측까지, 성공한 관측 사이의 간격을 나눈다. 종료 전에 관측하지 못한 대상은 측정 구간 전체를 분모에 남긴다. 측정 종료 뒤에도 살아 있는 대상은 마지막 구간이 잘렸음을 표시한다. 등록한 실행을 모두 검증하지 못하면 한도 충족 판정을 보류하고, 이미 확인한 초과는 유지한다.

[Windows 실측](VALIDATION.md#module-observation-gaps-on-2026-12-16)에서 고정 부하와 프로세스 교체 부하의 초기 12개 세대를 비교했다. 한도 1,000ms는 이 시험의 비교 기준이다. [시작 방식과 조사 간격 대조](BENCHMARK_CORPUS.md#compare-child-startup-and-census-spacing)에서는 자식을 하나씩 시작하고 확인하는 방식과 모두 시작한 뒤 순서대로 확인하는 방식을 각각 25ms와 100ms 간격으로 시험한다. 초기 대기는 자식별 준비부터 마지막 자식 확인까지로 정의한다. 이후 첫 조사 요청과 대상 편입, 첫 관측까지의 시간은 따로 기록한다. 두 번째 조사부터는 직전 편입 이후 처리 시간, 주기를 맞추는 대기, 대기 종료부터 다음 편입까지를 나눈다.

[한 장비에서 8회 측정](VALIDATION.md#module-startup-and-census-spacing-on-2026-12-16)한 결과 모두 시작한 뒤 확인하면 같은 부하와 간격에서 초기 최대 대기가 31~563ms 짧았다. 재관측 간격은 일부 대조에서 길어졌다. 다른 실행과 시간이 겹치거나 선후관계를 확인할 수 없으면 해당 대조를 보류한다.

[캡처 페이지 저장 측정](ARCHITECTURE.md#page-read-and-publication-timing)은 한 수집 안에서 캡처 번호와 조각 위치로 읽기와 저장을 연결한다. 채택한 바이트를 돌려준 호출부터 같은 로컬 시계로 잰다. 대기열 진입과 인출, 쓰기, 버퍼 비우기, 파일 닫기를 나눠 기록한다. 전체 길이 쓰기와 버퍼 비우기, 닫기가 모두 성공한 페이지에 한해 읽기 완료부터 닫기까지의 분포를 계산한다. 읽은 시점을 모르는 보관 바이트, 실패한 시도, 종료 중 처리는 따로 집계한다. [자체 프로세스 시험](VALIDATION.md#captured-page-publication-on-2026-12-16)은 이 파일 경계까지 검증했다.

[증거 묶음과 이미지 기록](ARCHITECTURE.md#evidence-and-image-publication-timing)은 원본에 포함한 첫 읽기부터 마지막 읽기까지와 마지막 읽기 이후의 저장을 구분한다. 증거 묶음은 원본 파일을 확정한 시각을, 이미지 기록은 필요한 파일을 모두 갖추고 새 저널 기록을 검증해 반영한 시각을 완료 기준으로 삼는다. 입력이 누락된 작업, 읽기 시점을 알 수 없는 보관본과 재사용한 저널 항목은 정상 완료 지연에 넣지 않는다. [자체 시험](VALIDATION.md#evidence-and-image-publication-on-2026-12-16)은 파일 충돌과 일부만 반영된 기록, 종료 장부까지 대조했다. 장애 후 복구와 실제 장기 부하의 목표는 추가 검증이 필요하다.

[이미지 비교 기록의 저장 순서](ARCHITECTURE.md#image-sweep-publication-turns)는 원본 읽기 기록과 후속 비교 기록을 구분한다. 비교 기록이 준비되면 기존 순서상 다음 차례인 독립 증거 묶음이나 페이지를 최대 한 건 먼저 처리한다. 종료 중이거나 다른 저널 작업이 먼저라면 비교 기록부터 저장한다. 페이지는 이벤트 대기열의 여유도 확인한다. 후속 기록은 대기, 판정 근거 구성, 파일 확정, 저널 반영과 반환까지를 나눠 측정한다. [고정 대기열과 반복 유입 대조](VALIDATION.md#image-sweep-publication-turns-on-2026-12-16)에서 다른 작업의 지연과 수집 종료, 원본 제거 후 복구를 함께 확인한다. 이 순서가 지연 시간의 상한을 보장하지는 않는다.

[스윕에 포함된 슬라이스](ARCHITECTURE.md#slice-validation-within-a-single-read)는 파일을 한 번 읽은 범위에서 검증한 원본을 재사용한다. 판정 기록이 있으면 원본과의 연결, 범위와 발행 기록 전체를 확인한 뒤에만 원본을 넘긴다. 판정 기록이 없는 기존 형식에는 이전 판정을 붙이지 않는다. 스윕 구성 확인과 원본 재생은 파일을 따로 열어 각각 검증한다. 두 번 읽은 원본과 발행 기록의 해시가 각각 일치해야 한다. [검증 결과](VALIDATION.md#slice-parsing-during-sweep-publication-on-2026-12-19)는 파싱 횟수와 매니페스트 저장 시간, 뒤따르는 페이지 지연을 구분한다.

[페이지 대기열과 동시 처리](ARCHITECTURE.md#page-backlog-and-overlapping-calls)는 실제 읽기와 파일 쓰기 또는 버퍼 비우기 호출의 시각이 한 수집 안에서 양의 길이로 겹칠 때만 중첩으로 센다. 읽기를 잠시 멈춘 횟수와 소요 시간, 페이지 대기열의 최대 점유량, 편입 거부와 진단 이벤트 유실을 구별한다. 다른 작업과 함께 기다린 시간은 그 작업을 처리하느라 대기한 시간과 구분한다. [자체 프로세스 부하 실측](VALIDATION.md#page-backlog-and-overlapping-calls-on-2026-12-16)에는 저장 중 종료와 용량 초과 대조도 포함한다.

[파일 닫기 이후의 보고 지연](ARCHITECTURE.md#page-reporting-after-file-close)은 해시 계산, 이벤트 작성, 대기열 진입 전 대기, 실제 편입과 반환까지의 시간을 나눠 기록한다. 대기 중 잠든 시간은 진입 전 대기에 포함한다. 파일 저장, 캡처 이벤트 편입, 저장 작업의 시간 기록 편입은 각각 성공 여부를 확인한다. 종료 요청을 처음 확인한 시점과 작업을 시작한 시점을 구분한다. [같은 입력을 사용한 대조 시험](VALIDATION.md#page-reporting-after-file-close-on-2026-12-16)에서 확인한 원본 파일 수와 남은 시간 기록 수를 함께 제시하고, 유실이 있을 때는 남은 기록의 백분위수와 전체 집계의 구간 상한을 구분한다.

[진단 이벤트 소비 시간](ARCHITECTURE.md#diagnostic-event-consumption)은 소비 호출 사이의 간격과 준비 시간, 최초 인출까지의 지연, 한 번에 꺼낸 건수와 개별 기록 처리 시간을 구분한다. 대기열을 잠근 동안 인출 순번과 점유량을 함께 기록해 시각이 같은 관측도 순서를 대조한다. 기록 스레드가 대기하는 동안 대기열이 여러 번 찼다면 마지막으로 384건에서 383건이 된 시각과 스레드가 여유를 확인한 시각을 비교한다. 종료 요청만으로 대기를 벗어난 경우 재개 지연을 계산하지 않는다. [자체 시험 재생](VALIDATION.md#diagnostic-event-consumption-on-2026-12-16)은 실제 대기 구간과 겹친 소비 시간만 집계한다.

[이벤트 기록 시간](ARCHITECTURE.md#recording-a-diagnostic-event)은 준비, 상태와 감시 목록 확인, 필터, 링 버퍼 저장, 로그 처리, 출력 요청, 반환으로 나눈다. 실행하지 않은 구간은 표본에서 제외하고, 측정값이 0인 구간은 포함한다. 종료 요청 뒤 열린 파일이 있으면 계속 기록한다. 로그 잠금 안에서 새 파일을 열 수 없고 기존 파일도 없음을 확인한 경우에만 직렬화를 생략한다. [고정 입력 대조](COMMAND_REFERENCE.md#measure-event-recording)에서 로그를 켜고 끈 경우의 순서와 보존 결과를 비교한다. 파일을 닫은 뒤 다시 읽은 결과와 강제 종료 후의 내구성은 별도 검증 대상이다. 개별 이벤트 기록 도중에는 소비 예산을 다시 검사하지 않는다.

[진단 소비 호출 사이 시간](ARCHITECTURE.md#time-between-diagnostic-drains)은 앞 호출의 통계 반영과 상태 보고, 호출자 작업, 다음 호출 진입으로 나눠 다음 호출의 단계에 집계한다. 게시 통계 여섯 개는 잠금 안에서 같은 시점에 복사하고 잠금을 푼 뒤 직렬화한다. 생산자 대기열은 별도 시점에 읽는다. 마지막 상태 보고서는 자신의 작성 시간을 포함할 수 없으므로 자체 시험에서 따로 확인한다. [원본 재생](COMMAND_REFERENCE.md#replay-time-between-drains)에서는 페이지 기록 스레드가 대기한 구간과 실제로 겹친 시간만 더한다. 관측하지 않은 구간은 별도로 남기고, 요청 시작부터 최초 읽기와 파일 닫기까지의 시간도 대조한다. 보관한 바이트를 재사용한 경우 최초 읽기 시간을 새로 부여하지 않는다.

[이미지 비교 전 진단 처리 시험](ARCHITECTURE.md#diagnostic-work-before-an-image-comparison)은 페이지 128·256·384건을 기록한 뒤 이미지 비교 직전에 대기열을 한 번 처리하는 효과와 시험 호출자의 1ms 대기 방식을 네 조건으로 나눠 비교한다. 첫 이미지는 기록 스레드 시작 전의 대조로 유지한다. 처리한 이벤트 수와 대기열 깊이, 기록 대기와 이미지 비교가 겹친 시간, 읽기 완료부터 페이지 파일 닫기까지의 지연을 확인한다. 이미지의 첫 읽기와 게시까지의 시간은 해당 페이지 기록 완료와 실제 처리 판단 시점 양쪽에서 잰다. [혼합 부하 결과](VALIDATION.md#image-drain-comparison-on-2026-12-16)를 실제 수집기 정책에 적용하기 전에는 다른 작업의 재방문 간격과 유실도 검증한다.

[분석 작업의 준비 구간](ARCHITECTURE.md#observed-ready-intervals)은 스케줄러가 처리 가능 상태를 처음 확인한 때부터 첫 호출까지의 대기와 같은 준비 구간의 재호출 간격을 나눠 기록한다. 처리할 일이 사라지거나 필요한 소스가 없으면 구간을 닫는다. 호출 전에 끝난 구간과 아직 기다리는 구간도 분모에 남긴다. 실패하거나 아무것도 처리하지 못한 호출은 시도 횟수에 포함한다. [자체 입력 재생](COMMAND_REFERENCE.md#replay-analysis-turns)에서 진단 이벤트의 실제 인출, 이미지의 첫 읽기와 게시, 페이지 저장을 별도로 대조한다. 준비 여부를 확인하는 사이에 대기열이 비었다가 다시 찬 경우는 구별할 수 없다.

메타데이터와 파일 내용 준비 대기열은 각각 작업자 두 명과 결과 보관 자리 네 개를 사용한다. 실행 중인 요청과 준비된 결과가 같은 자리를 쓴다. [작업자 알림](ARCHITECTURE.md#preparation-worker-notifications)은 대기 중인 요청을 시작할 수 있을 때 보낸다. 결과 게시로는 자리가 나지 않으므로 분석 스레드에만 알린다. 동시에 두 자리가 비면 작업자 둘 다 재개할 수 있어야 한다. 종료와 오류가 발생하면 대기 중인 작업자를 모두 깨운다.

[혼합 부하에서 메타데이터 반영 시간](VALIDATION.md#preparation-worker-signals-on-2026-12-17)은 인출 함수 복귀, 대상과 작업 회차 대조, 처리 결과 집계, 메타데이터와 비교 범위 반영, 파일 요청 조건 확인과 제출로 나눠 측정한다. 진단 이벤트를 처리하던 중이면 반영이 끝난 뒤 준비 구간에 남은 시간도 별도로 기록한다. 작업자 알림을 보낸 횟수와 실제로 스레드가 깨어난 횟수는 구분한다.

[이미지 준비 시간](ARCHITECTURE.md#image-preparation-and-delivery)은 메타데이터와 파일 내용 각각에 대해 대기열 진입부터 작업 시작, 준비 완료, 결과 게시, 인출까지 나눠 합산한다. 실패 결과를 가져온 횟수와 준비에 성공한 결과를 가져온 횟수를 구분한다. 가져오기 전에 만료되거나 폐기된 결과는 인출에 포함하지 않는다. [혼합 부하 시험](COMMAND_REFERENCE.md#compare-image-preparation)은 준비 중 다른 입력을 처리하는 조건에서도 페이지 기록 완료부터 이미지 첫 읽기와 증거 게시까지의 전체 지연을 대조한다. 일반 이미지 기록 두 건이 모두 처리 중이면 시험 호출자는 자리가 날 때까지 다음 비교를 미루고 그 대기도 지연에 포함한다.

[분석 스레드의 유휴 대기](ARCHITECTURE.md#analysis-work-during-idle-waits) 중 파일 준비가 끝나면 다음 탐색 시각까지 남은 시간 안에서 분석을 한 번 더 진행할 수 있다. 기존 작업 순서와 소스 확인, 이미지 처리 시각을 지킨다. 이미 인출했거나 만료된 결과만 남았으면 실행하지 않는다. 알림을 받은 횟수와 분석을 시작한 횟수, 실제 첫 읽기까지의 시간은 [자체 입력 시험](COMMAND_REFERENCE.md#check-analysis-idle-wakeups)에서 구분한다. 실행 중인 작업이 시간을 넘길 수 있으므로 실제 반환 시각과 초과 횟수를 함께 본다.

[혼합 부하 시험](COMMAND_REFERENCE.md#compare-notifications-under-load)에서는 새 작업을 정규 차례에만 넣는다. 대기 중 추가 분석이 파일 준비 결과를 인출해도 이미지 읽기는 더 늦은 차례에 시작할 수 있다. 준비의 각 단계, 첫 읽기까지 걸린 시간, 정규 차례로 돌아온 시각, 대기 중 인출한 이벤트와 종료 때 남은 이벤트를 따로 기록한다. [관측한 지연](VALIDATION.md#file-notifications-under-load-on-2026-12-16)을 읽을 때 시험 입력과 실제 수집기의 차이를 유지한다.

[진단 이벤트 처리 중 파일 본문 요청](COMMAND_REFERENCE.md#compare-content-submission-times) 시험은 알림을 켠 두 조건에서 메타데이터를 받은 시점부터 본문 요청과 첫 페이지 읽기까지를 구분한다. 비교 결과를 기록할 이미지에 한해 해당 요청 번호와 작업 세대가 일치하고, 비교 시각과 재시도 조건을 만족하며, 본문 큐가 비어 있고 기록 공간과 처리 시간이 남았을 때만 요청을 앞당긴다. 실제 비교와 대상 읽기는 기존 순서를 따른다. 파일 쓰기 제한이 일찍 시작될 수 있으므로 [측정 결과](VALIDATION.md#content-requests-during-drains-on-2026-12-16)와 함께 보관 시간과 종료 시 정리도 확인한다.

[분석 스레드 대기](COMMAND_REFERENCE.md#inspect-analysis-waits)는 기다리기로 결정한 시점부터 남은 시간을 계산하며, 조건 변수 호출 전에 이미 종료 시각을 지났으면 바로 상태를 다시 확인한다. 정규 확인 간격을 해석할 때는 대기 진입 전 지연, 호출에서 돌아올 때까지의 시간, 처리에 쓴 시간과 종료 시 남은 이벤트 수를 구분한다. [혼합 부하 대조](VALIDATION.md#analysis-wait-deadlines-on-2026-12-16)에서 확인한 복귀 지연에는 다시 실행되기까지의 시간과 잠금 획득 시간이 포함될 수 있다. 이 관측만으로 원인을 특정할 수 없다.

페이지 기록 스레드는 [큐 깊이가 384건 아래로 내려가거나 중지 요청이 들어올 때까지](ARCHITECTURE.md#page-writer-pressure) 기다린다. 대기 등록 전과 깨어날 때마다 같은 잠금 안에서 중지 여부와 현재 깊이를 다시 확인한다. 그사이 큐가 다시 차면 기다리고, 중지하면 빈자리가 생겼다는 기록을 남기지 않는다. 재개 직후의 삽입 결과는 별도로 확인한다. [페이지별 대기 기록](COMMAND_REFERENCE.md#inspect-writer-waits-by-page)에서 첫 빈자리까지의 시간, 다시 찼다가 기준 아래로 내려오기까지의 시간, 마지막으로 기준을 통과한 뒤 기록 스레드가 재개하기까지의 시간을 구분한다.

페이지 기록 스레드가 진단 큐의 빈자리를 기다리기 시작하면 분석 스레드에 한 번 알린다. 분석 스레드는 큐 길이가 512칸 중 384칸 이상이고 대기가 시작된 뒤 한 번도 그 아래로 내려가지 않은 경우에만 이 알림을 사용한다. 파일 준비 알림과 추가 실행 기회를 한 번만 공유하며 기존 실행 순서와 종료 시각을 유지한다. [혼합 부하 시험](VALIDATION.md#page-writer-pressure-on-2026-12-16)은 큐 길이가 처음 383으로 줄어든 시각과 기록 스레드가 작업을 재개한 시각을 구분한다.

이벤트를 기록하기 전의 준비 시간을 시각·식별자 설정, 관측 근거 추가, 분류, 표시 정책 적용, 감시 상태 갱신으로 나눈다. 각 구간에 걸린 시간의 합은 기존 준비 시간과 같아야 한다. [자체 시험](VALIDATION.md#event-preparation-on-2026-12-16)에서는 기록 호출 전후에 해당 스레드의 CPU 시간을 읽고 조회 실패와 변화량 0을 구분한다. 기록 스레드가 기다리는 동안 겹친 시간은 구간마다 따로 계산한다. CPU 시간은 호출 전체에 대해서만 해석한다.

[진단 이벤트 분류](ARCHITECTURE.md#timing-event-classification)에서는 캡처와 발행 이벤트의 분류 필드 세 개를 최근 기록과 화면 출력, JSONL 저장 시점에 복원한다. 생산자가 넣은 분류값은 기록할 때 제거한다. 다른 이벤트는 기존처럼 기록할 때 세 필드를 저장한다. [같은 부하로 비교](VALIDATION.md#classification-during-diagnostic-drains-on-2026-12-20)할 때 두 방식의 시간 기록을 구분하고 보관된 바이트, 누적 작성자 대기와 종료 인출 건수를 대조한다.

[기한을 넘긴 대기](ARCHITECTURE.md#queue-depth-during-a-late-wake)는 대기 진입, 기한, 실제 기상 시각의 진단 큐 길이를 대조한다. 추가 실행에서 인출한 건수를 반영하고 같은 시각에 들어온 이벤트는 최솟값과 최댓값으로 표시한다. 기한과 큐 384건 도달 시각, 기상할 때 확인된 첫 통지를 경계로 구간을 나눈다. 구간마다 실제 작성자 대기와 겹친 시간을 계산한다. [상태 표본을 수집한 실행](VALIDATION.md#queue-depth-during-late-wakes-on-2026-12-20)에서는 같은 구간 안에서 연속으로 성공한 조회만 문맥 전환 횟수 비교에 쓴다. 관측이 비어 있는 시점의 상태는 미확인으로 남긴다.

[추가 처리 시점 비교](BENCHMARK_CORPUS.md#compare-when-to-use-the-extra-turn)에서는 같은 실행 파일에서 진단 큐 통지 기준을 양쪽 모두 128건으로 고정한다. 대기 진입 때 이미 기준을 충족했거나 대기 중 처음 기준에 도달하면 바로 처리하는 방식과 200ms 구간의 중간까지 보류하는 방식을 비교한다. 중지 요청과 처리 가능한 파일·작성자 통지를 우선하며, 한 구간에 추가 처리는 최대 한 번이고 진단 처리 예산은 최대 25ms다. [실측 결과](VALIDATION.md#timing-the-extra-turn-at-depth-128-on-2026-12-20)에서는 실제 보류 여부와 종료 인출 건수, 작성자 대기 및 읽기부터 파일 닫기까지의 시간을 함께 확인한다. 실제 수집기의 기준은 256건으로 유지한다.

이미지 비교 시각이 되기 전에 진단 큐의 빈자리가 필요하면 기록 스레드의 알림만 먼저 확인한다. 이때 파일 알림과 최초 알림 시각은 보존한다. 큐 길이가 이미 기준 아래로 내려갔다면 추가 실행 기회를 쓰지 않는다. 추가 실행 중에도 이미지 비교는 예정 시각부터 허용한다. [혼합 부하 대조](VALIDATION.md#writer-wakeups-before-the-image-sweep-on-2026-12-16)에서는 대기 요청의 종료 시각 전후로 기록 스레드가 기다린 시간, 실제로 빈자리가 생긴 시점, 종료 시 남은 이벤트 수를 구분한다.

[알림 대기와 상태 잠금 복귀](ARCHITECTURE.md#notice-publication-and-return)를 구분한다. 대기에 들어가기 전에 받을 알림을 정하고, 등록 직후 도착한 첫 유효 알림을 보존한다. 상태 잠금을 다시 얻은 뒤에는 그동안 들어온 다른 알림도 함께 확인한다. [혼합 부하 대조](VALIDATION.md#notice-publication-and-return-on-2026-12-17)에서는 게시 시각, 통지 직전, 대기 함수 반환, 상태 잠금 복귀를 기록한다. 기한이 지나 대기에서 나온 뒤 통지를 받았다면 앞선 대기를 해당 통지에 귀속하지 않는다. 추가 실행 횟수와 원래 기한은 유지한다.

[기한을 넘긴 대기 시간](ARCHITECTURE.md#time-past-an-analysis-deadline)은 진입 시 이미 기한이 지난 경우, 알림을 보지 못한 대기, 확인한 첫 알림의 통지 전과 후, 상태 잠금 재획득으로 나눈다. 각 구간에서 기한 뒤의 시간만 합산한다. [페이지 작성자와 겹친 시간](BENCHMARK_CORPUS.md#match-late-analysis-waits-to-writer-delays)은 실제 작성자 대기 구간과 교차하는 부분만 집계한다. [실측 결과](VALIDATION.md#late-analysis-waits-and-writer-delays-on-2026-12-19)에서 상태 조회가 그 구간 안에서 시작하고 끝났을 때만 해당 시점의 스레드 상태를 기록한다. 상태 조회가 없거나 실패한 구간은 미확인으로 남긴다.

[반복 부하 비교](ARCHITECTURE.md#comparing-repeated-pressure-runs)는 같은 조건으로 독립 등록한 기록을 대조한다. 실행마다 읽기 시작부터 파일을 닫을 때까지 걸린 시간으로 페이지 1,024개를 정렬해 1,014번째 페이지를 선택한다. 해당 페이지가 쓰기 차례를 기다린 동안 앞선 페이지와 이미지 작업이 차지한 시간을 확인한다. [두 차례의 16쌍 비교](VALIDATION.md#repeated-pressure-comparisons-on-2026-12-19)에서 얻은 순서별 차이, 같은 빌드의 반복 편차, 한도 초과와 미관측 여부를 함께 보고한다. 반복 측정에서 원본을 재사용하거나 누락된 실행을 다른 쌍으로 대체하지 않는다.

[페이지 플러시와 대기](ARCHITECTURE.md#queued-pages-during-a-flush)는 한 번의 플러시에 걸린 시간과 해당 구간을 기다린 모든 페이지의 대기 시간 합을 구분한다. [저널 처리 구간](ARCHITECTURE.md#journal-work-while-the-p99-page-waited)은 이미지와 매니페스트가 실행별 P99 페이지의 대기와 겹친 부분만 따로 집계한다. 새 세그먼트와 색인 조각을 모두 저장하고 검증한 경우에만 세부 시각을 남긴다. 기존 기록은 확인 가능한 외부 구간을 유지한다. [16쌍 비교](VALIDATION.md#page-flushes-and-journal-work-on-2026-12-19)의 한도 초과와 미측정 항목을 함께 보고한다.

[저널 구성 파일 검증](ARCHITECTURE.md#time-spent-verifying-journal-members)에서는 트랜잭션 검사, 파일 열기, 읽기와 해시 갱신, 문서 검사, 예상값 대조와 카탈로그 확인에 걸린 시간을 구분한다. 이미 핸들을 보유한 참조 파일은 재사용 확인 시간만 기록한다. [비교 시험](VALIDATION.md#journal-member-verification-on-2026-12-19)에서는 전체 구간과 P99 페이지 대기에 겹친 구간을 각각 합산한다. 기존 기록에서 세부 시간을 추정하지 않는다. 파일 변경과 교체를 차단하고 동일 요청의 재시도는 한 번만 반영한다. 세그먼트를 저장하고 재확인한 뒤 색인을 기록하는 순서는 유지한다.

[실행별 P99 페이지의 기한 초과](ARCHITECTURE.md#work-after-the-ranked-page-deadline)는 읽기 시작에 등록한 한도를 더한 시각부터 파일이 닫힐 때까지 측정한다. 큐에 넣기 전, 큐 대기, 해당 페이지의 파일 처리로 나눈다. 대기 중에는 시험의 첫 이미지 준비와 작성자 시작, 선행 페이지·이미지·번들·매니페스트 처리, 진단 큐 대기와 작업 사이의 공백을 구분한다. [두 비교의 재생 결과](VALIDATION.md#work-after-the-p99-deadline-on-2026-12-19)는 같은 시간에 겹친 저널 세부 구간을 상위 작업 시간에 다시 더하지 않는다.

[참조 읽기와 저널 발행](ARCHITECTURE.md#reference-reads-and-journal-publication)에서는 읽은 블록마다 해시를 갱신하고 마지막에 원본을 다시 읽어 바이트와 파일 식별자를 대조한다. 저널은 상위 경로까지 목록 조회와 속성 조회 권한으로 열어 삭제 공유를 차단한 동안만 같은 디렉터리의 재검사를 생략한다. 새 세그먼트와 색인 조각에는 한 번 직렬화한 트랜잭션을 쓴다. 재시도와 복구는 승인된 기록에서 다시 구성한다. [발행 비교](VALIDATION.md#reference-reads-and-journal-publication-on-2026-12-20)에서는 기존 파일 형식과 여섯 한도를 유지한다.

대기 중인 소비 스레드의 [상태와 문맥 전환 횟수](ARCHITECTURE.md#context-switches-during-a-queue-wait)는 소유한 혼합 부하 시험에서만 함께 측정한다. 큐가 절반 찼다는 통지부터 기상까지, 종료 인출 한도를 확인한 대기, 작성자가 빈자리를 기다린 구간과 기한 초과가 겹친 부분을 구분한다. 두 조회가 모두 구간 안에서 끝난 연속 표본끼리만 계수 차이를 계산한다. [비교 결과](VALIDATION.md#consumer-dispatch-during-waits-on-2026-12-19)에는 표본 부족과 조회 실패도 남긴다. 표본 사이의 실행 상태나 지연 원인을 계수 차만으로 확정하지 않는다.

[진단 큐 통지 기준 비교](ARCHITECTURE.md#earlier-notification-in-the-owned-workload)는 같은 실행 파일의 소유 혼합 부하에서 대기 진입 시 재시도와 이후 큐가 차는 통지를 함께 256건에서 128건으로 앞당긴다. 생산자와 소비자가 같은 기준을 사용한다. 인출 횟수와 삽입 직전 깊이를 함께 확인하고, 추가 처리 뒤 다시 쌓인 건수와 대기 진입 때부터 남은 건수를 구분한다. [16쌍의 비교 결과](VALIDATION.md#earlier-queue-notification-on-2026-12-19)는 한 장비에서 측정했다. 실제 수집의 통지 기준, 작성자 대기 해제 조건과 종료 인출 한도는 유지한다.

[일반 폴링 간격](ARCHITECTURE.md#ordinary-poll-gaps-and-wake-times)은 다음 일반 폴링을 시작할 때까지 계산한다. 추가 폴링은 해당 구간에 포함하고 마지막 완료 확인도 보존한다. 개별 대기 기한과 전체 폴링 한도를 구분해 초과한 부분의 통지, 기상 관측, 상태 잠금 복귀와 작성자 대기를 대조한다. [관측을 양쪽에 적용한 비교](VALIDATION.md#poll-gaps-with-consumer-samples-on-2026-12-19)에서는 같은 실행의 해당 구간에 속한 상태와 문맥 전환 표본만 사용한다. 대기에서 복귀하는 코드를 실행한 시각으로 스레드가 실행 가능해진 시각을 단정하지 않는다.

[추가 실행의 마지막 이벤트 기록](ARCHITECTURE.md#dispatch-observations-around-the-last-record)은 인출부터 기록 시작, 기록 호출, 반환부터 인출 처리 종료까지 나눠 확인한다. 혼합 부하의 기록 작업자 대기 시험에서는 분석 스레드의 문맥 전환 횟수를 CPU 시간 조회 전후로 읽는다. 조회 실패와 변화량 0, 과거 기록의 측정값 부재를 구분한다. [문맥 전환 관측](VALIDATION.md#dispatch-around-the-last-record-on-2026-12-17)으로 개별 단계에서 스레드가 실행되지 못한 시간을 확정할 수 없다. 인출 종료 뒤의 이미지 작업 시간과 이미지 작업 선택 뒤의 큐 유입 건수도 별도로 집계한다.

[감시 목록 조회](ARCHITECTURE.md#watch-lists-during-recording)는 이벤트 종류만으로 저장 여부가 확정되면 생략한다. 링 용량은 계속 상태 잠금 아래에서 읽는다. 활성 감시의 쓰기 기록과 감시 ID 부여는 별도로 처리한다. 측정 시 감시 목록을 읽지 않은 경우와 읽는 데 0µs가 걸린 경우를 구분한다.

[캡처와 저장 이벤트](ARCHITECTURE.md#observation-fields-in-the-event-ring)는 수집 시점의 관측값과 생산자가 제공한 필드를 링 버퍼에 보존한다. 최근 이벤트 조회와 화면 출력은 사본에 공통 필드를 채운다. 로그와 파일 내보내기는 기존 키 순서로 두 종류의 필드를 합치고 같은 키에는 생산자 값을 쓴다. 출력 시점에 시각과 대상 정보를 다시 조회하지 않는다. 처리 비용을 비교할 때는 준비 단계와 함께 로그 인코딩, 화면 출력, 기록 호출 전체를 확인한다.

[이벤트 분류 시간](ARCHITECTURE.md#timing-event-classification)은 자체 시험에서 범주 계산과 증거 필드 세 개의 저장으로 나눠 기록한다. 입력에 같은 키가 있어도 분류 결과를 저장하고 다른 키는 보존한다. 네 구간의 합은 기존 분류 시간과 같아야 한다. 기록 작업자의 대기 시간과 겹치는 부분도 대기 건마다 같은 조건을 확인한다. 이전 기록에서 세부 시각을 추정하지 않는다. [두 빌드 비교](VALIDATION.md#event-classification-on-2026-12-17)에는 측정 비용과 스레드가 실행되지 않은 시간도 포함될 수 있다.

[기한 이후의 실행 관측](ARCHITECTURE.md#cycle-samples-during-a-late-wake)은 자체 혼합 부하 시험에서 선택할 수 있다. 별도 관측 스레드가 분석 스레드의 누적 사이클 수를 조회한다. 대기 기한부터 기상까지, 그중 기록 작업자가 기다린 구간, 추가 처리의 마지막 이벤트 기록과 필터 처리 구간을 각각 대조한다. 각 구간 안에 온전히 들어간 연속 조회 두 건이 성공해야 변화 여부를 판정한다. 사이클 수로 경과 시간이나 정확한 문맥 전환 시각을 추정하지 않는다. [같은 빌드에서 관측 유무를 비교](BENCHMARK_CORPUS.md#compare-the-cost-of-cycle-sampling)하고 실제 모니터에는 관측 스레드를 추가하지 않는다.

[같은 시험에서 소비 스레드 상태를 함께 조회](ARCHITECTURE.md#consumer-state-samples-during-a-late-wake)할 수 있다. 사이클 조회와 상태 조회의 시작과 끝을 따로 기록하고 문맥 전환 계수를 사용할 수 있으면 이어서 조회한다. 마지막 조회 뒤에는 5ms 대기를 요청한다. 상태 조회가 기한 이후에 시작해 기상 전에 끝난 경우만 해당 대기에 포함한다. 기상 때 이미 확인한 첫 알림을 기준으로 알림 전후를 구분하고 조회가 알림과 겹치거나 경계에 걸친 경우를 따로 표시한다. 조회에 실패하거나 표본이 없는 대기도 집계한다. [동일 빌드 비교](BENCHMARK_CORPUS.md#compare-cycle-and-state-sampling)에서는 양쪽 모두 사이클을 수집한다. 상태 조회의 비용과 표본 공백을 함께 보고 실행 준비나 대기가 이어진 시간, 지연 원인은 별도 근거가 있을 때만 판정한다.

[상태 조회와 표본 간 대기](ARCHITECTURE.md#time-inside-a-state-observation)는 같은 단조 시계로 잰다. 상태 조회에서는 시스템 요청, 응답 검증·해석, 임시 버퍼 삭제 시간을 분리한다. 표본 사이에는 대기 진입 전, 요청한 5ms, 기한이 지난 뒤 복귀할 때까지, 복귀 후 다음 시도까지의 시간을 구한다. 종료 요청으로 끝난 마지막 대기는 따로 센다. [상세 시각을 요구한 비교](BENCHMARK_CORPUS.md#measure-state-queries-and-sampling-waits)에서 두 조건 중 어느 쪽이든 시각이 누락된 기록은 무효다. 구간 경계에 걸친 조회는 겹친 시간만 합산한다. 이 시간에는 관측 스레드가 실행되지 못한 시간도 포함될 수 있다.

[진단 처리 예산](ARCHITECTURE.md#first-diagnostic-budget-check)은 준비 작업 전에 읽은 단조 시계를 기준으로 계산한다. 파일 내용 요청과 각 진단 이벤트 인출 직전에 같은 시작점에서 경과한 시간을 확인한다. 25ms를 배정했다면 24,999µs에는 인출할 수 있고 25,000µs부터는 새 인출을 시작하지 않는다. 잠금 대기와 이미 시작한 기록은 늦게 끝날 수 있으므로 인출 허용 시각과 큐에서 실제로 꺼낸 시각을 구분한다. 전체 실행 순서와 기한, 단계별 예산 배정은 기존 스케줄러가 맡는다.

[진단 큐 잠금 시각](ARCHITECTURE.md#before-a-diagnostic-removal)은 자체 시험에서 인출을 허용한 뒤 잠금을 요청하기 직전과 획득 직후에 기록한다. 큐가 비어 있으면 두 시각만 남기고 실제 인출과 구분한다. 잠금 요청부터 획득 직후까지는 스레드가 실행되지 못한 시간도 포함하므로 이 구간만으로 경합 시간을 판단할 수 없다. [잠금 구간별 재생](BENCHMARK_CORPUS.md#inspect-diagnostic-lock-timing)에서는 각 구간의 최댓값과 예산 만료를 걸친 마지막 인출을 따로 대조한다.

[저장 작업 선택](ARCHITECTURE.md#when-the-writer-reads-queue-timestamps) 시 일반 순번에는 이미지, 증거 묶음, IRP, 페이지 순서로 각 큐의 길이를 한 번씩 확인한다. 네 번째 순번에는 앞의 세 큐를 살펴보고, 이 중 하나라도 비어 있지 않으면 페이지의 대기 시각도 비교한다. 앞선 작업의 시각이 없거나 현재보다 늦어도 유효한 시각을 가진 페이지가 우선할 수 있다. 매니페스트 저장 전 선택이 취소되면 순번을 유지한다. 상태 보고에서는 모든 큐의 대기 시각을 계속 조사한다.

[페이지 작성자 대기 한도](ARCHITECTURE.md#when-a-writer-wait-exceeds-its-limit)는 페이지별 대기 시간과 한 실행에서 대기한 시간의 합에 각각 적용한다. 첫 대기 관측부터 큐의 빈자리를 확인하고 복귀할 때까지 측정하며 페이지 사이의 처리 시간은 합산에서 뺀다. 한도에 도달한 뒤 실제로 시간이 더 지난 첫 구간과 이후 초과분을 따로 기록한다. [대기 구간 재생](BENCHMARK_CORPUS.md#locate-a-writer-wait-limit)에서 소비자 활동으로 분류되지 않은 시간도 확인 종료, 처리 회차 진입, 작업 선택 등 관측된 경계로 나눈다. 두 한도의 초과 시간은 일부가 겹칠 수 있다.

[평가 회차 사전 등록](ARCHITECTURE.md#registering-a-pressure-comparison)은 실행 전 평가용 계획과 개발용 계획·스냅샷의 역할을 구분해 고정한다. 등록 결과와 해시는 수집 경로 밖에 따로 보관한다. [재생 단계](BENCHMARK_CORPUS.md#register-a-pressure-comparison)에서 회차가 통째로 빠지거나 역할이 바뀌면 비교를 거부한다. 제출된 평가용 스냅샷 안의 실패와 미관측 실행은 계획한 분모에 남긴다. [검증 결과](VALIDATION.md#registered-pressure-comparison-on-2026-12-20)와 별도로 등록 시각과 표본의 독립성을 입증할 근거가 필요하다.

[실행별 기록 대기와 종료 인출 비교](ARCHITECTURE.md#which-events-outlast-a-writer-wait)는 두 한도를 함께 넘긴 실행, 하나만 넘긴 실행, 어느 쪽도 넘기지 않은 실행을 나눈다. 관측하지 못한 실행은 원래 상태로 남긴다. 기록 스레드의 마지막 대기 복귀와 마지막 활성 큐 관측 때 남아 있던 이벤트 중 종료 인출까지 이어진 항목을 계산한다. 페이지 결과와 영수증, 다른 생산자의 이벤트를 구분하고 같은 시각에 관측한 값은 따로 센다. [개발용·등록 표본 재생](VALIDATION.md#writer-waits-and-shutdown-work-on-2026-12-20)에서 두 한도를 함께 넘긴 실행은 없었다. 변경 효과는 여섯 한도와 증거 보존 조건을 고정한 새 등록 표본에서 평가한다.

[대기 잠금 관측](ARCHITECTURE.md#observing-the-notification-and-wait-lock)은 소유한 사용자 모드 시험에서만 켠다. 알림 호출 전후와 소비자의 대기 잠금 획득, 기상 시각을 기록하고 이미 도착한 알림과 상태 잠금 재획득 중에 도착한 알림을 구분한다. 마지막 인출 이후 남은 이벤트 중 128번째와 257번째가 들어온 시각을 마지막 처리 종료, 대기 진입, 기한, 기상과 비교한다. 캡처와 기록 스레드의 중지 요청은 각각 플래그 저장 직전·직후 시각으로 범위를 정한다. [개발용 기록 검증](VALIDATION.md#notification-and-stop-readings-on-2026-12-20)은 실시간 운영 정책이나 기존 등록 결과를 바꾸지 않는다.

[잠금 해제 후의 소비자 관측](ARCHITECTURE.md#consumer-observations-after-the-wait-lock-is-released)에서는 발행자가 대기 잠금을 놓은 직후의 시각과 소비자의 기상 시각을 모두 보존한다. 소비자가 먼저 시각을 기록할 때는 해제 후 기상까지의 시간을 0으로 제한한다. 알림이 도착한 대기와 중지만 기다리는 대기의 기한 초과를 구분한다. 기록 스레드의 누적 대기 한도를 넘긴 부분에 완전히 포함된 상태 조회와 연속으로 성공한 카운터 조회 쌍을 별도로 집계한다. [개발용 표본에서 관측한 실행 준비 상태](VALIDATION.md#consumer-observations-during-late-wakes-on-2026-12-20)만으로 최초 실행 시각이나 지연의 원인을 확정할 수 없다.

[소비자 카운터 관측 범위](ARCHITECTURE.md#counter-coverage-during-a-late-wake)를 계산할 때는 같은 부하에서 상태 조회를 켜고 끈 경우를 나눠 검증한다. 대상 구간 안에 완전히 들어온 연속 조회가 모두 성공해야 앞 조회 종료와 다음 조회 시작 사이의 시간을 센다. 조회 실패, 표본 부재, 수집 한도 도달을 구분하고 가장 긴 미관측 시간도 남긴다. 관측기 자체의 조회 시간과 요청한 대기 주기를 초과한 시간은 같은 구간에서 따로 집계한다. [개발용 비교](VALIDATION.md#consumer-counter-coverage-on-2026-12-20)에서 관측기가 늦게 복귀한 사실만으로 소비자가 늦게 깨어난 원인을 판정하지 않는다.

[소비자 우선순위 비교](ARCHITECTURE.md#consumer-priority-during-the-owned-rotation)는 드라이버를 사용하지 않는 개발용 부하에서만 수행한다. 혼합 부하의 첫 순환 직전부터 완료 확인 직후까지 소비자 스레드에 기본값 또는 한 단계 높은 값을 적용한다. 적용 직후와 완료 시점의 값, 중지 요청 전 복원값과 시각을 검증한다. 두 실행의 순서를 번갈아 바꿔 여섯 한도와 요청별 완료 시간을 함께 비교한다. [32회 관측](VALIDATION.md#consumer-priority-on-2026-12-20)에서 한도를 넘긴 사례가 두 설정 모두에 남아 있어 운영 설정과 등록 평가 판정은 유지한다.

[진단 이벤트 처리에 맞춘 페이지 읽기](ARCHITECTURE.md#pacing-reads-after-a-diagnostic-drain)는 개발용 부하에서만 비교한다. 처음 192페이지는 같은 조건에서 큐에 채운다. 이후 조절 모드에서는 N번째 페이지를 읽기 전에 소비자가 종료 처리 전에 꺼낸 이벤트 수가 `2 × (N − 96)` 이상이 될 때까지 기다린다. 진단 처리가 끝난 뒤에만 누적 인출 수를 알리고 중단 시에는 대기 중인 읽기 작업을 깨워 종료한다. 이 부하에서는 페이지당 두 건과 기타 22건을 합쳐 2,070건이 발생하므로 마지막 읽기 전에 최소 1,856건을 꺼내면 종료 시 최대 214건이 남는다. [같은 부하에서 측정한 결과](VALIDATION.md#page-pacing-on-2026-12-20)를 해석할 때는 읽기 허용 대기, 물리적인 큐 공간 대기, 기록 스레드 대기와 요청별 완료 시간을 구분한다.

[최근 플러시 시간에 따른 읽기 조절](ARCHITECTURE.md#using-recent-flush-times-to-limit-reads)은 같은 개발용 부하에서 인출 수 조건을 유지한다. 기록 스레드는 페이지 파일을 닫은 뒤 완료 수와 한도를 함께 게시한다. 최근 32페이지의 플러시 시간 합계를 마이크로초로 구해 32,000,000을 이 합계로 나눈 몫을 16~112페이지로 제한한다. 32건이 쌓이기 전이나 합계가 0이면 112를 쓴다. 첫 192페이지 이후 적응형에서만 다음 페이지 번호와 게시된 완료 수의 차이가 한도 이하여야 읽기를 허용한다. 대기 중 한도가 줄어들면 최신 값으로 다시 판단한다. [비교 결과](VALIDATION.md#flush-feedback-on-2026-12-20)에는 조절 전 초기 읽기와 조절 대상 읽기의 지연을 나누고 생산자 대기와 요청별 비용을 기록한다.

[기록 시작 전 페이지 수 비교](ARCHITECTURE.md#starting-the-writer-with-fewer-pages)는 혼합 부하에서 첫 묶음을 192페이지 또는 128페이지로 설정한다. 읽기 작업이 큐를 채우고 실제로 대기한 뒤 기록을 시작한다. 두 모드 모두 첫 묶음 이후부터 인출 수와 플러시 시간 조건을 적용한다. 128페이지 모드의 첫 허가에는 인출 66건과 최소 17개의 파일 닫기 완료가 필요하다. 192페이지 모드는 각각 194건과 최소 81개가 필요하다. 짧은 요청은 긴 요청의 첫 128페이지 이상을 기록했고 아직 읽을 페이지가 남아 있을 때 접수한다. [검증 결과](VALIDATION.md#initial-fill-on-2026-12-20)는 두 모드에서 같은 순번의 페이지를 비교하도록 1~128, 129~192, 193~1,024로 나누고 지연, 요청별 완료 시간과 생산자 대기를 함께 기록한다.

[파이프라인 지연 기록](ARCHITECTURE.md#page-and-wait-peaks-in-pipeline-status)은 P09·P16에서 페이지 완료 지연과 분석 소비자의 대기 기한 초과를 구분한다. 비공개 `coverage.pipeline` 이벤트에 일반 처리와 종료 처리별로 읽기 시작부터 닫기까지 가장 오래 걸린 페이지를 기록한다. 그 페이지의 큐 대기 구간과 앞선 플러시가 겹친 시간은 해당 페이지 자체의 플러시와 구분한다. 최근 플러시 512건으로 확인할 수 없거나 시간 순서가 잘못되면 겹친 건수와 시간을 모두 비워 둔다. 분석 대기는 기한을 가장 많이 넘긴 요청의 기한, 알림, 깨어난 시점과 반환 시점을 남긴다. 두 기록은 별도로 집계한다. [재검증](VALIDATION.md#pipeline-delays-on-2026-12-20)에서는 기존 시험의 지연을 복원하고 새 시험의 상태값을 원본과 대조한다. 운영 중 읽기 한도와 알림 정책은 유지한다.

[플러시 구간 비교](ARCHITECTURE.md#checking-a-shorter-flush-window-before-reading)는 첫 128페이지 이후의 읽기 허가 조건을 시험한다. 두 조건 모두 닫기가 끝날 때마다 최근 8건과 32건의 플러시 시간을 계산한다. 대조군은 32건을 기준으로 선행 읽기 한도를 정한다. 비교군은 두 한도 중 작은 값을 쓴다. 분석 측에서 이미 인출한 이벤트 수와 기록 측에서 닫은 페이지 수를 같은 잠금 안에서 다시 확인한 뒤 허가한다. 이전 허가는 취소하지 않는다. [검증](VALIDATION.md#flush-windows-on-2026-12-20)에서는 짧은 구간만으로 대기가 시작된 횟수와 해당 대기의 전체 시간, 요청별 완료 시각 범위, 종료 시 남은 이벤트 수를 함께 비교한다.

[분석 대기 이후의 진행](ARCHITECTURE.md#from-a-wait-return-to-the-next-analysis-poll)은 P09·P16에서 대기 함수가 반환된 뒤 다음 분석 호출에 진입하기까지의 시간을 측정한다. 깨어날 때 알림이 확인된 경우, 확인되지 않은 경우, 진입 시 이미 기한이 지난 경우를 구분한다. 반환 후 다른 대기에 들어갔거나 중지한 경우에는 분석 실행 시간을 배정하지 않는다. 같은 잠금 아래 일반 분석, 유휴 구간의 추가 분석, 재대기, 중지, 시각 오류와 미결 건수를 대조한다. [검증](VALIDATION.md#analysis-progress-after-waits-on-2026-12-20)에서는 원본의 호출 순서를 사용한다. 분석을 호출한 사실만으로 개별 작업이나 증거 처리가 끝났다고 판정하지 않는다.

[페이지 큐 깊이 비교](ARCHITECTURE.md#limiting-the-page-queue-before-the-first-permit)는 P09·P16의 개발용 혼합 부하에서 큐 깊이를 실행 내내 128페이지 또는 16페이지로 유지한다. 두 조건 모두 큐를 채운 뒤 생산자가 실제로 대기하면 기록을 시작한다. 첫 묶음 이후 N번째 읽기에 필요한 인출 수는 `2 × max(0, N − 96)`이다. 96페이지까지는 인출을 요구하지 않고 97번째부터 인출 2건이 필요하다. 플러시 구간 두 개의 한도 중 작은 값은 두 조건 모두 첫 허가부터 적용한다. 짧은 요청은 긴 요청의 첫 128페이지 이상이 완료된 뒤 읽을 페이지가 남아 있을 때 접수한다. [검증](VALIDATION.md#page-queue-depths-on-2026-12-20)에서는 이전에 지연된 32~128번째 페이지, 이후 페이지, 짧은 요청과 생산자의 총 대기 비용을 구분한다.

[첫 이미지 처리와 쓰기 시작 순서 비교](ARCHITECTURE.md#launching-the-writer-before-the-first-image)는 P09·P16의 개발용 혼합 부하에서 생산자가 가득 찬 큐를 기다리는 것을 확인한 뒤 두 작업의 순서를 바꾼다. 각 쌍의 큐 깊이와 허가 조건은 같다. 첫 이미지 호출 중 기록기가 페이지를 처리한 시간과 이 구간 안에서 닫은 페이지 수를 원본 시각으로 검산한다. 양 끝 시각에 닫힌 페이지는 개수에서 제외한다. [검증](VALIDATION.md#writer-launch-order-on-2026-12-20)에서는 초기 큐의 마지막 페이지를 넣은 시점을 기준으로 페이지 닫기, 첫 매니페스트와 증거 묶음 발행, 첫 분석 폴링 및 짧은 요청의 접수 시점을 비교한다.

[분석 호출 이후의 작업](ARCHITECTURE.md#work-after-analysis-poll-entry)은 P09·P16의 일반 호출과 유휴 구간 추가 호출을 구분한다. 호출 진입부터 첫 처리 함수 실행, 진단 큐 처리 진입, 첫 인출 이벤트 기록 시작까지의 시간을 따로 집계한다. 실행할 단계가 없거나 진단 큐를 처리하지 않은 경우, 진단 큐에 진입했지만 기록을 시작하지 않은 경우를 구분한다. 중지·예외·시각 오류가 발생한 호출은 최대 지연 계산에서 제외하고 건수를 남긴다. [검증](VALIDATION.md#work-after-poll-entry-on-2026-12-20)에서는 호출 순번을 기준으로 작업을 대조하며 기록 시작과 증거 보존을 별도로 확인한다.

[소비자 대기와 작업 접수 시간](ARCHITECTURE.md#consumer-deadlines-and-admission-time)은 P09·P16의 개발용 시험에서 대기 기한을 넘긴 뒤 조건을 다시 확인할 때까지의 시간과 시험용 이벤트 삽입, 이미지 메타데이터 준비 요청 시간을 구분한다. 기록기 대기와의 교집합은 첫 인출까지만 계산한다. 이후 큐 깊이가 384에서 383으로 내려간 마지막 인출과 기록기 재개까지의 시간을 별도로 더해 원래 대기 시간과 대조한다. [검증](VALIDATION.md#consumer-deadlines-and-admissions-on-2026-12-20)에서는 과거 기록의 관측 범위를 유지하며, 시간대가 겹쳤다는 사실만으로 지연 원인을 단정하지 않는다.

P09·P16의 [읽기 상한 복원](ARCHITECTURE.md#restoring-the-ceiling-at-short-request-completion)은 짧은 요청의 ID와 파일별 오프셋을 대조해 마지막 페이지를 닫은 뒤 상한을 32페이지에서 112페이지로 바꾼다. 기록 스레드는 닫기 수와 플러시 한도를 같은 잠금 안에서 게시한다. 생산자는 허가 직전까지 두 플러시 창과 인출 조건을 확인한다. [개발 시험 36회](VALIDATION.md#restoring-the-read-ceiling-on-2026-12-21)에서 복원 후 나머지 페이지 처리가 112페이지 고정보다 빨랐던 경우는 12묶음 중 2묶음, 32페이지 고정보다 빨랐던 경우는 5묶음이었다. 운영 설정은 유지한다.

P09·P16의 [고정 상한 사전 등록](ARCHITECTURE.md#registering-fixed-read-ceilings)은 개발 기록의 원본 해시와 페이지 전용 및 혼합 부하의 페이지별 시각 기록을 대조해 재사용을 차단한다. 실행 파일, 판독기, 순서, 한도를 정하고 각 시도와 누락을 원래 위치에 보존한다. 중단 후 복구한 기록은 통과할 수 없다. [개발 기록 340건을 제외한 64회 평가](VALIDATION.md#registered-fixed-read-ceilings-on-2026-12-21)에서 32페이지 조건의 두 실행이 폴링 한도를 넘겼다. 두 조건 모두 기록기 대기 표본이 없어 단일 대기 최댓값을 판정할 수 없었다. 운영 설정은 유지한다.

P09·P16의 [일반 폴링 구간 분석](ARCHITECTURE.md#replaying-registered-poll-intervals)은 두 일반 폴링 사이에 추가 폴링과 소비자 작업을 포함한다. 대기 기한을 기준으로 대기 진입부터 깨어남을 관측할 때까지와 상태 잠금을 다시 얻을 때까지를 구분한다. [507개 구간 재생](VALIDATION.md#registered-poll-intervals-on-2026-12-21)에서 1초를 넘긴 두 구간의 초과 시간 230,574μs 중 230,566μs가 마지막 대기에서 깨어남을 관측하기 전에 지났다. 두 건 모두 세 번째 위치의 32페이지 조건에서 발생했다.

P09·P16의 [위치별 상한 비교](ARCHITECTURE.md#balancing-both-ceilings-across-block-positions)는 두 시험의 시작 순서를 반대로 잡고 네 번의 실행마다 순서를 바꾼다. 같은 위치끼리 비교할 때도 누락된 실행을 다른 실행으로 대체하지 않는다. [이전 404건을 제외한 새 시험 64회](VALIDATION.md#balanced-read-ceilings-on-2026-12-21) 중 112페이지 상한을 네 번째 위치에 둔 한 실행에서 폴링 간격이 1초를 넘겼다. 위치가 같은 32쌍을 비교한 결과, 32페이지 상한에서 가장 느린 페이지의 지연은 24쌍에서 줄었고 전체 처리 시간은 23쌍에서 늘었다.

초기 128페이지와 읽기 허가 조건으로 인해 이 부하의 큐 깊이는 시작 구간 278개, 이후 214개를 넘을 수 없다. 기록기 대기 기준은 384개다. 개별 대기는 미측정으로 남겨 두고 등록한 여섯 한도와 운영 설정을 유지한다.

P09·P16의 [큐 깊이와 기록기 대기 검증](ARCHITECTURE.md#verifying-diagnostic-queue-depth-and-writer-waits)은 잠금 안에서 기록한 깊이와 누적 인출 수로 삽입·인출 순서를 복원한다. 같은 시각의 관측도 순서를 대조한다. 기록기의 대기 시작과 첫 인출, 깊이가 처음과 마지막으로 384개 아래로 내려간 시각, 재개 시각을 구분한다. 대기가 가능한 상한과 실제 대기 관측을 별도로 기록한다.

[원본 468건 재생](VALIDATION.md#queue-depth-and-writer-waits-on-2026-12-21)에서 388회는 구조상 대기할 수 없었다. 28회에서 대기 56건이 관측됐다. 개별 한도를 초과한 3건 모두 첫 인출 전에 이미 250ms를 넘었다. 개발 자료에서 관측한 대기로 등록 시험의 빈 항목을 채우지 않는다.

P09·P16의 [인위적 대기 없는 읽기 상한 비교](ARCHITECTURE.md#read-ceilings-without-added-writer-waits)에서는 112페이지와 32페이지에 같은 플러시 창과 인출 조건을 적용한다. 허가 요청 시 고정 상한만 걸린 경우를 집계한다. 첫 읽기부터 짧은 요청의 제출 시작까지, 제출 시작부터 그 요청의 마지막 페이지 닫기까지, 그 뒤 전체 페이지 닫기까지를 나누어 측정한다. [개발 시험 16쌍](VALIDATION.md#read-ceilings-without-added-waits-on-2026-12-20)에서 양쪽 모두 여섯 한도를 지켰다. 32페이지 상한에서는 짧은 요청이 10쌍에서 일찍 끝났으나 나머지 페이지 처리가 12쌍에서 더 오래 걸렸다. 운영 설정은 유지한다.

P09·P16의 [네 가지 읽기 상한 비교](ARCHITECTURE.md#comparing-four-read-ceilings)는 16·32·48·112페이지를 순서가 다른 네 묶음으로 배치한다. 한 주기 안에서 각 상한은 네 순서에 한 번씩 등장하고, 묶음 안에서 다른 상한 바로 뒤에 한 번씩 등장한다. 큐에 128번째 페이지가 들어간 뒤 첫 이미지 읽기까지의 지연을 후속 이미지 세 건의 한도와 구분한다. [두 주기 32회](VALIDATION.md#four-read-ceilings-on-2026-12-20)에서 32페이지만 8회 모두 여섯 한도를 지켰다. 실제 대기 길이가 달랐고 짧은 요청은 16페이지보다 5개 묶음에서 늦게 끝났다. 운영 설정은 유지하고 인위적인 쓰기 대기 없이 32페이지와 112페이지를 다시 비교한다.

[쓰기 지연과 읽기 상한](ARCHITECTURE.md#bounding-reads-while-the-writer-pauses)을 비교하는 P09·P16 시험에서는 첫 128페이지와 작업 순서를 고정한다. 그 뒤 쓰기 작업자가 닫기를 보고한 페이지 수를 기준으로 추가 읽기를 제한한다. 실제 플러시와 별도로 쓰기 작업자를 여덟 차례 멈추고, 이 대기가 페이지 초과 시간과 짧은 요청의 각 구간에 얼마나 겹치는지 측정한다. [개발 시험 8쌍](VALIDATION.md#read-ceilings-during-writer-pauses-on-2026-12-20)에서 상한을 112페이지에서 16페이지로 낮추자 모든 쌍에서 최장 페이지 지연이 줄었고 5쌍에서는 짧은 요청이 더 늦게 끝났다. 운영 설정은 유지한다.

[페이지 닫기 지연과 소비자 대기](ARCHITECTURE.md#page-closure-and-consumer-waits)는 P09·P16에서 페이지별 초과 시간의 합과 한 페이지 이상이 지연된 실제 경과 시간을 구분한다. 같은 시각에 여러 페이지가 2초 한도를 넘겼을 때 경과 시간에는 한 번만 반영한다. [개발용 기록 224건](VALIDATION.md#page-closure-and-consumer-waits-on-2026-12-20)에서 페이지 전용 대조군과 혼합 부하 모두 플러시와 겹치는 지연이 관측됐다. 대조군은 진단에만 사용하고 여섯 한도는 혼합 부하에서 판정한다.

[이미지 내용 준비 풀의 만료 확인](ARCHITECTURE.md#content-worker-expiry-checks)은 P09·P16에서 유휴 작업자의 반복 대기를 줄인다. 가장 먼저 만료되는 결과까지 남은 시간을 사용하며 처리 중인 작업이 있으면 최대 100ms 뒤에 다시 확인하도록 설정한다. 빈 풀의 확인 간격과 결과 보관 기간은 최대 5초로 설정한다. [개발용 비교](VALIDATION.md#content-worker-expiry-on-2026-12-20)에서는 두 빌드 모두 16건 중 10건이 한도를 넘겼다. 페이지 닫기 지연은 이미지 준비가 없는 대조군에서도 관측돼 별도 검증이 필요하다. 소비자 대기 정책과 여섯 한도는 유지한다.

[개발용 기록과 평가용 기록의 중복 검사](ARCHITECTURE.md#checking-for-reused-pressure-recordings)는 등록한 계획과 스냅샷을 검증한 뒤 혼합 부하에서 1,024개 페이지의 읽기 시작·배정·닫기 시각을 순서대로 대조한다. 같은 시각열이 다시 나오면 비교를 중단한다. 개발용 실행의 명시된 실패는 해당 회차에 남기고 평가의 분모와 판정은 평가용 실행만으로 계산한다. [기존 자료를 이용한 대조 시험](VALIDATION.md#development-recording-checks-on-2026-12-20)은 검사 동작을 확인한다. 실제 독립성은 평가 전에 분리한 부하와 정답, 실행 이력으로 따로 입증해야 한다.

[기한을 넘긴 요청별 큐 대기](ARCHITECTURE.md#overdue-queue-time-by-request)는 페이지를 읽기 시작한 시점과 등록한 한도를 기준으로 계산한다. 두 요청 중 하나만 기다린 시간과 둘 다 기다린 시간을 분리한다. 같은 요청의 여러 페이지가 동시에 기다려도 해당 구간은 한 번만 센다. 앞서 처리하던 페이지의 플러시와 겹친 구간은 그 페이지가 속한 요청별로 나눈다. [기록 스레드의 작업별 시간](ARCHITECTURE.md#writer-phases-during-an-overdue-wait)은 대기 중인 요청 조합별로 합산한다. 각 조합의 합은 해당 구간 길이와, 각 작업의 합은 중복을 제외한 원래 작업 시간과 일치해야 한다. 보고 중 소비자를 기다린 시간은 따로 센다. [작업 사이 간격](VALIDATION.md#writer-phases-during-overdue-waits-on-2026-12-20)만으로 스레드의 실행 상태를 판단할 수 없다. [두 회차 재생 결과](VALIDATION.md#overdue-queues-by-request-on-2026-12-20)는 페이지별 대기 합계, 중복을 제외한 시간, 기한을 넘긴 페이지 수를 구분한다.

[이미지 준비 작업자 두 명의 실행 기록](ARCHITECTURE.md#preparation-worker-activity-during-capture)을 같은 요청의 전달 시각과 연결한다. 두 조건 모두 전달 시각을 기록하고 한쪽의 혼합 부하에서만 스레드별 CPU 시간과 사이클을 읽는다. 잠금 해제 직전부터 대기 반환까지의 구간 안에서 조회를 시작하고 끝낸 표본이 두 개 이상일 때만 해당 지표의 차이를 계산한다. 실패한 조회와 표본 부족은 0과 구분한다. [검증 결과](VALIDATION.md#preparation-worker-activity-on-2026-12-20)에 첫 요청과 이후 요청의 표본 수, 두 조회 사이의 경과 시간, 계측에 따른 차이를 기록한다. 이 값만으로 잠금 대기 시간이나 알림으로 깨어난 스레드를 단정할 수 없다.

[이미지 준비 작업자에게 요청이 전달되는 시간](ARCHITECTURE.md#preparation-worker-delivery-during-capture)은 혼합 부하의 메타데이터·콘텐츠 준비 요청 네 건씩을 대상으로 잰다. 요청 번호와 에피소드로 알림 전후, 잠금 해제 직전, 대기 반환, 인출 절차 진입, 작업 시작 시각을 연결한다. 작업자의 최초 실행과 대기 등록 시점도 확인한다. 기존 집계와 일치하지 않거나 일부가 누락된 실행은 쌍별 비교에서 제외한다. [검증 결과](VALIDATION.md#preparation-worker-delivery-on-2026-12-20)는 첫 배정 전 페이지 대기와 두 초기 요청이 겹친 시간, 계측 유무와 실행 순서에 따른 차이를 함께 제시한다. 알림이 깨운 작업자나 운영체제의 스케줄링 사유를 이 시각만으로 추정하지 않는다.

[기록 스레드의 실행 시간](ARCHITECTURE.md#writer-cpu-time-during-capture)은 같은 실행 파일의 두 조건에서 비교한다. 대기 구간 200ms와 큐 한도 384페이지를 유지한다. 계측을 켠 혼합 부하에서만 기록 스레드가 페이지 플러시, 이미지, 증거 묶음, 매니페스트 작업 전후에 CPU 시간과 사이클을 읽는다. 조회에 실패한 값은 누락으로 남긴다. [결과](VALIDATION.md#writer-cpu-time-during-capture-on-2026-12-20)는 계측 유무에 따른 지연과 여섯 한도 판정을 함께 보여 준다. 페이지 대기 경계에 걸치는 작업은 겹친 시간만 집계한다. CPU 시간으로 설명되지 않는 구간의 원인은 추가 근거가 있을 때까지 미상으로 둔다.

[저장 중 유휴 대기 구간 비교](ARCHITECTURE.md#idle-window-length-during-writing)는 두 요청의 등록 조건과 큐 한도 384페이지를 유지하고 혼합 부하에서만 대기 구간을 200ms와 100ms로 바꾼다. 이미지 준비 확인은 구간 시작 50ms 뒤부터 허용하고 추가 처리는 구간당 최대 한 번으로 제한한다. [검증 결과](VALIDATION.md#idle-windows-during-writing-on-2026-12-20)에는 정규·추가 처리 횟수와 경과 시간, 생산자와 기록 스레드의 대기, 종료 시 남은 진단 이벤트, 두 요청의 지연과 여섯 한도 판정을 함께 기록한다.

[저장 중 등록과 큐 한도 비교](ARCHITECTURE.md#capture-queue-depth-during-writing)는 긴 요청의 페이지를 128개 이상 저장한 것을 처음 확인한 정규 처리 시점에 양쪽 모두 짧은 요청을 등록한다. 혼합 부하의 생산자 대기 기준만 384페이지와 192페이지로 바꾼다. 기록을 재생할 때는 계획에 지정한 한도로 초기 큐가 찼는지 확인하고, 등록 전후의 진행량을 같은 한도로 검증한다. [결과](VALIDATION.md#capture-depth-during-writing-on-2026-12-20)에는 생산자 대기와 두 요청의 등록부터 파일 닫기까지의 시간, 여섯 성능 한도의 판정과 거부·미관측 건수를 함께 남긴다.

[마지막 페이지 앞에서 처리한 작업](ARCHITECTURE.md#work-while-a-final-page-waits)은 페이지 저장, 플러시, 이미지, 증거 묶음, 매니페스트별로 측정한다. 큐 대기 중 시작해서 끝난 작업의 건수와 건당 평균 시간을 구분하고 진입 시 이미 진행 중이던 작업은 겹친 시간만 별도로 센다. 플러시는 페이지 처리 시간에 포함된다. 한쪽에서 건당 평균을 구할 수 없으면 [비교 결과](VALIDATION.md#work-ahead-of-final-pages-on-2026-12-20)에 해당 건수와 측정한 시간을 남기고 평균 차이는 미정으로 둔다.

[요청별 마지막 페이지 분석](ARCHITECTURE.md#closing-the-last-page-of-a-request)은 긴 요청과 짧은 요청 각각의 등록 구간에서 마지막 페이지 읽기 시작까지 걸린 시간과 그 뒤 파일을 닫기까지 걸린 시간을 구분한다. 앞선 페이지를 처리하던 기록 스레드가 진단 큐의 빈자리를 기다린 시간은 실제로 겹친 구간만 센다. 마지막 파일을 더 늦게 닫았는지 판단할 때는 등록 시각의 오차 범위를 양쪽에 적용한다. [검증 결과](VALIDATION.md#final-pages-by-request-on-2026-12-20)와 함께 거부·미관측 건수와 기존 여섯 한도의 판정을 보존한다.

[저장 중 짧은 요청 등록](ARCHITECTURE.md#a-short-request-while-pages-are-being-saved)은 긴 요청의 페이지를 128개 이상 저장한 것을 처음 확인한 정규 처리 시점에 짧은 요청을 등록한다. 등록 전후의 읽기 수, 큐 깊이, 저장 완료 수, 생산자 대기 횟수를 표본별 시간 범위와 함께 보존한다. 실제 수집 ID와 등록 순번을 구분하고 등록 호출 도중 시작한 읽기는 양쪽 요청별로 집계한다. [두 회차의 비교](VALIDATION.md#short-requests-during-writing-on-2026-12-20)는 첫 큐 포화 시점에 등록한 조건과 같은 여섯 한도를 적용한다.

[수집 도중 짧은 요청 등록](ARCHITECTURE.md#a-short-request-during-a-long-capture)은 960페이지와 64페이지를 같은 순서로 요청하되 짧은 요청의 등록 시점을 바꾼다. 작업자 시작 전과 긴 요청이 큐를 채운 뒤를 비교한다. 후자는 384페이지의 읽기와 큐 진입, 생산자 대기를 모두 확인한다. 짧은 요청의 등록 시각을 기준으로 첫 읽기와 긴 요청의 다음 읽기까지 지연을 함께 측정한다. 긴 요청의 연속 두 읽기 사이에 걸린 시간은 별도 기록한다. [비교 결과](VALIDATION.md#short-request-arrival-on-2026-12-20)에는 요청별 거부와 미관측 건수를 구분하고 기존 여섯 한도를 유지한다.

[요청별 수집 지연 측정](ARCHITECTURE.md#service-across-capture-requests)은 같은 실행 파일과 페이지 1,024개로 요청 한 건과 네 건을 비교한다. 모든 요청을 작업자 시작 전에 등록한다. 등록 호출 전후 시각을 이용해 요청별 첫 읽기와 마지막 파일 닫기까지의 지연 범위를 계산한다. 실제 페이지 순서와 같은 요청의 연속 두 읽기 사이에 걸린 최장 시간, 그동안 처리한 다른 요청의 페이지 수를 기록한다. [두 회차의 검증 결과](VALIDATION.md#capture-request-service-on-2026-12-20)에는 요청별 순회 완료 이벤트와 미관측 요청을 따로 집계한다. 기존 여섯 한도와 페이지 저장 절차를 유지한다.

[작성자 누적 대기와 종료 처리 대조](ARCHITECTURE.md#which-events-survive-a-writer-wait-limit)는 누적 대기 한도를 처음 넘긴 구간과 종료 시 인출한 이벤트를 FIFO 순번으로 연결한다. 대기 시작과 재개 때의 잠금 내 관측값으로 유입 건수의 범위를 정하고 유입 시각이 있으면 범위를 좁힌다. 같은 시각에 기록돼 순서를 확정할 수 없는 이벤트와 관측하지 못한 실행은 따로 집계한다. [저장된 두 회차의 결과](VALIDATION.md#shutdown-events-after-writer-limits-on-2026-12-20)에서 한도 초과의 동시 발생과 동일 이벤트의 잔류를 구분한다.

[페이지 큐 한도 비교](ARCHITECTURE.md#capture-queue-limit-in-the-pressure-fixture)는 혼합 부하 시험에서 생산자가 기다리기 시작하는 페이지 수를 384개와 192개로 바꾼다. 양쪽 모두 진단 큐가 128건에 이르면 즉시 처리하고 소비자 표본 수집은 끈다. [같은 실행 파일로 측정한 결과](VALIDATION.md#capture-queue-limits-on-2026-12-20)에는 큐 대기와 생산자 대기, 첫 읽기부터 마지막 읽기와 파일 닫기까지의 경과를 함께 남긴다. 실제 수집기의 대기 기준과 기존 여섯 판정 한도는 유지한다.

[페이지 저장 공간 기록](ARCHITECTURE.md#space-on-the-page-volume)은 혼합 부하 시험에서 페이지를 쓰는 디렉터리를 기준으로 작업 전후의 가용 바이트와 볼륨 전체의 여유 바이트를 함께 남긴다. 한쪽의 조회가 실패해도 다른 쪽 값은 보존한다. 관측 누락과 실제 0을 구별하고 공간 수치만 바뀐 원본으로 실행 횟수를 늘릴 수 없게 한다. [같은 부하의 두 비교](VALIDATION.md#page-volume-observations-on-2026-12-20)는 저장 환경에 따른 한계와 실행 순서를 함께 보고한다.

[페이지 저장 지연 분석](ARCHITECTURE.md#earlier-flushes-and-late-pages)은 읽기 시작부터 파일 닫기까지 등록 한도를 넘긴 페이지를 대상으로 한다. 큐에 들어온 시점부터 인출까지의 대기와 그중 기한을 넘긴 구간을 나눠 본다. 각 작업과 겹친 페이지 수를 세고 선행 플러시별로 한 페이지 이상 기다린 경과 시간과 페이지별 대기 합계를 구분한다. [반복 비교 결과](VALIDATION.md#earlier-flushes-across-late-pages-on-2026-12-20)는 플러시 정책을 바꿨을 때의 개선 폭을 보장하지 않는다.

[관측 부하 비교](BENCHMARK_CORPUS.md#compare-consumer-sampling-at-depth-128)에서는 같은 실행 파일에서 진단 큐 기준을 128건으로 고정하고 두 조건 모두 즉시 처리한다. 한쪽에서만 5ms 주기로 소비자의 사이클과 스레드 상태, 문맥 전환을 기록한다. 관측을 끈 쪽의 표본은 미측정으로 남긴다. [등록한 한도와 실행 순서별 차이](VALIDATION.md#consumer-sampling-at-depth-128-on-2026-12-20)를 함께 확인하고 한쪽의 상태 표본으로 다른 실행의 지연 원인을 추정하지 않는다.

[첫 인출 전 한도 초과 구간](ARCHITECTURE.md#writer-limits-before-the-first-removal)은 페이지별 한도와 누적 한도를 따로 적용한다. 누적 한도에는 앞선 작성자 대기의 복귀까지 걸린 시간 전부를 반영한다. 각 대기의 초과분을 첫 인출 전, 마지막 기준 하향 통과까지, 작성자 복귀까지로 나눈다. [재생 결과](BENCHMARK_CORPUS.md#inspect-overruns-before-the-first-removal)에서 통지와 기상 시각을 대기 시작에 맞춰 본다. 대기 전에 큐 채움 통지가 발생한 경우와 해당 작성자 통지로 시작한 구간을 구분한다. 소비자 상태와 문맥 전환은 같은 실행에서 해당 초과 구간 안에 들어온 표본만 사용한다.

[작성자 대기 직전의 큐 유입](ARCHITECTURE.md#arrivals-at-the-writer-threshold)은 잠금 안에서 관측한 인출 건수와 큐 길이의 합으로 확인한다. 대기 시작 전에 큐가 383건에서 384건으로 올라간 마지막 삽입과 그 뒤의 삽입을 구분한다. 대기 중에 별도 작업자가 넣은 순회 결과는 이벤트 순서로 찾는다. [유입 순서 재생](BENCHMARK_CORPUS.md#identify-arrivals-before-a-writer-wait)에서는 첫 인출을 허용한 시각, 잠금 요청, 획득 관측과 같은 시각의 삽입을 별도로 센다. 작성자 대기가 시작된 뒤 첫 인출과 마지막 기준 하향 통과가 다른 묶음에 속하는지도 확인한다.

[예산이 끝났을 때의 진단 큐](ARCHITECTURE.md#when-the-diagnostic-budget-expires)는 만료 시각보다 먼저 삽입된 건수에서 그 전에 실제로 꺼낸 건수를 뺀 값으로 본다. 같은 시각의 삽입과 인출은 따로 센다. 정규 처리와 추가 처리를 구분하고, 예산 만료부터 다음 인출을 거부한 시각까지의 경과 시간을 처리 단계별로 나눈다. 잠금 해제 뒤 첫 시각을 읽기 전에 다른 작업자가 삽입했다면 그 이후 경과 시간만 잠금 해제 뒤의 하한으로 인정한다. [종료 시 남은 이벤트와 비교](BENCHMARK_CORPUS.md#inspect-diagnostic-budget-expiry)할 때는 등록된 한도를 유지한다. 인출을 허용한 시각과 대기 기한은 별개로 취급한다.

[종료 인출 한도와 비교](ARCHITECTURE.md#shutdown-limit-during-an-end-wait)할 때는 시험에 등록한 건수를 사용한다. 추가 처리 종료부터 첫 기상까지 큐가 한도를 넘은 구간을 기한 전후로 나눈다. 종료 시 실제로 남은 이벤트 중 처음 한도를 넘긴 이벤트는 삽입 순번으로 별도 확인한다. 삽입 시각이 없으면 미측정으로 남긴다. [종료 시 남은 이벤트](ARCHITECTURE.md#final-survivors-at-the-wait-boundaries)를 마지막 대기 요청의 비교 가능한 기한, 기상, 잠금 복귀 시각과 각각 대조한다. 같은 시각에 기록된 이벤트와 시각을 알 수 없는 경우를 구분한다.

[진단 이벤트의 큐 대기 시간](ARCHITECTURE.md#time-in-the-diagnostic-queue)은 큐 잠금 안에서 기록한 삽입부터 같은 순번의 인출까지다. 정규 처리, 추가 처리, 종료 처리에서 인출한 이벤트를 구분한다. 각 이벤트가 소비 스레드의 대기와 겹친 시간은 기한까지, 기한 이후 기상까지, 잠금 복귀까지로 나눈다. 기상 시각을 모르는 구간은 따로 센다. 기록 작업자의 대기가 없었던 실행도 포함한다. [실행별·처리 단계별 최장 사례](VALIDATION.md#diagnostic-queue-time-on-2026-12-17)에 겹친 대기 요청을 남긴다.

[페이지 대기 시간](ARCHITECTURE.md#concurrent-waits-of-overdue-pages)은 읽기부터 파일 닫기까지의 한도를 넘긴 뒤에도 큐에 남아 있는 구간만 따로 비교한다. 여러 페이지가 동시에 기다린 시간을 한 번씩 집계하고, 각 구간에 대기 페이지 수를 곱한 합계가 페이지별 대기 시간과 일치하는지 확인한다.

[추가 처리 뒤 기록 작업자의 대기](ARCHITECTURE.md#queue-depth-and-writer-waits-after-an-extra-turn)는 첫 인출까지와 인출 후 복귀까지를 구분한다. 추가 처리가 끝났을 때 큐가 비었는지, 1~383건이 남았는지, 이미 384건 이상이었는지를 확인한다. 같은 시각의 삽입 순서에 따라 분류가 달라지면 미확정으로 남긴다. 마지막 인출 직후 384건 미만이었다가 처리 종료 전에 다시 384건에 도달한 경우 해당 삽입 시각을 기록 단계와 대조한다. [기한별 대기 시간](BENCHMARK_CORPUS.md#compare-writer-waits-after-extra-turns)은 같은 창에서 대기를 반복해도 첫 기한과 첫 기상 시각을 기준으로 한 번만 센다.

[종료할 때 남은 진단 이벤트](ARCHITECTURE.md#which-events-remain-at-shutdown)는 마지막 대기 진입, 추가 처리 중 이벤트 호출 복귀, 완료 확인, 두 작업자의 종료 확인 순서로 나눠 집계한다. 각 시점까지 들어온 이벤트 중 종료 처리 전에 이미 꺼낸 건은 제외한다. [혼합 부하 시험](BENCHMARK_CORPUS.md#trace-events-left-for-shutdown)에서는 큐 잠금 안에서 삽입 직전 깊이와 삽입 시각을 기록한다. 추가 처리가 끝난 뒤 첫 대기 기한 전까지 새로 들어온 건수와 기한 직전 큐에 남은 전체 건수를 대조한다. 양 끝 시각과 같은 값은 따로 세며, 삽입 시각이 없는 기록은 기한별 유입량을 미측정으로 남긴다.

[추가 실행 중 진단 큐 변화](ARCHITECTURE.md#diagnostic-queue-depth-after-extra-work)는 작업 선택 시점부터 같은 회차의 마지막 확인까지 측정한다. 상태 보고를 제외한 큐 깊이와 인출 횟수로 유입 건수를 계산하고, 마지막 인출 뒤의 유입을 따로 집계한다. 기록 작업자가 실제로 기다리지 않은 회차도 포함한다. [처리 시간 대조](VALIDATION.md#diagnostic-time-during-idle-windows-on-2026-12-17)에서 조건부로 50ms를 배정한 빌드의 한도 초과 실행이 더 많아 기존 최대 25ms를 유지했다.

추가 실행을 마쳤거나 정규 작업의 오류로 추가 실행을 건너뛰었으면 [중지 요청만 받는 대기](ARCHITECTURE.md#stop-only-waits)로 남은 시간을 보낸다. 파일과 기록 스레드의 알림은 다음 확인을 위해 보존한다. 중지 요청은 잠금을 넘기는 도중에도 놓치지 않아야 한다. [혼합 부하 시험](VALIDATION.md#stop-only-analysis-waits-on-2026-12-16)에서는 대기에서 나온 시점과 공용 상태 잠금을 다시 얻은 시점을 구분한다. 두 시점 사이에 스레드가 실행되지 못한 시간이 포함될 수 있으므로 전체를 잠금 경합으로 해석하지 않는다.

[혼합 부하를 반복할 때](BENCHMARK_CORPUS.md#register-mixed-load-limits)는 실행 파일과 반복 횟수, 정규 확인 간격, 페이지 반환부터 첫 이미지 읽기까지의 지연, 기록 대기, 종료 시 남은 이벤트 수의 한도를 미리 고정한다. 한도를 넘긴 표본 수와 실행 수를 따로 세고, 실패와 누락이 있어도 확인된 초과는 유지한다. 파일 내용이 준비된 시각이 추가 실행 중인지 대기 중인지 [같은 시계로 구분한다](ARCHITECTURE.md#registered-pressure-runs). 한 장비에서 짧게 반복한 [측정 결과](VALIDATION.md#registered-mixed-load-limits-on-2026-12-16)와 지속 부하 검증은 구분한다.

[추가 처리 시점 비교](BENCHMARK_CORPUS.md#compare-fill-timing-on-one-build)에서는 같은 실행 파일로 즉시 처리와 대기 구간 중간까지 보류하는 방식을 교차 실행한다. 보류 대상은 새로 큐가 절반 찬 경우로 한정한다. 중지, 기록 작업자의 대기 알림, 처리 시각이 된 파일, 구간 진입 때 이미 남아 있던 작업은 기존 규칙을 따른다. [한 장비에서 비교한 16쌍](VALIDATION.md#fill-timing-on-one-build-on-2026-12-17)에서 실제 보류는 두 구간에만 발생했고 둘 다 마지막 구간이 아니었다. 실시간 처리에는 기존 방식을 유지한다.

[두 빌드의 혼합 부하를 비교할 때](BENCHMARK_CORPUS.md#compare-two-idle-load-builds)는 두 실행 파일과 재생 도구의 해시, 짝수 개의 실행 쌍과 순서를 고정한다. 먼저 실행하는 빌드를 쌍마다 바꾼다. 한 실행의 기록 대기 합계와 페이지별 읽기 시작부터 파일 닫기까지 걸린 시간에도 한도를 정한다. 파일 닫기와 재시작 후 복구 가능 여부는 별도로 검증한다. [첫 인출 전후 대기](ARCHITECTURE.md#paired-pressure-accounting)를 구분하고 연속 페이지의 대기가 전체에서 차지하는 시간을 확인한다. [실행별 초과와 쌍별 차이](VALIDATION.md#paired-pressure-on-2026-12-17)를 따로 집계한다. 한쪽이 누락된 쌍은 차이를 계산하지 않는다.

[페이지 저장 준비](ARCHITECTURE.md#page-read-and-publication-timing)에서는 페이지마다 최종 디렉터리의 속성을 확인한다. 일반 디렉터리가 존재하면 상위 경로를 다시 만들지 않는다. 경로가 사라졌거나 속성을 확인할 수 없으면 기존 생성 절차를 거친다. 파일을 새로 만드는 조건과 페이지별 쓰기·플러시·닫기 검증은 유지한다.

[페이지별 한도 초과 시간](BENCHMARK_CORPUS.md#compare-page-setup-and-overruns)은 읽기 시작에 사전 등록한 한도를 더한 시점부터 파일 닫기까지 계산한다. 한도와 같은 시각에 닫힌 파일은 제외한다. 초과 구간에서 큐에 들어가기 전의 시간, 큐에서 기다린 시간, 자기 파일 처리 시간을 구분한다. 같은 작업을 기다린 여러 페이지의 초과 시간을 합한 값은 기록 작업자의 실제 경과 시간보다 클 수 있다. 첫 페이지와 나머지 페이지의 저장 준비 시간을 분리하고 [양쪽 실행 순서](VALIDATION.md#page-setup-and-overruns-on-2026-12-17)에서 대조한다.

[기록 큐 지연 분석](BENCHMARK_CORPUS.md#explain-a-page-backlog)은 페이지가 큐에 들어간 시점부터 인출까지의 구간을 앞선 작업의 실제 처리 구간과 대조한다. 다른 페이지의 처리, 이미지와 번들 저장, 검사 결과 목록 작성, 첫 인출 전 대기와 작업 사이의 공백을 구분한다. 여러 페이지가 한 작업을 함께 기다리면 각 페이지의 대기에는 중첩 시간을 반영하고 [기록 작업자의 처리 시간](ARCHITECTURE.md#time-ahead-of-a-queued-page)에는 한 번만 센다. 진단 큐가 차서 대기한 시간은 소비자의 대기 기한 전후와 그 밖의 시간으로 나눈다. [디렉터리 준비 실험](VALIDATION.md#page-dispatch-on-2026-12-17)처럼 한 구간이 짧아져도 뒤 단계의 대기와 유실, 종료 시 남은 작업을 함께 검증한다.

[진단 이벤트 인출과 기록 작업자의 복귀](BENCHMARK_CORPUS.md#compare-writer-waits-by-removal-count)는 대기 시작부터 첫 인출, 마지막 빈자리 발생, 같은 회차의 32건째 인출, 복귀까지 나눠 측정한다. 시각이 같으면 잠금 안에서 확인한 순번으로 인출 여부를 가린다. 마지막 빈자리부터 센 32건째 인출은 기록 간 대조에 쓰며 실제 알림 전송 시각을 뜻하지 않는다.

[페이지 수집 작업자](ARCHITECTURE.md#capture-producer-waits)는 기록 큐 깊이가 일반 요청 384개, 같은 커널 작업의 즉시 연속 처리 388개에 이르면 큐 잠금 안에서 대기를 등록한다. 페이지 인출 뒤와 2ms 대기 기한에 현재 깊이를 다시 확인한다. 빈자리를 다른 요청이 차지할 수 있어 대기에서 돌아온 뒤에도 종료 기한과 큐 깊이를 확인한다. [혼합 부하 대조](BENCHMARK_CORPUS.md#compare-capture-progress)에서는 기록 작업 시작 전에 채운 384페이지를 구분하고 이후 640건의 읽기 전 공백, 읽기부터 큐 등록까지, 마지막 페이지 저장까지 걸린 시간을 함께 보고한다. 읽기 전 대기가 늘어났다면 읽기 이후의 지연만으로 개선을 판단하지 않는다.

[참조 파일 준비 작업자](ARCHITECTURE.md#preparation-worker-dispatch)는 요청을 선택하기 직전과 시작 시각을 기록한다. 제출자는 큐 잠금을 보유한 동안 실행 조건을 확인하고 작업자를 깨운다. 요청 번호를 복사하고 요청의 소유권을 큐에 남긴 뒤 잠금을 푼다. 함수 반환 전에 결과가 폐기되어도 제출자가 파일의 쓰기 제한을 연장하지 않는다. [혼합 부하 대조](BENCHMARK_CORPUS.md#compare-preparation-worker-delays)에서는 최초 준비를 포함한 네 건으로 각 작업자 집계와 최장 대기 요청을 검증하고, 이후 세 건으로 두 빌드의 큐 대기와 파일 처리 시간을 비교한다. 잠금 해제 직전부터 작업 선택까지의 시간에는 실행 대기와 잠금 획득도 포함되므로 알림의 효과만 따로 추정할 수 없다.

[이미지별 첫 읽기 지연](ARCHITECTURE.md#time-to-scheduled-image-reads)을 비교할 때는 기록 작업 시작을 공통 기준으로 두고 페이지 기록이 반환된 시각과 이미지의 첫 읽기가 시작된 시각을 함께 확인한다. 앞선 증거 묶음 호출이 끝나기까지 기다린 시간은 호출 전과 호출 중으로 나눈다. 여러 이미지가 동시에 기다린 구간은 각 이미지의 지연에 모두 반영하고, 하나 이상의 이미지가 기다린 실제 시간에는 한 번만 반영한다. [세 차례의 대조 시험](VALIDATION.md#scheduled-image-reads-on-2026-12-17)처럼 두 값이 서로 다른 방향으로 변할 수 있다. 원래의 한도 판정은 개별 관측값으로 유지하고 두 빌드의 차이는 양쪽 관측을 확보한 쌍에서만 구한다.

[진단 큐의 빈자리 알림](ARCHITECTURE.md#page-writer-pressure)을 기다리는 작업자가 등록돼 있으면 큐가 384건에서 383건으로 줄어든 첫 시각을 기억한다. 큐가 다시 차도 첫 보류 시각은 유지한다. [잠금 해제 직후와 기록 진입 전, 기록 완료 후](ARCHITECTURE.md#from-queue-removal-to-record-entry)에 시각을 다시 확인한다. 큐가 256건 이하로 줄거나 경과 시간이 1ms 이상이면 알린다. 먼저 처리를 끝내거나 예외로 빠져나갈 때도 알림을 보낸다. 한 건의 처리나 스레드 복귀가 늦어지면 1ms를 넘길 수 있다. 중지 요청과 종료 처리는 알림을 미루지 않는다. 작업자는 같은 잠금 안에서 중지 여부와 현재 깊이를 확인한다. [자체 시험](VALIDATION.md#deferred-writer-notifications-on-2026-12-17)에서는 알림을 보내는 구간과 작업자가 실제로 복귀한 시각을 따로 대조한다.

[큐 유입과 소비 스레드의 진행을 대조](ARCHITECTURE.md#producer-progress-during-consumer-delays)할 때는 큐가 절반 찬 시점, 처음 게시된 알림, 기상 시각과 실제 처리 결정을 분리한다. 잠금 해제 뒤의 지연은 같은 잠금을 획득한 후속 삽입으로 하한을 구한다. 연속한 두 조회가 모두 구간 안에서 성공한 경우에만 소비 스레드의 사이클 값을 비교한다. 앞 조회가 끝난 뒤부터 다음 조회가 시작되기 전까지의 삽입을 생산자별로 센다. 경계와 같은 시각의 삽입은 제외한다. [실측 결과](VALIDATION.md#producer-progress-on-2026-12-17)에는 비교할 수 없었던 구간과 표본 수집 여부에 따른 한도 초과 횟수도 남긴다.

[혼합 부하 대조](VALIDATION.md#diagnostic-wake-timing-on-2026-12-17)에서는 분석기의 추가 실행과 그 뒤의 대기 요청에 각각 순번을 부여한다. 한 실행 뒤에 대기가 반복돼도 인출은 한 번만 센다. 유휴 진입부터 기록 작업자가 기다리기 시작할 때까지의 유입량은 두 시각의 순서가 확인될 때만 계산한다. 개별 대기와 누적 대기, 종료 시 잔여량 외에 이미지 읽기 시작과 페이지 저장 지연도 함께 비교한다.

진단 이벤트 처리 중 메타데이터를 가져왔으나 파일 내용 요청 전에 시간이 부족해진 경우, 아직 확인하지 않은 메타데이터 알림에 한해 [보류한 요청을 한 번 더 확인한다](ARCHITECTURE.md#deferred-file-requests). 작업 키, 티켓과 작업 회차가 일치하고 비교 시각과 재시도 조건, 대기열과 기록 용량 조건을 충족해야 한다. 이 확인은 알림을 추가하지 않으며 기존 작업 순서와 실행 한도를 유지한다. [혼합 부하 기록](VALIDATION.md#metadata-notices-after-budget-exhaustion-on-2026-12-16)에서 앞선 이미지 작업과 겹친 시간, 편입 대기, 메타데이터 인출과 내용 요청 전후 지연을 나눠 확인한다.

[종료 시 남은 이벤트](ARCHITECTURE.md#diagnostic-events-at-shutdown)를 해석할 때는 마지막 정규 실행, 추가 실행을 포함한 대기 구간, 완료 확인과 각 작업자의 종료를 구분한다. 자체 시험에서는 큐 잠금 안에서 읽은 대기 건수와 누적 인출 건수의 합으로 유입 건수를 계산한다. 완료 확인 후에도 수집 결과와 마지막 기록 영수증이 뒤늦게 들어올 수 있다. 각 작업자의 종료 이후에는 해당 작업자의 유입이 없어야 한다. [종료 처리 시간과 미처리 건수](VALIDATION.md#diagnostic-queue-at-shutdown-on-2026-12-16)는 함께 비교한다. 실행 중인 감시기의 종료 절차에서는 작업자가 끝나기를 기다리는 도중에도 큐를 처리하므로 별도 검증이 필요하다.

정규 분석 호출이 정상적으로 끝나고 대기 직전 512칸 중 256칸 이상이 차 있으면 [기존 추가 실행 기회](ARCHITECTURE.md#diagnostic-backlog)를 한 번 쓸 수 있다. 정규 실행에서 진단 큐가 비었더라도 대기 전에 256건 이상 들어올 수 있다. [경계값 시험](VALIDATION.md#idle-entry-backlog-on-2026-12-17)에서 255·256·257건을 구분한다. 기록 스레드와 대기 구간 안에 비교 시각이 오는 파일 알림을 먼저 확인한다. 처리할 알림이 없으면 원래 기한 안에서 같은 작업 순환을 이어 간다. 추가 실행이 다시 시간을 소진해도 같은 구간에서 재시도하지 않는다. [혼합 부하 시험](COMMAND_REFERENCE.md#inspect-analysis-waits)에서는 이 조건을 충족한 횟수와 그중 정규 진단 처리 시간을 소진하지 않은 횟수, 실제 실행 이유, 인출 건수와 이후 다시 유입된 건수를 구분한다.

대기 진입 시 256건 미만이면 [같은 대기 구간에서 처음으로 256건 이상이 된 시점](ARCHITECTURE.md#diagnostic-backlog)도 확인한다. 레이아웃 알림과 관련 항목 최대 16건이 한꺼번에 들어와도 한 번만 알린다. 묶음의 일부만 삽입된 상태에서 실패하면 삽입 전 상태로 복구하고 알리지 않는다. 삽입 시각과 누적 인출 수를 큐 잠금 안에서 기록하고 잠금을 푼 뒤 알린다. 대기 진입 때와 인출 수가 같은 알림만 유효하다. 이미 한 번 실행했거나 기한이 지나면 새 작업을 시작하지 않는다. [혼합 부하 기록](COMMAND_REFERENCE.md#inspect-analysis-waits)에서는 삽입부터 알림까지, 알림부터 소비자의 첫 확인과 추가 실행까지 걸린 시간을 나눠 비교한다.

진단 이벤트는 생산자가 큐 삽입 전에 저장할 객체를 만든다. 소비자는 준비 작업을 마치면 [첫 처리 시간 확인](ARCHITECTURE.md#first-diagnostic-budget-check)부터 하고, 시간이 남으면 같은 객체를 인출한다. 첫 확인에서 시간을 소진한 횟수와 준비 완료부터 첫 확인까지 걸린 시간을 [일반 처리와 종료 처리로 나눠 검증한다](VALIDATION.md#diagnostic-queue-entry-on-2026-12-17). 두 시각만으로 스레드가 실제로 실행된 시간을 판단할 수 없다.

[이벤트 링 버퍼](ARCHITECTURE.md#event-ring-publication)는 필터를 통과한 진단 이벤트의 참조를 그대로 받는다. 잠금 안에서 순번을 정하고 읽기 전용 참조를 넣는다. 기본 빌드는 참조를 하나씩 덱에 보관한다. [비교용 빌드](COMMAND_REFERENCE.md#check-event-ring-allocation-and-recovery)에서만 256개씩 묶고 블록이 더 필요할 때 저장 공간을 늘린다. 두 차례 비교에서 페이지 지연과 종료 인출이 증가하는 경향이 있어 기본 설정은 유지한다. 용량은 이벤트 수로 제한하며, [블록 할당에 실패](VALIDATION.md#event-ring-blocks-on-2026-12-19)해도 기존 참조와 다음 순번은 유지한다. 삽입에 성공한 뒤에만 자동 순번을 진행하고 용량 초과 시 가장 오래된 참조를 분리한다. 분리한 참조의 해제와 조회 결과의 복사는 잠금 밖에서 처리한다. [기록 비용 검증](VALIDATION.md#event-ring-publication-on-2026-12-17)은 준비, 잠금 획득, 삽입, 분리, 잠금 해제, 참조 해제를 구분한다. 다른 읽기 작업이 보존한 참조는 버퍼에서 빠진 뒤에도 유효할 수 있다.

### 13.4. 짧은 실행 구간의 검출 확률을 정직하게 해석

이상 상태가 길이 d 동안 유지되고 같은 대상을 주기 Δ마다 한 번 보며 위상이 균등하다는 단순 모델에서, 한 번이라도 만날 확률은 대략 `min(1, d/Δ)`다. 이는 스케줄링과 실행이 독립이라는 가정을 둔 설계 직관이며 실제 회피 상대에 대한 탐지율이 아니다.

따라서 Δ를 조금 줄이는 것만으로 순간 상태를 해결했다고 할 수 없다. 이벤트가 제공되는 행위는 event-triggered capture로, 지속되는 객체·코드는 fair polling으로, 여전히 부족한 고위험 사건은 선택적 실행 trace로 보강한다. 이벤트 손실과 trigger의 관측 범위를 별도 기록한다.

개발 브랜치의 KMON은 [생성 알림을 처리한 뒤 첫 PID 조회까지](ARCHITECTURE.md#kmon-process-creation-hints)의 구간을 집계한다. 같은 PID의 새 알림이 앞선 알림을 교체해도 최초 대기 시각을 유지한다. [누적 기록](COMMAND_REFERENCE.md#kmon-process-creation-hints)은 조회 성공·미확인, 교체·용량 초과·보관 기한 만료, 남은 대기를 나눈다. 대기 중 같은 PID의 종료 알림을 처리한 건수와 종료 과정에서야 처리한 생성 알림 수도 표시한다. 이 순서만으로 같은 수명을 확인할 수 없다. [모의 검증](VALIDATION.md#kmon-process-creation-hints-on-2026-12-24)의 분모에는 KMON에 전달되기 전 유실된 알림이 들어가지 않는다.

2026-12-28 개발 브랜치에서 [타임라인 수집 위치](ARCHITECTURE.md#kmon-collection-across-timeline-clears)에 초기화 세대와 이전 세대의 발급 건수를 포함한다. 사용자가 타임라인을 비운 뒤 새 항목이 이전 번호까지 쌓여도 첫 항목부터 읽는다. [종료 기록](COMMAND_REFERENCE.md#kmon-collection-across-timeline-clears)은 수집을 시작한 뒤 발급된 전체 번호를 읽음·유실·미처리로 나눈다. 종료 기준을 정한 뒤 타임라인을 비우면 이전 번호의 빈자리를 새 항목으로 채우지 않는다. [검증](VALIDATION.md#kmon-collection-across-timeline-clears-on-2026-12-28)은 여러 출처가 섞인 저장소를 다룬다. 전체 건수만으로는 없어진 항목의 종류를 알 수 없다.

개발 브랜치에서 [출처별 누계](ARCHITECTURE.md#kmon-timeline-source-groups)를 발급·퇴출 시점에 기록한다. `kernel-live`라는 표시가 같아도 커널 링 입력 경로와 같은 이름을 사용한 다른 입력 경로를 구분한다. 두 경로에서 각각 PID가 4보다 큰 프로세스 생성·종료와 그 외 항목을 센다. 나머지 출처는 별도 그룹에 둔다. [종료 보고서](COMMAND_REFERENCE.md#kmon-timeline-source-groups)에서는 그룹별 유실과 대기를 계산하고 분석 큐 접수, 분석 진입, 생성 알림 등록까지 대조한다. [모의 시험](VALIDATION.md#kmon-timeline-source-groups-on-2026-12-28)은 외부 입력이 커널 링 출처를 주장한 경우도 포함한다. 이 집계만으로 개별 유실 항목의 PID와 발급 전 상태를 알 수 없다.

개발 브랜치에서 [커널 링 읽기와 번호 발급 사이](ARCHITECTURE.md#kmon-timeline-admission)를 별도로 기록한다. 반환된 행 수에 시작 시 대기와 직접 입력을 더한 값은 커널 링 경로의 번호 발급, 중복 제거, 저장 전 중단, 종료 시 대기의 합과 같아야 한다. [종료 기록](COMMAND_REFERENCE.md#kmon-timeline-admission)에서 드라이버 유실 누계의 증가량과 응답 순번의 공백을 각각 확인한다. 덮어쓴 행은 두 값에 모두 포함될 수 있다. 비교할 응답이 부족하거나 순번이 맞지 않거나 누계가 감소한 구간의 증가량은 미확정으로 둔다. [검증](VALIDATION.md#kmon-timeline-admission-on-2026-12-28)은 모의 응답을 사용했다. 기존 응답만으로는 실패한 읽기가 소비한 행 수와 응답 사이의 모든 초기화를 확인하기 어렵다.

개발 브랜치에서는 [선택형 드라이버 카운터](ARCHITECTURE.md#kmon-timeline-driver-counters)로 연결 번호와 링 세대를 대조한다. 누계와 순번이 초기화 전 값을 넘더라도 세대가 바뀌면 구간 증가량은 미확정이다. 같은 잠금 구간에서 혼잡으로 순번을 부여하지 않은 스레드 이벤트, 덮어쓴 행과 전체 읽기가 소비한 행을 따로 기록한다. [종료 보고서](COMMAND_REFERENCE.md#kmon-timeline-driver-counters)에서 유실 누계 증가량은 앞의 두 항목을 더한 값이다. 순번 공백은 덮어쓴 행과 이번 응답에서 확인할 수 없는 소비 행을 더한 값이다. [오프라인 시험](VALIDATION.md#kmon-timeline-driver-counters-on-2026-12-28)은 응답 손상과 다른 읽기가 섞이는 경우를 다룬다. 개별 읽기의 책임과 실제 호스트 부하는 별도 확인이 필요하다.

개발 브랜치의 [링 읽기 시간 측정](ARCHITECTURE.md#kmon-timeline-drain-timing)은 수집 시작부터 종료 기준을 고정할 때까지의 시간을 유효 응답 사이의 간격과 양쪽 끝의 공백으로 나눈다. 빈 응답도 링을 확인한 시점이다. 실패하거나 순번이 잘못된 응답은 공백을 끝내지 않는다. [분석기](COMMAND_REFERENCE.md#kmon-timeline-drain-timing)에서 최장 공백 한도를 지정하면 유효 응답이 없는 구간과 한도를 넘은 구간이 모두 실패로 남는다. [모의 부하 검증](VALIDATION.md#kmon-timeline-drain-timing-on-2026-12-28)은 컨트롤러의 대기·읽기·결과 반영 시간을 구분한다. 개별 콜백 전달과 PID별 관측 여부는 별도 증거가 필요하다.

### 13.5. sensor flooding과 정상 대형 부하

소스·프로세스·규칙 계열별 quota를 두어 한 대상이 많은 후보를 만들어 전체 스케줄러를 점유하지 못하게 한다. 제한에 걸린 후보는 숨기지 말고 `admission_deferred`와 정확한 대상 범위를 기록한다. 같은 slot의 빠른 변화는 최신값으로 coalesce할 수 있지만, 최초/마지막값·변화 횟수·보존되지 않은 중간 상태를 구분한다.

안정된 집합, 계속 늘어나는 집합, 삭제·재사용이 많은 집합을 각각 시험한다. F01처럼 “한 번에 N개 제한”을 “모든 항목을 순환 검사”로 오인하는 코드 패턴을 공통 검증기로 잡는다.

[지속 부하 시험](BENCHMARK_CORPUS.md#measure-sustained-module-coverage)은 초기 12개 세대를 두 부하에서 각각 끝까지 유지한다. 준비 조사 16회 뒤에 교체 부하에만 새 세대 6개를 추가한다. 이후 16회마다 추가 집합에서 먼저 들어온 2개를 관측 성공 여부와 관계없이 교체한다. 재생할 때는 등급별 순환 순서와 네 번째 조사마다 가장 오래 기다린 대상에 배정한 자리를 검증한다.

준비 구간과 본 측정 구간의 경계에서 관측 공백을 나눠 비교하되, 한도 판정에는 경계에 걸친 공백 전체를 사용한다. 경계와 같은 시각에 기록된 관측은 응답 순서로 구분한다. 초기·신규·교체 집합별 미관측 수와 실패 시도, 재관측 P99, 최장 공백에 겹친 대상 변경·주기 대기 시간을 공개한다. [자체 프로세스 실측](VALIDATION.md#sustained-module-coverage-on-2026-12-16)의 적용 범위는 한 장비의 모듈 관측이다. 대형 이미지와 신규 후보 폭주, 다른 장비, 실제 읽기·저장 경로는 별도 측정이 필요하다.

[부하 제거 전후 대조](BENCHMARK_CORPUS.md#compare-the-same-children-before-and-after-churn)는 초기 12개 세대와 등급을 한 작업 안에서 유지한다. 유입 전·교체 중·제거 후를 같은 횟수로 조사한다. 새 대상은 6개 또는 12개, 교체 주기는 조사 8회 또는 16회로 정한다. 다음 네 번의 실행에서는 조건 순서와 고정·교체 부하의 선후를 뒤집는다. 추가한 자식의 종료와 작업 개체 목록이 초기 구성으로 돌아온 시점을 따로 확인한다.

조사 목록에 편입했지만 처리 대상으로 선택하지 않은 횟수와 연속 미선택 최댓값을 기록한다. 선택 뒤 관측에 실패한 시도는 미선택에 포함하지 않는다. 부하 제거 중의 공백과 제거 후 첫 성공까지의 시간도 별도로 집계한다. [실측 결과](VALIDATION.md#module-coverage-after-load-removal-on-2026-12-16)에서 초기 대상별 최장 공백의 변화와 집합 전체의 최댓값 변화를 함께 확인한다.

[순차 시작과 사전 준비 대조](BENCHMARK_CORPUS.md#compare-serial-and-prepared-arrivals)는 한 작업에서 초기 세대 12개를 유지하며 두 차례 새 대상을 편입한다. 한 집단은 준비 조사 전에, 다른 집단은 유입 표식 뒤에 차례로 시작한다. 두 집단 모두 전체가 준비된 뒤 같은 조사에 편입한다. 매번 추가한 집단만 종료하고 초기 구성으로 돌아왔는지 확인한다.

초기 대상은 유입 직전과 직후의 성공 사이 간격을 구간 안의 최장 공백과 구분한다. 신규 대상은 준비부터 작업 개체 할당 시작까지, 할당과 확인, 다음 조사 편입까지, 첫 성공까지를 나눈다. 편입을 미룬 시간도 전체 수명의 한도 판정에 포함한다. [실측 결과](VALIDATION.md#serial-and-prepared-arrivals-on-2026-12-16)는 두 집단의 등급별 구성과 대기 시간을 함께 해석해야 한다.

T17의 [대형 이미지 부하 시험](BENCHMARK_CORPUS.md#measure-module-coverage-during-image-sweeps)은 초기 자식 12개를 고정한다. 수집기 안에서 4MiB 또는 32MiB의 합성 PE 구역을 실제 이미지 검증 함수로 비교한다. 유휴·부하 순서와 작업 실행 순서를 바꾼다. 비교 작업이 겹치지 않은 대조군에서도 동일한 참조 파일과 메모리 사본을 준비한다.

첫 2MiB의 비교 성공을 확인한 뒤 조사를 계속한다. 조사 중에 시작하고 끝난 비교 구간과 조사 또는 모듈 확인 호출에 겹친 구간을 각각 확인한다. 시간 구간이 겹쳤다는 근거만으로 두 스레드가 동시에 CPU에서 실행됐다고 판정하지 않는다. 부하를 중지하는 동안의 공백은 중지 전후 성공 기록으로 계산한다. 양쪽 성공 중 하나라도 없으면 해당 간격을 미확인으로 남긴다. [실측과 검증 범위](VALIDATION.md#module-coverage-during-image-sweeps-on-2026-12-16)는 전체 수명의 관측 한도와 각 구간의 결과를 구분한다.

T17의 [이미지 비교와 신규 후보 동시 부하 시험](BENCHMARK_CORPUS.md#measure-arrivals-during-image-sweeps)은 초기 12개 세대를 유지한다. 고정 작업은 유휴 상태와 이미지 비교만 있는 상태를 대조한다. 신규 유입이 있는 작업은 12개 또는 24개를 두 차례 편입하고 그중 한 차례만 이미지 비교를 함께 수행한다. 각 집단은 별도 세대다. 이미지 크기, 유입 규모, 작업과 부하의 순서를 미리 정하고 등급별 구성을 기록한다.

신규 자식의 시작·확인 구간, 할당 구간, 초기 대상의 모듈 확인과 신규 대상의 첫 성공을 이미지 비교 기록과 각각 대조한다. 편입 전 대기를 포함한 공백과 첫 편입 뒤의 공백을 분리한다. 자식 종료 후 초기 구성으로 돌아왔음을 확인한 때부터 회복을 측정한다. [실측 결과](VALIDATION.md#module-arrivals-during-image-sweeps-on-2026-12-16)에서 수집 성공, 중첩 확인, 전체 수명의 한도 초과를 따로 공개한다.

T17의 [신규 자식 준비 중 관측 시험](BENCHMARK_CORPUS.md#keep-observing-during-child-startup)은 두 구간 모두 이미지 비교를 유지한다. 한 구간은 모든 신규 자식의 준비를 기다리고 다른 구간은 별도 스레드에서 자식을 준비하는 동안 초기 12개 세대의 조사를 계속한다. 두 방식 모두 전체 집단을 한꺼번에 편입한다. 준비 중 추가 조사 횟수를 별도로 기록하고 편입 뒤에는 같은 횟수로 조사한다.

[재생 절차](ARCHITECTURE.md#module-censuses-during-child-startup)는 자식 준비, 기존 대상의 모듈 확인 성공, 이미지 비교가 실제로 겹친 구간을 확인한다. 기존 대상의 관측 공백과 미선택, 신규 대상의 준비부터 편입까지의 대기와 편입 뒤 첫 성공을 따로 [평가한다](VALIDATION.md#module-coverage-during-child-startup-on-2026-12-16). 취소와 부분 실패는 전체 실행 수에 남긴다. 운영 환경의 읽기·저장 지연과 장기 부하는 별도 검증 대상이다.

T17의 [묶음별 편입 시험](BENCHMARK_CORPUS.md#compare-whole-and-incremental-admission)은 신규 대상의 준비 완료부터 첫 관측 성공까지를 측정한다. 두 구간 모두 이미지 비교와 기존 대상 조사를 계속한다. 한 구간은 12개 또는 24개 전체를 한 번에 편입한다. 다른 구간은 준비된 순서대로 4개씩 편입하고 묶음마다 별도 조사를 마친다. 준비 도중 취소되거나 일부만 편입한 뒤 실패한 시도도 전체 실행 수에 포함한다.

[재생 도구](ARCHITECTURE.md#incremental-admission-of-owned-children)는 각 묶음의 최초 조사와 구성원을 확인한다. 먼저 편입된 대상의 첫 성공이 뒤이은 자식 준비 및 이미지 비교와 겹치는지 검증한다. 기존 대상은 같은 세대의 최장 공백과 미선택을 대조한다. 신규 대상은 집단별 대기 시간 분포를 비교한다. [평가 결과](VALIDATION.md#incremental-module-admission-on-2026-12-16)에서 최초 편입과 전체 편입, 집단 제거 전후의 공백과 전체 수명 기준을 구분한다.

T17의 [신규 집단 종료 시험](BENCHMARK_CORPUS.md#compare-serial-and-batched-exit-requests)은 두 구간 모두 신규 대상을 4개씩 편입한 뒤 종료 순서만 바꾼다. 순차 방식은 자식 하나를 종료하고 확인한 뒤 다음 자식에 요청한다. 일괄 방식은 모두에게 요청한 뒤 차례로 확인한다. 초기 12개 세대의 제거 전 마지막 성공과 복귀 후 첫 성공을 대조한다.

[재생 도구](ARCHITECTURE.md#removing-owned-process-groups)는 요청한 세대와 자식의 응답, 프로세스 종료 확인, 작업 개체의 실제 구성 복귀를 차례로 검증한다. 일부만 종료했거나 이미지 비교와 제거 구간이 겹친 근거가 없으면 비교를 보류한다. [실측 결과](VALIDATION.md#module-coverage-across-exit-requests-on-2026-12-16)는 종료 전후의 공백과 전체 수명 중 최장 공백을 구분한다.

<a id="s14"></a>
## 14. 은닉 커널 코드 탐지 설계

현재 커널 PTE/PFN·pool·이미지 비교·callback·DPC·work item 계열은 이미 있다. 아래는 이를 새로 추가하라는 목록이 아니라 **증거 결합과 탐지 의미를 강화하는 규칙 설계**다. [R16]

### K01. 헤더·import·W+X가 없어도 설명되지 않는 실행 영역을 추적

입력은 qualified address-space root에서 관측한 실제 실행 매핑, module/section 소유 정보, pool·PFN 보조 관측, 해당 구간의 원본 바이트다. PE 헤더나 특정 컴파일러 stub은 enrichment일 뿐 admission의 필수 조건으로 되돌리지 않는다.

규칙 결과는 `unowned_executable_region`과 `ownership_unknown`을 구분한다. 완전하지 않은 모듈 inventory에서 “소유자가 없다”고 확정하지 않는다. MMIO·미수집 메모리·세션 정체성 불명은 별도 gap이다. RX이거나 현재 NX라고 해서 과거 실행 여부를 단정하지 않는다.

발견된 범위를 allocation·page별로 순환 검사하고, 해당 범위에 도달하는 callback/dispatch/스레드·작업 큐 참조를 graph에 연결한다. 참조가 없더라도 범위는 보존한다. 반대로 코드처럼 보인다는 이유만으로 실행 관측을 생성하지 않는다.

**차별화 목표:** 같은 익명 영역의 최초 관측, 권한 변화, 내용 버전, 참조 추가·제거, 캡처 성공·실패를 시간축에서 설명한다. 단발 “unbacked” 알림으로 끝내지 않는다.

### K02. 정상 이미지 내부 변경을 이미지·함수·객체 역할과 연결

현재 이미지 전체 sweep과 정적 분기 목적지 해석을 바탕으로, 변경된 code range가 어떤 typed slot 또는 함수 역할에서 사용되는지 연결한다. 동일 모듈 내부 또는 다른 정상 이미지로 향하는 분기도 그 목적지의 비교 상태를 확인한다.

다만 함수 전체의 의미가 보존되는지와 특정 head transfer를 해석하는 것은 다르다. 직접 비교가 지원하는 범위, 분기 해석이 실제로 지나간 범위, 미해결 register target을 분리한다. 임의 bytes를 linear disassembly하여 모든 데이터 포인터를 실행 간선으로 생성하지 않는다.

기본 단계는 정확한 byte provenance이며, 선택적 semantic analysis는 별도 격리 worker에 둔다. 그 worker가 “의미가 악성 같다”고 설명하더라도 원본 코드·해석 제한·반증 후보가 필요하다. 데이터 흐름이나 에뮬레이션 결과를 실제 target 실행으로 표시하지 않는다.

### K03. 프로세스·스레드·드라이버·객체의 lifecycle cross-view

숨은 프로세스의 새 확인 정책은 유지하고 F01의 공정성을 수정한다. 같은 원칙을 thread, driver object, device, handle, callback registration에 확대한다. 각 view에는 완전성·관측 구간·공유 dependency group이 필요하다.

드라이버의 경우 module list, driver object, 장치 역참조, 실행 mapping, code reference를 대조한다. 정상적인 동적 driver object나 장치 없는 드라이버, 정상 unload·이미지 폐기·서비스 제거를 음성 대조군으로 포함한다. loader entry가 없다는 사실 하나로 malicious driver라고 분류하지 않는다.

CID·handle·scheduler·pool 관측을 사용할 때도 “목록에 없음”을 확정하려면 해당 목록을 실제로 끝까지 읽었는지 확인한다. 새 후보를 발견한 원본과 확인 단계의 fresh inventories를 함께 보존해 사후 cross-view 정책을 재실행할 수 있게 한다.

### K04. callback 추가뿐 아니라 제거·무력화도 조사

pointer가 익명 코드로 바뀌는 경우만 보지 않고, 기대한 registration이 없어짐, callback 수나 enable 상태 변화, 이미 등록된 code가 설명되지 않는 바이트로 바뀜을 관측한다. 그러나 기대 registration은 최초 관측만으로 확정하지 않는다. 제품 설치·업데이트·정상 unload와 관련 policy를 포함하는 기준이 필요하다.

정상 상태 manifest가 없으면 `registration_disappeared_between_observations`로 기록한다. “EDR이 무력화됐다”라는 주장은 서비스·정책·실제 관측 효과와 추가 증거가 있을 때 별도 평가한다. 탐지 목적으로 외부 callback을 임의로 호출하거나 바꾸지 않는다.

### K05. 예약 실행·IRP completion·비 IOCTL 채널의 역할 검증

DPC, timer, work item, NMI, pending IRP completion, hive handler, firmware table handler, WFP callout 등의 수집 결과를 공통 `ExecutionReference` 계약으로 넘긴다. 각 source는 root의 범위, layout 신뢰, slot 의미와 수명 제한을 명시한다.

이름이 알려지지 않은 kernel pointer를 발견했다고 해당 포인터를 함수로 호출하지 않는다. “WFP 후보 내부 레이아웃”과 “정확한 PDB로 확인한 함수 슬롯”을 같은 confidence로 합치지 않는다. pending 구조의 재읽기 일치는 lifetime reference를 대신하지 않는다. [R03] [R16]

collector별 root 범위를 문서화해 modern timer/work queue 계열이 어디까지 포함되는지 공개한다. 새 내부 구조가 보이면 collector capability를 `candidate_layout`로 시작하고, build별 소유 fixture와 정상 부하 대조를 통과한 뒤 validated로 승격한다.

### K06. BYOVD를 파일 이름에서 통신 관계와 효과로 확장

드라이버의 존재·서명·취약 버전 정보는 조사 출발점이다. 다음 세 질문을 별도로 평가한다.

**능력:** 해당 정확한 driver artifact가 공개 분석 또는 승인된 시험에서 어떤 기능·위험을 갖는가? 단순 유사 이름이 아니라 hash·버전·출처와 정보의 갱신 시각이 필요하다.

**관계:** 어느 process generation이 어떤 File→Device→Driver 관계를 관측했는가? 핸들 존재와 실제 IOCTL 호출은 다르며, 통신 관측이 없어도 관련 정적 관계는 보존한다.

**효과:** 이후 어떤 승인되지 않은 code/정책/보호 상태 변경 또는 보안 센서의 이상이 관측됐는가? 시간상 가까운 것만으로 특정 process가 쓴 것으로 단정하지 않는다.

Microsoft의 2026년 driver policy 변화는 서명·허용 목록·audit/enforcement 상태를 현장 지원 행렬에 넣어야 한다는 근거다. 이 정책이 모든 host에서 같은 시점에 enforcement라는 가정은 하지 않는다. [E05]

### K07. 데이터만 바뀌는 공격과 보안 상태 변화

코드 바이트를 바꾸지 않는 token·process protection·보안 policy·등록 metadata 변화는 이미지 비교만으로 다루기 어렵다. 대상별 승인된 state transition과 관련 actor/event가 있는지 확인하는 규칙을 추가한다.

예를 들어 권한 변화는 토큰 identity·프로세스 세대·인증/서비스 수명주기와 함께 해석한다. callback·CI 관련 값이 읽히지 않는 것을 “0으로 지웠다”고 표현하지 않는다. 현재 상태가 안전하다고 과거 우회가 없었다고 판단하지 않는다.

데이터 invariant는 제품·OS 동작에 맞는 구체적인 규칙이어야 한다. 임의의 kernel writable data 변화 전체를 악성으로 분류하지 않는다. 정상 보안 제품, 디버거, 업데이트, suspend/resume의 상태 변화를 반드시 포함한다.

### K08. 수집 경로의 건강도와 sensor tampering

source registration 상태, kernel timeline sequence, ETW session loss, module/layout cache freshness, writer backlog, 외부 수신 receipt를 관측한다. 지원되는 소유 fixture에서만 작은 정상 이벤트를 발생시켜 end-to-end 경로를 시험하는 선택적 canary를 둘 수 있다.

canary가 보이지 않는 결과도 resource pressure·provider 비활성·접근 제한일 수 있다. **sensor impairment candidate와 의도적 tampering을 분리**한다. 같은 kernel 권한의 공격자가 센서를 완전히 장악하면 in-guest 자체 검증만으로 이를 배제할 수 없으므로 외부 수집 신뢰를 연결할 수 있어야 한다.

### K09. 세션·그래픽스·입력 경로

기존 graphics data pointer와 input stack 검사를 session ID·adapter/context·driver generation으로 한정한다. 정상 GPU driver 데이터에 kernel-address 모양 값이 있다는 이유만으로 DDI hook으로 표현하지 않는다. 정확한 슬롯 역할을 모르면 candidate로 남긴다.

게임 render/input 이상은 사용자 overlay, win32k session mapping, graphics driver callback, 실제 present/input event를 서로 다른 source로 연결한다. 내용이 일치하거나 PFN이 같다는 사실이 메시지 전달이나 input 생성 주체를 증명하는 것은 아니다.

### K10. DMA·하이퍼바이저 계열을 다른 문제로 취급

CPU 기반 코드 관측은 CPU가 실행하지 않는 외부 DMA 읽기를 직접 관측하지 못할 수 있다. KDP/IOMMU 상태나 CPUID hypervisor bit 하나를 치트 확정 근거로 사용하지 않는다. Microsoft 문서도 DMA remapping과 장치·상태별 보호 범위를 구분한다. [E22]

실제 조사에서는 장치 topology·허용 policy·IOMMU 관련 상태와 host에서 발생한 결과를 보존하고, 외부 장치·firmware 분석은 별도 허가된 acquisition으로 연결한다. 보이지 않는 영역은 명시적으로 남겨 “커널 전체 scan이 깨끗하다”는 잘못된 결론을 피한다.

<a id="s15"></a>
## 15. 은닉 유저 코드·게임핵·악성코드 탐지 설계

### U01. 이미지·VAD·PTE·section을 한 대상 상태로 결합

현재 선택된 모든 프로세스의 EXE/DLL 실행 비교와 재개 가능한 실행 페이지 순회를 유지한다. 다음 단계는 module list, VAD, 실제 PTE, section/control area/file identity가 같은 mapping을 설명하는지 하나의 상태 모델로 만드는 것이다. [R16]

현재 P07 이미지 로드에서는 `!timeline live on /reference <파일>`로 보관한 콜백 파일 객체의 스트림과 조사자가 연 참조 파일의 스트림을 대조한다. 같은 NTFS 파일 안에서도 데이터 스트림은 여러 개일 수 있어 볼륨·파일 ID와 SHA-256만으로 스트림 일치를 판정할 수 없다. 원본에는 비교 결과와 시각, 참조 파일의 길이·SHA-256·읽기 시각이 남는다. 보호된 영수증과 별도로 보관한 사본으로 같은 스트림과 다른 스트림을 각각 재검증할 수 있다. 로드 뒤 매핑의 수명과 이후 VAD·PTE·실행 페이지의 연결은 해당 시점의 관측이 더 필요하다. [이미지 로드 원본 검증 절차](TIMELINE_COMMAND_USAGE.ko.md#이미지-로드-원본-검증)

불일치는 `loader_unlisted_image`, `private_executable`, `image_bytes_modified`, `unexpected_permission`, `backing_unverified` 등 관측 사실로 나누고 특정 주입 기법명은 추가 증거가 있을 때만 붙인다. 헤더가 없다는 이유로 버리거나 MEM_IMAGE라는 이유로 정상 처리하지 않는다.

mapping이 존재하지만 실행 permission이 없는 현재 상태와, 과거 execution evidence는 별도로 보존한다. 레이아웃 변화 없이 내용만 바뀌는 경우를 놓치지 않도록 주기적 content 재검사와 이벤트 기반 검사를 병행한다.

### U02. thread-pool은 시작 함수 하나가 아니라 작업 관계로 본다

기존 WorkerFactory 시작 루틴 관측을 “전체 thread-pool 지원”으로 확대하지 않는다. SafeBreach의 원본 연구는 여러 작업 객체·큐 경로가 존재한다는 동기를 제공하지만, 그 연구만으로 현재 Windows 내부 layout을 확정할 수는 없다. [E16]

제안 runtime adapter는 정확한 ntdll/image/schema 조합에서 TP work, timer, wait, I/O completion 및 해당 backend가 확인할 수 있는 다른 작업 계열을 분리해 수집한다. 객체별 상태, callback 슬롯, owner pool, queue membership, 관련 handle/section과 code-version을 관측한다. encode된 값이나 private layout이 확인되지 않으면 그 경로는 unsupported로 남긴다.

작업이 큐에 있다는 사실, 실행 가능 상태라는 사실, 실제 실행 event가 있다는 사실을 다른 fact로 기록한다. 모든 TP 객체를 강제로 활성화하거나 callback을 호출해 시험하지 않는다. 소유 fixture에서 각 작업의 정상 lifecycle과 미실행·취소 상태를 대조한다.

### U03. TLS·VEH·VCH·KCT·instrumentation의 깊이 확장

기존 참조를 공통 code verifier와 recipe에 연결하고, 등록 metadata·root·slot·target을 모두 보존한다. TLS directory 변조와 callback code 변조, 등록과 실행은 별도 claim이다. 2026년 TLSCheck 2.0은 TLS metadata와 code를 함께 조사하는 연구 근거로 참고하되, 논문의 평가치를 KnLiveDbg의 탐지율로 가져오지 않는다. [E17] [R16]

KCT는 native x64 후보 prefix와 전체 길이 미확정 범위를 구분한다. WOW64를 지원하려면 대상 PEB, architecture, pointer width, 정확한 table semantics를 별도로 검증한다. 64개의 후보를 읽었다는 사실을 전체 테이블의 완전성으로 승격하지 않는다.

### U04. 정상 JIT와 악성 익명 코드의 구별

익명 실행 영역은 JIT·동적 instrumentation에서도 나타날 수 있다. runtime별 code publication, method/module identity, generation·invalidation, heap ownership, code-range event를 가능한 범위에서 수집해 출처를 보강한다.

“JIT runtime이 로드되어 있다”는 프로세스 전체의 private RX 허용 사유가 아니다. 특정 range가 runtime의 code generation과 대응하는지 확인한다. runtime 이벤트가 없거나 손실됐으면 `jit_provenance_unknown`으로 남기며, unsigned·entropy·RWX 같은 단일 특성만으로 악성 판정을 만들지 않는다.

.NET과 native game runtime, browser V8 등은 adapter를 분리하고 정확한 버전 지원 범위를 기록한다. 서로 다른 runtime의 예외를 프로세스 이름 기반 allowlist 하나로 합치지 않는다.

x64 .NET Framework 정상 대조군은 산술식을 컴파일·실행하면서 자체 ETL에 각 메서드의 JIT 시작과 로드를 남긴다. 이미지 경로 헌트가 같은 프로세스 세대를 관측하는 동안, 판독기는 각 회차의 시작과 끝에서 QPC를 직접 기록한다. 재생기는 메서드·모듈·CLR 인스턴스와 두 시각을 대조해 전체 헌트 구간에 들어온 선언과 개별 회차에 겹칠 수 있는 선언을 구분한다. 공급자를 끈 대조군에서도 등록한 산술식 수를 분모에 남긴다. [정상 CLR 워크로드 실측 절차](BENCHMARK_CORPUS.md#compare-a-private-clr-workload-with-image-path-hunt-rounds)

### U05. 게임 빌드 manifest에 객체 수명을 추가

이미 있는 `GameBuildManifest` 계열을 다시 만드는 대신, manifest가 설명하는 **객체의 현재 유효성**을 검증하는 adapter를 추가한다. object root와 vptr offset·허용 slot 범위뿐 아니라 object generation, allocator/container membership, destroy/GC 단계, secondary vptr와 상속 subobject 정보를 포함한다. 현재 roadmap도 게임 객체 수명을 별도 미완료 범위로 둔다. [R05]

자체 UE 게임에서는 가능하면 엔진이 승인한 진단 지점이나 읽기 가능한 generation 정보를 사용한다. 외부 프로세스에서 객체를 읽는 경우 전후 generation과 관련 list/container를 재확인하고, 생성·소멸 중인 객체는 보류한다. 단순히 vptr이 달라졌다는 이유로 object lifetime을 무시해서는 안 된다.

이 검사는 서버의 gameplay 검증을 대체하지 않는다. 정상 코드를 사용해 데이터만 읽는 외부 보조 도구는 코드 변조·private RX 없이 동작할 수 있다. 그 경우 허가된 driver-channel 관측, 입력·출력 관계, 서버 측 비정상 행위 근거를 추가하되 독립적인 주장을 섞지 않는다.

### U06. 스레드 시작 주소와 현재 실행을 구분

현재 X0/X1 구분을 보존한다. 시작 주소, queued APC, raw stack word, saved trap context, PSS context는 실행 trace가 아니다. 유효한 unwind metadata로 복원한 frame도 특정 시점의 전체 실제 제어 흐름과 동일하지 않다. [R03] [R16]

새 stack analyzer는 frame별 `unwind_verified`, `heuristic_pointer`, `unknown`, code-version correspondence를 표시한다. 정상 coroutine·fiber·managed runtime·exception·tail call을 음성 대조군으로 넣는다. CET/CFG 관련 metadata가 존재한다고 모든 간접 호출과 데이터가 정상이라고 결론 내리지 않는다.

### U07. 순간 주입·암호화/NX 전이를 시간 사건으로 보존

지원되는 memory/process/thread event가 있으면 identity-bound capture를 우선 예약하고, 전체 프로세스 정밀 스캔 완료를 기다리지 않는다. first bytes, protection, allocation base, 관련 module/section identity를 작은 read set으로 먼저 확보한다. 이후 나머지 범위를 순환 캡처한다.

다음 관측에서 코드가 사라졌다고 사건이 해결됐다고 표시하지 않는다. deallocation·protection 변경·실패·process exit·일시 미관측을 나누고, 관측 간 공백을 유지한다. 특정 sleep-encryption 기법을 모방하는 운영 코드보다, 소유 fixture의 짧은 상태 전이와 정확한 ground-truth time window를 먼저 만든다.

### U08. 악성코드 기능 분석을 보존된 증거 위에 추가

실행 영역·PE·script·설정 후보를 독립 사용자 모드 worker에서 정적 분석한다. YARA-X 같은 규칙 엔진은 source·rule hash·engine version·스캔한 정확한 byte intervals를 기록하는 선택적 enrichment로 사용한다. 누락 페이지를 0으로 메우거나 서로 떨어진 영역을 붙여 가짜 pattern match를 만들지 않는다.

YARA-X v1.23.0은 2026-11-05 게시된 것으로 확인했다. 이 사실은 연계 대상과 회귀 검증 버전을 고정하는 데 의미가 있으며, 그 버전을 사용하면 악성코드 탐지 우위가 확보된다는 뜻은 아니다. [E07]

난독화된 code의 함수·API·문자열·설정 복원은 별도 binary analysis worker와 연결할 수 있다. export 결과는 원본 hash, origin VA/RVA, 복원한 range, 추론과 관측의 구분을 유지한다. 재컴파일·에뮬레이션 결과는 실제 수집한 실행 증거를 대신하지 않는다.

### U09. EDR impairment·persistence·네트워크 행위를 사건으로 연결

ESET의 GentleKiller 원본 분석처럼 보안 기능 무력화는 한 driver 이름보다 넓은 정책·서비스·제품별 효과와 연결된다. 현재 저장소의 특정 이름·목록은 그 당시 snapshot으로 취급하고 자동 최신 threat feed로 간주하지 않는다. [E18] [R03]

관측 가능한 service/driver lifecycle, callback 변화, WFP·필터 정책, 파일·registry persistence, process access·network flow를 target generation으로 연결한다. 지원하지 않는 provider·사라진 과거 이벤트는 unknown으로 유지한다. “보안 제품이 느려졌다”와 “특정 주체가 기능을 무력화했다”의 claim을 구분한다.

<a id="s16"></a>
## 16. 실제 실행·쓰기 관측: ETW·PT·VMI·TTD

### 16.1. 현재 trace importer의 정확한 위치

현재 normalized importer는 producer가 제출한 context·loss·code hash·sample 형식의 일관성을 검증한다. 실제 raw PT/ETW/TTD decoder나 live VMI 수집기가 생긴 것은 아니다. X2로 보고된 sample도 producer authenticity와 runtime mapping이 검증되지 않았다면 **보고된 실행 표본**이지 독립적으로 확인한 실행이 아니다. [R03] [R05] [R06]

이번 확장은 이 importer를 폐기하지 않고 각 실제 producer 앞의 normalization 계약으로 사용한다.

### 16.2. 증거 수준과 신뢰 축을 분리

| 수준 | 의미 | 추가 조건 |
|---|---|---|
| X0 | 등록·포인터·코드의 정적 참조 | 타입·slot 의미·target identity |
| X1 | 저장되거나 조회된 실행 관련 문맥 | process/thread generation·capture interval |
| X2 | 실제 CPU sampling 계약의 실행 표본 | 인정된 producer·CPU/AS/VTL·code-version·손실 |
| X3 | 관측 구간의 제어 흐름 | raw trace decode·sideband·정확한 코드·trace gap |
| X4 | 특정 메모리 동작과 결과의 한정된 관측 | write/read semantics·대상 수명·반영 여부 |

이 수준은 신뢰 점수가 아니다. 출처 미확인 파일이 `X4`라고 주장해도 `reported_level=X4`, `verified_level=unqualified`가 가능해야 한다. 반대로 신뢰할 만한 X0는 유용한 사실이지만 실제 실행을 의미하지 않는다. 행위자·의도는 X4에서도 자동 확정되지 않는다.

### 16.3. ETW 기반 실행·스케줄링 adapter

첫 구현은 지원되는 kernel profile/context-switch/thread/image event와 정확한 source contract를 사용해 타깃의 실행·대기 구간을 얻는 것이다. event schema·keyword·stack capture·권한·손실 상태를 그 실행의 manifest에 기록한다. source가 제공하지 않는 CPU·thread generation·code-version 정보를 추측해 채우지 않는다.

일반 ETW와 ETW-TI를 “모든 kernel API 또는 모든 메모리 접근을 보여 주는 센서”로 취급하지 않는다. 구독 권한과 실제 이벤트 범위가 부족하면 다른 source를 제안하거나 unobserved로 남긴다. 정상 보안 정책을 바꾸는 우회 조치를 자동 실행하지 않는다.

현재 구현에서는 [자체 ETW 공급자의 기록 위치와 시간](TRACE_IMPORT.md#verify-etw-marker-placement)을 먼저 확인한다. 기록 스레드는 상속한 CPU 범위를 지키며, 각 호출 전후의 CPU와 성능 카운터(QPC)를 남긴다. 제어기는 [같은 스레드 핸들](TRACE_IMPORT.md#check-the-writer-lifetime)로 기록을 허용하기 전과 종료를 확인한 뒤의 생성 시각을 대조한다. 소유 프로세스나 스레드의 식별자·생성 시각이 기록자의 조회와 다르면 쓰기를 시작하지 않는다. 거부된 쓰기도 제어기가 측정한 시간 안에 들어와야 한다. 세션을 종료한 뒤 ETL에서 프로세스·스레드 생성 시각을 담은 표식과 원본 시각, CPU, 손실 수를 대조한다. CPU 번호가 연속된 단일 그룹에서만 위치를 판정한다. [검증 범위](VALIDATION.md#private-etw-marker-placement)는 자체 표식의 전달까지다. 타깃 코드의 실행, 외부 공급자의 손실과 메모리 쓰기 주체는 별도 근거가 필요하다.

저장한 ETL에서는 [CPU 표본과 문맥 전환](TRACE_IMPORT.md#check-the-scheduled-thread-at-a-cpu-sample)을 함께 판독한다. 표본 앞뒤의 같은 CPU 전환에서 실행된 스레드 ID가 표본과 일치하고 두 전환이 모두 한 스레드 수명 기록 안에 들어와야 경과 시간을 표시한다. 수집 시점의 스레드 목록을 사용한 경우와 생성·종료를 관측한 경우를 구분한다. 같은 구간의 다른 표본과 충돌하면 조회 페이지 밖의 원본 기록 번호도 남긴다. [오프라인 검증](VALIDATION.md#cpu-samples-between-context-switches)은 파일 안의 기록을 대조한다. 수집기 인증, 실행 당시 주소 공간과 코드 버전은 추가 근거가 필요하므로 실행 등급은 계속 `unqualified`다.

저장한 ETL의 [CPU 이동 대조](TRACE_IMPORT.md#check-whether-a-sampled-thread-changed-cpus)는 같은 스레드가 직전에 어느 CPU에서 실행을 멈췄는지 찾는다. 현재 실행 구간과 직전 전환이 같은 스레드 수명 안에 있고 원본 전체에서 모순이 없을 때만 두 CPU와 경과 틱을 보고한다. 프로세스 시작 기록을 확인한 경우 이미지와 CLR 메서드의 적재 시점을 각각 비교한다. 적재 기록의 순번과 시각이 일치하지 않거나 전환 시각과 같으면 선후 관계를 보류한다. [공개 ETL에서 확인한 범위](VALIDATION.md#cpu-changes-before-a-sample)는 스케줄러와 적재 기록의 관계까지다. 표본 순간의 코드 바이트와 실제 명령 실행에는 독립 근거가 필요하다.

저장한 CPU 표본의 [프로세스와 이미지 연결](TRACE_IMPORT.md#read-process-and-image-records-for-a-saved-sample)에는 ETL 해시, 페이로드 PID와 프로세스 시작 기록 번호를 함께 쓴다. 스레드와 이미지의 양쪽 기록이 프로세스 시작과 종료 사이에 있고, 각각 표본을 둘러싸는지 원본 순서와 시각으로 확인한다. 프로세스 목록만 관측한 경우에는 세대를 비워 둔다. 스레드나 이미지 목록을 근거로 쓴 경우에는 그 사실을 구분해 표시한다. 같은 페이지의 다른 표본이 같은 기록을 다르게 인용하면 조회를 거부한다. [검증한 범위](VALIDATION.md#process-and-image-records-for-saved-cpu-samples)는 보고서 안의 관계와 상대 주소까지다. 실행 당시 바이트와 주소 공간은 미확인으로 남긴다.

자체 기록 스레드의 [문맥과 코드 바이트 대조](TRACE_IMPORT.md#check-the-writer-context-against-the-executable)는 X1 범위다. 제어기는 지정한 실행 파일 해시를 먼저 대조하고 프로그램 내부의 고정된 지점에서 파일과 메모리를 읽는다. 기록 스레드는 자기 문맥을 얻기 직전과 직후에 같은 지점의 32바이트를 읽는다. 프로그램 카운터, 매핑 기준 주소, 파일 해시, 바이트와 원시 QPC 구간을 표식에 보존한다. 제어기의 종료 시점 재검사, 스레드의 문맥 대조 수, 실제 ETW 전달 수를 각각 판정한다. [실측과 오류 시험](VALIDATION.md#etw-writer-context-and-code-bytes)은 자체 프로세스에 한정한다. 두 관측 사이의 순간적인 변경이나 복원, 외부 수집기의 정체, 커널 CPU 표본의 실행 바이트는 여전히 독립 근거가 필요하다.

기록 프로세스가 종료된 뒤에는 [ETL·v3 보고서·실행 파일 재생](TRACE_IMPORT.md#replay-a-saved-writer-context)으로 전달된 표식을 다시 확인한다. 세 파일의 해시를 수집 시점에 따로 보관한다. 표식의 코드 32바이트와 실행 파일의 해당 구간, 원본 CPU·시각·기록 번호를 대조해 보고서를 재구성한다. 거부된 쓰기는 재생 건수에서 제외한다. [재생 시험](VALIDATION.md#replay-of-saved-etw-writer-contexts)에서 원래 보고서 해시를 교체하면 순서가 맞는 다른 스레드 종료 시각도 일치할 수 있었다. 따라서 수집기 인증과 수명에 대한 독립 검증은 계속 미확인으로 둔다.

[부모 프로세스의 별도 관측](TRACE_IMPORT.md#observe-the-writer-from-its-parent)은 자체 기록 스레드의 종료 시각을 대조하는 경로다. 부모가 직접 시작한 자식의 실행 파일과 프로세스 핸들을 확인한다. 첫 쓰기 전에 기록 스레드의 조회·동기화용 핸들을 복제하고 종료 뒤에도 같은 핸들에서 생성·종료 시각과 종료 코드를 읽는다. 재생할 때 부모 기록의 해시를 따로 지정하면 제어기 보고서에서만 바뀐 종료 시각을 거부한다. [시험 범위](VALIDATION.md#etw-writer-observations-from-the-parent-process)는 이 부모와 자식 사이의 기록 일치까지다. 관측자 인증과 외부 수집 대상의 주소 공간, 실행 당시 코드는 추가 근거가 필요하다.

[별도 프로세스의 .NET 스레드 표본](TRACE_IMPORT.md#managed-thread-samples-from-a-separate-process)은 수집기와 자체 대상의 수명, 표식 시각과 JIT 메서드 범위를 대조한다. Python이 수집기의 실행 파일과 프로세스를 확인하고, 수집기는 직접 실행한 대상 프로세스와 주 스레드의 핸들을 종료 후까지 유지한다. TraceEvent와 별도 판독기가 같은 EventPipe 원본에서 얻은 표본 시각, 대상 스레드, 표본 종류와 스택 맨 위 주소를 대조한다. 표식 사이에 지정한 메서드가 한 번만 적재되고 그 이후 표본 주소가 범위 안에 있을 때만 상대 주소를 기록한다. 순번 누락이나 손실, 겹치는 적재 기록이 있으면 연결을 보류한다.

[검증 범위](VALIDATION.md#managed-thread-samples-from-an-owned-process)는 자체 대상의 스레드 표본과 런타임이 보고한 주소 범위까지다. 기록자의 CPU 번호로 대상 CPU를 추정하지 않는다. 이 경로는 서명되지 않았으며 실행 당시의 주소 공간·코드 바이트와 버전, 수집기 인증은 미검증이다. 정규화한 실행 근거와 분리해 보관한다.

[선택적 JIT 코드 대조](TRACE_IMPORT.md#compare-the-jit-code-around-managed-samples)는 자체 대상의 고정된 메서드를 준비하는 동안 짧은 EventPipe 세션을 추가한다. 수집기는 그 세션이 보고한 메서드와 자체 빌드의 토큰, 대상이 보낸 메서드 식별자를 확인한다. 작업 전후와 두 번의 중간 정지 시점에 같은 자식 프로세스 핸들로 코드 바이트와 매핑을 확인한다. 대상은 수집기의 관측 기록 해시를 본 세션의 마지막 표식에 남긴다.

[재생 검증](VALIDATION.md#managed-code-observations-around-samples)에서는 원본 두 개와 관측 기록의 해시를 따로 확인한다. 같은 적재를 기록한 두 이벤트의 시각은 각각 준비 구간 안에 있어야 한다. 메서드 식별자·주소·크기·플래그가 일치하고 네 관측이 같아야 작업 구간 안의 표본에 양쪽 읽기 번호와 상대 주소를 연결한다. 정지 중인 표본은 제외한다. 조회 사이의 일시적 변경과 복원, 같은 주소의 재매핑 가능성이 남으므로 X2로 승격하지 않는다.

### 16.4. Intel PT adapter

Intel의 libipt는 PT decode를 위한 원본 프로젝트이므로 구현 참고점으로 적절하다. KnLiveDbg에서는 raw stream, decoder version, CPU 정보, ASID/CR3 관련 sideband, image load/unload·code version, loss/discontinuity를 하나의 trace package로 저장하도록 설계한다. [E14]

decoded flow가 가리키는 code bytes는 그 실행 구간에 대응해야 한다. 나중에 읽은 같은 VA의 다른 코드로 decode하면 안 된다. 수집 구간의 변경 코드를 확보하지 못하면 해당 구간을 `code_version_unresolved`로 중단한다.

PT 제어 흐름 해석을 모든 memory operand 값이나 write actor의 완전한 기록으로 확대하지 않는다. API 호출 경로와 특정 데이터 변경의 인과 관계는 추가 데이터·write 관측 또는 trace가 실제로 제공하는 상태에 따라 별도로 평가한다.

현재 main의 [저장된 Intel PT 구간 재생](COMMAND_REFERENCE.md#replay-a-saved-intel-pt-segment)은 원본 스트림 해시와 CPU 정보, 주소 공간, 두 경계 문맥, 유효한 코드 바이트를 [한 기록](TRACE_IMPORT.md#single-segment-intel-pt-input)으로 묶는다. libipt와 별도 패킷 판독기·Zydis가 서로 다른 AppContainer에서 명령 순서를 복원한다. 두 결과가 일치한 범위에서만 생산자가 보고한 X3 경로를 표시한다. 수집기 인증과 실행 당시 매핑은 미검증이므로 `verified_level`은 `unqualified`로 유지한다. [통제된 원본 시험](VALIDATION.md#offline-intel-pt-segments) 이후 실제 장비의 수집·손실·변경 코드 검증과 VMI 연동이 남아 있다.

한 코드 버전 안에서 [간접 호출·점프와 복귀](TRACE_IMPORT.md#intel-pt-branch-targets)의 목적지를 대조한다. 명시된 목적지는 원본 TIP 패킷의 위치·크기와 함께 보존한다. 압축된 복귀는 같은 구간 안에서 확보한 호출 이력과 TNT 결정으로 복원한다. 두 판독기가 분기 순서와 목적지에 동의해야 하며 코드 범위를 벗어나거나 복귀 이력이 부족하면 경로를 비운다. [검증한 범위](VALIDATION.md#intel-pt-target-and-return-checks)는 통제한 단일 구간이다.

[여러 구간의 재생](TRACE_IMPORT.md#ordered-intel-pt-series)은 입력 순서와 원본 해시를 별도 색인에 고정한다. 같은 수집 범위에 속하는 2~8개 구간을 독립적으로 판독한다. 다른 구간이 보고한 손실이나 같은 매핑의 코드 충돌이 있으면 영향받는 경로를 비운다. 경계에서 시각·순번·스레드 수명·주소 공간 등이 다르면 공백이나 변경을 기록한다. 구간별 서명만으로는 선택 순서와 기록의 완전성을 확인할 수 없다. [통제 시험](VALIDATION.md#intel-pt-series-replay-checks)에서 경계가 일치해도 그 사이의 실행을 확정하지 않는지 확인했다.

제어기가 [수집 목록을 별도로 서명](TRACE_IMPORT.md#signed-intel-pt-series-inventory)하면 수집 시 부여한 순번과 색인, 구간별 서명 파일, 종료 상태를 대조할 수 있다. 순번은 수집을 시도하기 전에 부여한다. 목록을 요구한 재생에서 구간을 빼거나 바꿔 색인을 다시 만든 경우에는 원본 목록과 일치하지 않으므로 거부한다. 제어기가 보고한 누락과 수집 중단은 판독 결과와 별도로 보존한다. [이 검증](VALIDATION.md#intel-pt-series-inventory-checks)은 제어기의 진술을 확인한다. 제어기가 보지 못한 손실과 실제 실행 여부는 별도의 독립 근거가 필요하다.

[추적 중지와 재개 사이에서 코드가 바뀐 경우](TRACE_IMPORT.md#code-versions-across-intel-pt-disable-and-enable)에는 한 원본 스트림에서 추적이 켜진 구간을 각각 대조한다. 각 구간의 양 끝에서 같은 버전이 유효해야 한다. 두 판독기가 원본의 중지·재개 주소, 시각과 분기 순서에 동의하고 제어기가 패킷 위치와 바이트를 확인한 경우에만 구간별 경로를 표시한다. 같은 주소를 다시 실행했다고 보고해도 그때의 코드로 새 경로를 판독한다. 꺼진 시간에는 실행을 추정하지 않으므로 전체 판정은 `partial`이다. [통제 시험](VALIDATION.md#intel-pt-disable-and-resume-checks)은 실제 장비에서의 매핑 또는 추적이 켜진 채로 코드가 바뀐 시점을 검증하지 않았다.

### 16.5. AMD 및 다른 CPU의 관측 차이

AMD IBS는 fetch/operation sampling 계열의 정보원이며 PT와 동일한 연속 branch stream으로 취급하지 않는다. CPU별 지원과 활성화 조건을 probe하고 제공하는 증거 수준을 명확히 한다. 같은 UI에서 보여 줄 수 있어도 source capability는 같지 않다. [E15]

특정 CPU 기능이 없는 환경에서도 기본 static/image/object 조사 흐름은 유지한다. hardware backend가 없다는 이유로 모든 분석이 중단되거나, 빈 trace를 정상 실행으로 해석해서는 안 된다.

현재 `main`의 [로컬 CPU 조회](COMMAND_REFERENCE.md#check-local-trace-cpu-features)는 Windows가 보고하는 논리 CPU마다 Intel PT 메모리 출력과 AMD IBS 명령 가져오기·연산 표본 기능을 구분한다. [프로세서 그룹별 확인 절차](ARCHITECTURE.md#local-trace-cpu-inventory)에 따라 조회에 실패한 CPU도 분모에 남기고 조회 전후의 CPU 목록이 다르면 전체 지원으로 판정하지 않는다. [검증 범위](VALIDATION.md#local-trace-cpu-checks)는 로컬 CPU 기능 조회까지다. 수집기 권한, 가상화 정책에 따른 실제 활성화와 원본 기록의 실행 여부는 별도 근거가 필요하다.

### 16.6. 선택적 VMI 쓰기 관측

VMI는 이미 발견한 고가치 code·slot·정책 range의 부족 증거를 채우는 옵션으로 시작한다. 전체 RAM의 모든 접근을 무조건 수집하려는 설계는 비용과 안정성 문제를 키운다.

write fault나 trap은 경우에 따라 명령 실행 전 관측일 수 있으므로, 해당 producer가 실제 commit 또는 후속 상태를 확인하는지 명시한다. instruction, privilege/VTL, CPU, AS root, target mapping, old/new bytes를 확보한 범위에서만 `write_observed`를 부여한다. GPU·DMA에 의한 변경은 CPU write trace만으로 주체를 정할 수 없다.

Hyper-V/VBS와 다른 hypervisor의 공존은 추정하지 않는다. 별도 소유 lab VM에서 backend별 지원 조합을 검증한다. HyperDbg·DRAKVUF는 설계 참고 및 비교 대상이지만 현재 host와 동일 기능·보안 상태를 자동 지원한다고 가정하지 않는다. [E09] [E20]

### 16.7. TTD는 사용자 모드 사건의 선택적 재현 경로

Microsoft TTD는 사용자 모드 trace에 대한 경로로 한정한다. 이를 전체 kernel record/replay라고 표현하지 않는다. 승인된 사용자 프로세스의 복잡한 loader/runtime 사건에 대해 WinDbg의 정식 분석 경로를 adapter로 사용하고, trace artifact·query·result·code-version을 연결한다. [E13]

분석을 위해 PPL이나 시스템 보호를 자동으로 낮추지 않는다. 지원되지 않는 protected target은 capability에 명시한다. TTD를 켠 실행 자체가 원래 타이밍을 바꿀 수 있으므로 일반 수집과 별개의 실험 실행으로 기록한다.

### 16.8. 외부 실행 관측의 승인 기준

현재 main에서는 [PT 수집 제어기의 서명](TRACE_IMPORT.md#signed-intel-pt-controller-statement)을 검증할 수 있다. 운영자가 별도로 확보한 공개키와 세션 ID를 사용해 제어기가 서명한 원본·구간·문맥의 해시와 수집 범위를 대조한다. 서명 검증을 요청하면 불일치 시 판독기를 시작하지 않는다. 검증에 성공해도 실제 수집 프로세스의 정체와 실행 당시의 매핑은 미확인으로 남는다. 기록 손실 등으로 경로를 복원할 수 없을 때는 서명 확인 결과와 경로의 공백을 함께 보존한다.

[관측기 실행 서명](TRACE_IMPORT.md#verify-a-signed-observer-launch)은 자체 ETW 표식의 X1 경로에 적용한다. 감독자는 별도로 승인한 인터프리터와 관측 패키지를 직접 실행하고, 관측기 프로세스의 식별자·생성 시각·종료 상태와 QPC 범위를 확인한다. 실행별 확인값과 원본 네 파일의 해시를 함께 서명한다. 재생 시 독립적으로 보관한 공개키, 확인값, 승인 해시로 검증한 경우에만 감독자가 확인한 실행으로 표시한다. [대조 시험](VALIDATION.md#signed-etw-observer-launches)에서는 제어기와 부모 기록을 함께 수정하고 해시를 다시 계산해도 원래 서명과 불일치했다. 런타임 전체의 무결성, 외부 수집기, 실제 CPU 실행과 코드 매핑은 이 서명으로 검증할 수 없다.

[감독자의 기록 스레드 수명 검증](TRACE_IMPORT.md#verify-the-etw-writer-lifetime-at-the-supervisor)은 자체 ETW 기록을 시작하기 전에 프로세스와 스레드의 조회·동기화용 핸들을 확보한다. 감독자가 실행 파일과 소유 관계, 생성 시각을 대조한 뒤에만 기록을 허용한다. 종료 후에도 같은 핸들에서 생성·종료 시각과 종료 코드를 읽는다. 감독자가 최종 파일을 다시 재생하고 서명한 수명과 두 보고서의 관측값이 모두 일치해야 v4 재생에서 수명 검증을 인정한다. [대조 시험](VALIDATION.md#supervisor-observation-of-live-etw-writer-handles)에서는 서명 전에 두 보고서의 종료 시각을 함께 수정해도 감독자가 이를 거부했다. 검증 범위는 신뢰한 호스트에서 직접 관측한 자체 기록 스레드로 한정한다. 다른 대상의 수명, 당시 코드 매핑과 실제 CPU 실행은 미검증으로 남는다.

[자체 .NET 수집기의 실행 서명](TRACE_IMPORT.md#verify-a-signed-managed-collector-launch)에서는 감독자가 승인한 파일로 수집기를 실행하고, 대상 프로세스와 주 스레드의 핸들을 따로 보관한다. 감독자가 두 객체의 소유 관계와 수명을 확인한다. 대상은 작업 전에 외부에서 지정한 실행별 확인값을 EventPipe에 기록한다. 감독자는 별도 관측과 원본 재생 결과를 대조한 뒤 수집기 해시와 실행 수명, 대상의 두 수명 기록, 원본 해시를 Ed25519로 함께 서명한다. 재생에 필요한 공개키 지문과 확인값, 수집기 해시는 원본과 분리해 보관한다.

[실측과 오류 시험](VALIDATION.md#supervised-managed-sample-captures)에서는 종료 시각이 한 틱 다르면 서명을 거부했다. 실제 메모리 영역 크기가 변한 실행에서는 서명된 수명과 표본을 보존하고 코드 연결은 보류했다. 감독자의 서명 검증과 실행 등급은 독립적으로 판정한다. 검증 범위는 신뢰한 호스트에서 직접 실행한 자체 대상에 한정한다.

[자체 메서드의 JIT 버전 대조](TRACE_IMPORT.md#compare-sampled-jit-versions)에서는 준비 및 네 작업 구간의 보조 원본을 연속 기록과 대조한다. 같은 메서드의 여러 코드가 함께 남을 수 있다. 각 표본의 스레드와 주소, 앞뒤 읽기에서 확인한 바이트와 매핑을 확인한다. 이전 표본과 이후 표본 사이에 새 코드의 두 로드 시각이 모두 들어오고, 두 코드의 주소 범위가 겹치지 않으며 바이트가 다른 경우에만 [관측된 표본의 변화](VALIDATION.md#managed-jit-version-comparisons)를 보고한다.

조회한 메모리 영역의 크기만 달라지면 해당 읽기 쌍의 연결을 보류한다. 같은 주소의 재사용, 손실, 바이트 변경 등으로 연결이 모호해지면 전체 오프셋을 비운다. 이 대조로 두 읽기 사이의 변경이나 복원, 같은 주소의 실제 재매핑, 정확한 전환 시각과 CPU 실행을 입증할 수 없다.

[모듈 해제 뒤 같은 주소를 다시 사용한 경우](TRACE_IMPORT.md#check-address-reuse-after-module-unload)는 별도 수집 모드에서 검증한다. 자체 작업이 고정 어셈블리를 네 번 적재한다. 각 세대에서 준비·실행·해제를 구분하고 모듈과 어셈블리의 적재·해제, JIT 메서드, 작업 전후의 코드와 매핑, 해제 뒤 이전 주소의 메모리 상태를 대조한다. 새 세대가 같은 주소와 식별자를 사용해도 이전 세대의 표본을 넘겨주지 않는다.

[실측과 오류 시험](VALIDATION.md#managed-module-unload-and-address-reuse)에서는 해제 뒤 비어 있던 주소에 다른 바이트가 관측됐다. 두 세대가 공유하는 주소 범위에 각각 표본이 있을 때 원본 순번을 표시한다. 메서드별 해제 이벤트는 확인되지 않아 모듈 수명과 관측한 시점의 메모리 상태를 근거로 삼는다. 이 결과는 임의 대상의 연속적인 주소 공간 관측과 실제 CPU 실행을 보증하지 않는다.

[동적 메서드별 해제 대조](TRACE_IMPORT.md#check-individual-dynamic-method-unloads)는 같은 모듈에서 메서드가 해제돼도 메모리 페이지가 남을 수 있는 경우를 다룬다. 자체 산술식을 컴파일하는 동안 별도의 대리자를 유지한다. 연속 기록과 보조 기록에서 각 메서드의 JIT 시작·적재·해제 시각, 식별자와 원본을 대조한다. 두 해제 기록이 같은 스레드를 가리키고 각 시각이 해제 요청과 완료 사이에 있어야 한다. 해제 뒤의 페이지 상태는 별도로 기록한다.

[실측 결과](VALIDATION.md#individual-dynamic-method-unloads)에서 서로 다른 코드가 같은 메서드 ID와 주소를 썼다. 표본은 해당 세대의 작업 구간과 코드 범위 안에서만 연결한다. 한쪽 해제 기록이 없거나 손실·매핑 충돌이 있으면 연결을 보류한다. 같은 기록 스레드의 순번을 따라 시각이 역행해도 전체 연결을 보류한다. 이 대조로 표본 순간의 바이트나 실제 CPU 실행을 입증할 수 없다.

[CPU 표본의 CLR 수명 대조](TRACE_IMPORT.md#inspect-clr-lifetimes-at-the-same-start-address)는 원본 해시와 프로세스 시작 순번, 메서드 적재·해제 순번으로 수명을 구분한다. 같은 시작 주소와 메서드 ID가 다시 나와도 앞뒤 수명을 합치지 않는다. 현재 표본과 양쪽 끝의 QPC 차이를 구하고, 앞뒤 코드 범위가 표본 주소를 포함하는지 따로 확인한다. 저장한 페이지의 다른 수명이 표본 시각에 같은 주소를 덮으면 판정을 거부한다. [실측](VALIDATION.md#clr-lifetimes-at-a-sampled-address)에서 CPU 이동과 메서드 수명은 공개 ETL로, 주소·ID 재사용은 자체 작업의 CLR 기록으로 확인했다. 한 원본에서 CPU 표본과 주소 재사용을 함께 확인하는 일과 표본 순간의 코드 바이트 검증은 남아 있다.

[CPU 표본 두 건의 CLR 수명 비교](TRACE_IMPORT.md#compare-two-cpu-samples-across-clr-lifetimes)는 한 ETL의 표본 순번 두 개를 지정한다. 같은 프로세스 세대에서 두 주소가 모두 두 메서드 범위의 교집합에 있고, 기록 순서와 QPC 양쪽에서 해제가 다음 적재보다 앞서야 범위 재사용으로 판정한다. [시험 결과](VALIDATION.md#comparing-two-sampled-clr-lifetimes)에는 원본에서 관측한 사실과 통제 입력의 판정을 구분해 기록했다. 실행한 코드 버전과 실제 명령은 미검증이다.

[자체 계산 구간과 CPU 표본을 한 원본에서 대조하는 절차](TRACE_IMPORT.md#find-cpu-samples-around-arithmetic-address-reuse)에서는 실행별 식별자, 계산 결과, 스레드와 QPC 구간을 ETW 표식에 담는다. 같은 ETL의 메서드 이름과 JIT 시작·적재·해제 기록, 프로세스와 스레드 수명, CPU 표본과 전환 기록을 대조한다. 동일 시작 주소에서 재사용한 범위를 찾으면 Windows 판독 결과와 네이티브 페이지를 비교한다. [검증](VALIDATION.md#arithmetic-windows-and-cpu-sample-selection)에서 실제 계산 구간과 실제 CPU 표본은 별도 원본으로 관측했다. 수집 프로필은 확인했으며 한 원본에서의 실측이 남아 있다.

[계산 구간 전후의 코드 대조](TRACE_IMPORT.md#compare-code-at-a-reused-arithmetic-address)는 자체 .NET 10 프로세스가 직접 생성하고 유지한 메서드만 대상으로 한다. 동일한 시작 주소와 길이를 가진 두 수명에서 각 계산 전후의 해시와 메모리 영역 정보가 일치해야 수명 간 차이를 계산한다. [실측](VALIDATION.md#code-observations-around-arithmetic-windows)에서 주소와 메서드 ID, 영역 정보가 같아도 코드 해시가 달라지는 사례를 확인했다. 두 읽기 사이의 변경·복원과 표본 순간의 정확한 바이트는 확인할 수 없다. 이 관측은 실행 증거 등급을 높이지 않는다.

[같은 실행의 ETW와 EventPipe를 대조하는 경로](TRACE_IMPORT.md#cross-check-arithmetic-thread-samples-with-etw)에서는 부모가 별도 JIT 기록에서 읽을 범위를 얻고 자식의 대기 구간에 코드를 읽는다. 자식은 계산 직전·직후의 해시와 매핑을 자체 ETL에 기록한다. 감독자가 확인한 수명, ETL 해시, 연속 기록과 메서드별 보조 기록을 서명에 연결한다. [검증](VALIDATION.md#signed-arithmetic-observations-in-etw-and-eventpipe)에서는 두 관측이 다르면 모든 표본의 오프셋을 보류했다. 같은 호스트의 두 프로세스에서 읽은 값이 일치해도 EventPipe 스레드 표본은 X2의 CPU 표본으로 인정하지 않는다.

[서명된 실행과 병합 ETL 대조](TRACE_IMPORT.md#compare-a-signed-arithmetic-run-with-a-merged-etl)에서는 자체 ETL과 별도 해시로 고정한 병합 ETL의 여섯 계산, 코드 읽기 12회, CLR 기록 18건을 비교한다. 표식에 들어 있는 QPC와 실행 주체, 코드 해시와 영역, CLR 속성이 일치해야 한다. 세션별 헤더 시각은 [서명된 전환 구간과 순서](ARCHITECTURE.md#matching-two-arithmetic-recordings)로 검증한다. 감독자의 핸들 확인 시점과 종료 전후의 수명 경계를 만족할 때만 같은 메서드 세대에 속한 CPU 표본과 EventPipe 표본의 순번·시각·오프셋을 따로 남긴다. 서명은 추가 ETL에 적용되지 않는다. [두 세션의 실측](VALIDATION.md#arithmetic-replay-with-a-separate-etl)은 시각과 내용의 대조까지 확인했다. 같은 실행에서 커널 CPU 표본을 수집하고 표본 순간의 바이트를 독립적으로 검증하는 일은 남아 있다.

실제 producer가 연결됐다고 즉시 trusted로 표시하지 않는다. 소유 코드의 알려진 instruction/address sequence, thread migration, module unload/remap, code 변경, buffer overflow, clock skew, VM restart를 포함한 검증이 필요하다. 외부 수집기 인증, 수집 범위의 설명, raw evidence 보존과 독립 decode가 함께 있어야 한다.

<a id="s17"></a>
## 17. I/O·대기·교착·성능·크래시 원인 분석

보안 탐지만 잘해도 “커널의 모든 것을 분석”하는 목표에는 부족하다. 정상 장애와 악성 변경을 구별할 수 있어야 false positive를 줄이고 실제 원인에 접근할 수 있다.

### 17.1. IRP 상태를 이벤트 수명으로 확장

현재 요청 그래프는 단일 관측의 thread/request/stack/reference이며 `UnknownOutcome`을 유지한다. 이 상태는 정확하다. 다음 단계는 provider가 입증하는 request generation과 dispatch/pending/completion 사건을 연결하는 것이다. [R03] [R05]

제안 state machine은 다음과 같다.

```text
RequestObserved
  -> DispatchObserved
  -> PendingObserved
  -> CompletionObserved
  -> RetiredWithKnownOutcome

Any state -> ObservationGap / IdentityConflict / UnknownOutcome
```

모든 요청이 모든 상태를 거칠 필요는 없다. 이벤트가 빠졌다고 가상의 중간 전이를 만들지 않는다. IRP 주소는 재사용되므로 address-only join을 금지한다. `Cancel` flag나 `IoStatus.Status`의 한 번의 관측, 목록에서 사라짐만으로 완료·취소를 확정하지 않는다.

공개 이벤트가 충분하지 않은 세부 경로는 소유 fixture·정식 필터 또는 승인된 lab backend로 확장한다. raw dispatch pointer 교체를 일반 센서의 필수 경로로 삼지 않는다.

협력형 미니필터의 요청 기록은 연결별 캡처 ID와 요청 세대로 구분하며, 원본 페이지의 해시와 이벤트 바이트 위치로 재생한다. 오프라인 재생기는 출력이 원본과 같은 파일을 가리키면 쓰기 전에 종료한다. Windows 사용자 모드 fixture에서 하드링크와 파일을 여는 도중 대상이 달라진 경우를 검증했다. [원본 페이지 보존 검증](VALIDATION.md#preserving-kernel-io-pages-during-replay)

같은 연결에서 차례로 저장한 원본 2~16개의 해시를 각각 확인하고, 각 파일의 첫 페이지가 기록한 마지막 순번까지만 합산한다. 중복 순번은 원본 바이트가 일치할 때 한 번만 세고 모든 출처를 남긴다. 파일별 판정과 누락 범위는 합산 후에도 보존한다. 대기 중이던 요청은 이후 상위 계층의 결과와 관측된 모든 계층의 참조 해제가 확인될 때만 결과와 연결한다. 요청 세대 순서가 뒤바뀌면 관련된 모든 세대의 상태 판정과 시간 계산을 보류한다. [연속 기록 재생](COMMAND_REFERENCE.md#replay-successive-kernel-io-traces)과 [링 버퍼 덮어쓰기 검증](VALIDATION.md#replaying-successive-kernel-io-traces)을 참고한다.

같은 파일을 동시에 읽는 두 요청은 성공·취소 건수가 맞아도 호출자별 결과가 뒤바뀔 수 있다. P13의 협력형 시험에서는 실제 작업자 PID를 확인하고 첫 요청의 하위 대기 기록을 확보한 뒤 두 번째 읽기를 제출한다. 두 요청이 함께 대기한 기록과 최종 기록을 각각 보존한다. 호출자 응답의 도착 순서와 상태값은 세대 식별에 쓰지 않는다. 세대가 확정된 뒤에만 상·하위 계층별 상태와 전송량을 호출자 응답과 대조한다. 상위 계층 정리 중 관측하지 못한 상태는 호출자가 성공해도 미확정으로 남긴다. [호출자별 대조](COMMAND_REFERENCE.md#compare-pending-read-results-with-the-caller)는 Windows 사용자 모드 읽기와 합성 링 기록으로 [검증](VALIDATION.md#comparing-caller-replies-with-pending-reads)했다. 변경된 미니필터 수집 절차의 실환경 검증은 남아 있다.

저장 ETL에서는 파일 연산의 `FileKey`와 디스크 완료의 `FileObject`를 같은 로거·포인터 폭의 이름 이벤트와 대조한다. 각 이름에 원본 레코드 번호와 QPC를 보존하고, 두 좌표가 모두 일치할 때 파일 연산의 이전·도중·이후를 판정한다. 공개 TaskbarLatency ETL의 읽기 6건에 대응한 이름 기록은 모두 읽기 이후의 rundown이었다. 읽던 시점의 경로와 대기 원인을 확정하려면 그 사이의 키 수명과 이름 변경을 설명하는 근거가 더 필요하다. [파일 이름 근거 검증](VALIDATION.md#recorded-file-names-on-2026-12-02)

저장 ETL에서 개별 읽기·쓰기·플러시의 `FileObject` 수명을 조회할 수 있다. 원본 레코드 번호와 QPC 순서가 모두 맞고, Create와 I/O 양쪽에서 요청 패킷의 완료가 확인되며, 성공한 열기부터 닫기까지 구간이 하나로 정해지면 `bracketed`로 기록한다. Create의 경로 바이트는 열기 시점의 근거로 보존한다. 공개 ETL에서 별도로 선택한 읽기 3건은 이 조건을 충족했다. 앞서 표시한 읽기 6건은 각각 I/O 완료가 확인됐지만 해당 객체의 열기·정리·닫기 기록은 없었다. 이 6건과 스레드 대기를 연결하는 인과 관계는 미확정이다. [파일 객체 수명 검증](VALIDATION.md#opened-file-object-lifetimes-on-2026-12-02)

저장 ETL에서 `--record`와 `--disk-init`으로 파일 연산과 디스크 요청을 각각 선택한다. 같은 로거와 포인터 폭에서 두 패킷의 시작과 완료를 따로 추적한다. 한 스레드 수명 안에 파일 시작, 디스크 시작, 디스크 완료, 파일 완료가 레코드 번호와 QPC 양쪽에서 이 순서로 관측되면 `temporal_candidate`로 기록한다. 공개 ETL에서는 파일 쓰기 두 건이 같은 디스크 쓰기 한 건을 포함했다. 이 관계만으로는 동일 IRP나 대기 해제 원인을 확정할 수 없다. [파일·디스크 요청 수명 검증](VALIDATION.md#file-and-disk-request-lifetimes)

디렉터리 변경 통지와 열거도 원본 레코드 번호로 선택한다. 같은 로거에서 요청부터 종료까지 IRP 값의 중복 사용과 순서를 검사한다. ETWAnalyzer 원본의 변경 통지 6건 중 4건에서 같은 IRP 값의 종료 레코드를 찾았다. 그중 1건은 요청의 완료가 확인됐고, 나머지 3건은 중간에 해석할 수 없는 파일 이벤트가 있어 후보로 남았다. 별도의 열거 요청에서는 열기부터 닫기까지의 수명과 실패 NTSTATUS를 함께 확인했다. [디렉터리 요청 검증](VALIDATION.md#directory-requests-and-scheduler-records-on-2026-12-02)

현재 main의 `--change-witness`는 로컬 NTFS 디렉터리 요청이 돌려준 확장 통지 바이트를 보존한다. 완료된 요청 세대마다 이름 변경 전후의 파일 ID, 부모 ID와 UTF-16 이름을 원본 버퍼 위치에서 확인할 수 있다. 버퍼가 비었거나 레코드가 잘리면 이름 변경 귀속은 미확정으로 남긴다. [통지 수집과 재생](COMMAND_REFERENCE.md#identify-an-ntfs-rename-in-a-waiting-request)

Windows Server 2025에서 두 감시 디렉터리를 번갈아 시험했다. 두 번 모두 커널 파일 공급자의 이름 변경 이벤트와 경로 이벤트가 실제 이름 변경 호출 안에 있었고, 기록된 경로는 열린 디렉터리와 파일에서 확인한 이름에 일치했다. 응용 프로그램은 확장 통지를 받았지만 두 ETL 모두 classic FileIo와 커널 파일 공급자의 디렉터리 통지는 0건이었다. 이 실행에서 통지 IRP의 제출과 완료는 미확정이다. [실측 범위](VALIDATION.md#kernel-traces-of-controlled-directory-renames)

기본 통지 API인 `ReadDirectoryChangesW`는 파일 이름과 동작을 반환한다. 파일 ID와 부모 ID는 수집기가 보관한 핸들에서 따로 읽는다. Windows Server 2025에서 같은 이름 변경을 반복했을 때, 기본 API의 제출 4건 모두에서 발행 스레드와 호출 시각이 일치하는 classic FileIo 통지와 manifest 통지를 한 건씩 찾았다. 확장 API로 수집한 두 ETL에서는 두 공급자 모두 통지가 0건이었다. [두 API의 실측 결과](VALIDATION.md#basic-and-extended-directory-notification-apis)

기본 API로 제출한 각 요청은 두 공급자가 기록한 IRP·파일 객체·발행 스레드·요청 길이·정보 클래스를 대조한 뒤 manifest의 OperationEnd까지 추적한다. 두 디렉터리를 번갈아 시험해 네 요청의 종료를 확인했다. 이름이 바뀐 쪽은 두 번 모두 성공했고 완료 정보가 반환된 168바이트와 일치했다. 반대쪽은 두 번 모두 `STATUS_CANCELLED`였다. classic FileIo 기록에서는 스키마가 확인되지 않은 opcode 84가 중간에 있어 같은 완료를 단독으로 확정할 수 없었다. [완료 검증 기록](VALIDATION.md#basic-and-extended-directory-notification-apis)

드라이버 I/O 이벤트를 켠 Windows Server 2025 실측에서는 기본·확장 API 모두 두 디렉터리의 통지 IRP를 구별했다. 재생기는 같은 실행에서 확인한 디렉터리 파일 ID와 열기 기록, 각 API 호출 전후의 QPC, 발행 스레드의 스택과 CPU 전환을 대조한다. 각 IRP에서 중첩된 디스패치 두 건과 그 반환, 이후의 완료 호출·콜백·반환을 확인했다. 기본 통지는 부 기능 2, 확장 통지는 부 기능 3으로 기록됐다. 확장 요청의 커널 종료 상태와 전송 바이트는 이 이벤트에 들어 있지 않으므로 응용 프로그램이 받은 결과를 별도로 기록한다. [통지 IRP 실측](VALIDATION.md#driver-dispatch-for-controlled-directory-notifications)

최종 네 실행에서는 디스패치 16건 모두 발행 스레드의 스택과 CPU 전환이 일치했다. 취소한 요청의 완료 호출은 허용되는 모든 시계 오차에서 대기 반환 뒤에 있었다. 이름이 바뀐 요청도 원래 IRP에서 완료 호출까지 추적했다. 두 파일 표식에서 구한 시계 오차로는 이 호출이 이름 변경 시작과 대기 반환 사이에 있었는지 확정하기 어려웠다. [최종 Windows Server 검증](https://github.com/kernullist/kn-live-dbg/actions/runs/46935272809)

기본·확장 통지의 최종 결과는 Windows가 원래 `OVERLAPPED`에 기록한 두 필드에서 읽는다. 이름이 바뀐 요청은 기본 API에서 168바이트, 확장 API에서 312바이트를 받았다. 다른 디렉터리의 요청은 `STATUS_CANCELLED`로 끝났다. 완료 포트를 연결한 비교 실행에서는 디렉터리마다 다른 완료 키와 원래 `OVERLAPPED`를 대조해 커널이 전달한 상태 블록을 확인했다. 취소 시 읽은 `Information` 값은 성공 전송량과 구분한다. [원본 요청 종료 결과](VALIDATION.md#terminal-results-for-controlled-directory-notifications)

Windows Server 2025 최종 검증에서는 8회에 걸쳐 원본 요청 16개의 종료 결과를 각 요청의 디스패치·완료 기록과 연결했다. 완료 포트를 사용한 4회에서는 완료 패킷 8건도 원래 요청과 일치했다. 3개 요청은 두 디스패치 반환이 같은 QPC 틱에 기록되어 호출 ID와 같은 CPU의 레코드 순서로 짝을 구별했다. 두 파일 공급자는 각각 종료 이벤트 24,906건을 기록했으나 감시한 드라이버 IRP의 식별자와 일치한 건수는 0이었다. [최종 서버 실측](https://github.com/kernullist/kn-live-dbg/actions/runs/46945577496)

### 17.2. wait graph

통제된 NTFS 이름 변경에서는 응용 프로그램 기록과 커널 ETL이 같은 실행에서 나왔는지 먼저 확인한다. 이름을 변경한 스레드가 작업 전후에 파일을 한 번씩 열고, 두 번째 파일명에 원본 통지 기록과 디렉터리 핸들 이름, 첫 번째 열기 시각을 묶은 해시를 넣는다. 판독기는 실제 파일 열기 레코드 두 건을 찾은 뒤 발행 스레드의 통지 요청과 대기 중 스케줄 전이를 조사한다. [수집과 대조 절차](COMMAND_REFERENCE.md#capture-a-kernel-trace-of-an-ntfs-rename)

기본 통지의 제출 시각에는 두 파일 열기로 측정한 시계 오차 범위를 함께 적용한다. 그 범위에서 후보가 달라지면 시각만으로 요청 세대를 정할 수 없다. 이때는 두 디렉터리의 열기·닫기 구간과 실제 완료가 각각 확인되고, 보관한 경로의 성공 통지 및 반대편 요청의 명시적 취소가 응용 프로그램과 커널 양쪽에서 일치해야 귀속한다. 완료와 ReadyThread 당시의 CPU 문맥은 별도로 기록한다. [디렉터리 요청 재생](TRACE_IMPORT.md#directory-requests-in-a-saved-trace)

기본 통지 대기에서 ReadyThread 스택을 수집할 때는 같은 ETL의 스위치 아웃, ReadyThread, 재배정 레코드를 발행 스레드의 대기 구간과 대조한다. 성공한 통지의 manifest 완료와 ReadyThread 사이의 순서는 양쪽 원본 레코드와 QPC 차이로 남긴다. 같은 시각에 스택 기록이 여러 건이면 각각의 원본을 보존하고 귀속을 보류한다. [ReadyThread 스택 판독](TRACE_IMPORT.md#recorded-stack-at-a-readythread-event)

노드는 thread, wait object, lock, request, device, worker queue다. 간선은 `waits_for`, `owned_by`, `requires_completion`, `scheduled_on`, `blocked_by_policy`처럼 의미를 갖는다. 각 간선은 관측 구간, owner semantics, cancellation/timeout 가능성, evidence ID를 포함한다.

서로 다른 시점의 A→B와 B→A를 합쳐 교착이라고 판정하지 않는다. cycle에 포함된 간선들의 유효 시간 교집합과 객체 수명 조건을 확인해야 한다. recursive lock, shared/exclusive lock, event·semaphore·completion port는 소유·대기 의미가 다르다.

처음 결과는 `potential_wait_cycle`로 두고, 적절한 정지 KD snapshot 또는 반복된 동시성 조건으로 보강한다. 전체 wait graph가 없는 상황에서 일부 cycle 미발견을 “교착 없음”으로 보고하지 않는다.

P13의 [두 읽기 요청 대기 그래프](COMMAND_REFERENCE.md#inspect-the-read-queue)는 보관 핸들로 확인한 발행 스레드 세대, 읽기 요청 세대, 상·하위 필터 인스턴스, 작업 큐와 대기 조건을 연결한다. 각 간선에는 원본 이벤트 순번이나 호출자 기록 위치와 유효 구간을 남긴다. 두 번째 요청의 결과 대기에서 큐를 거쳐 첫 번째 요청의 대기 조건까지 이어지는 경로는 네 간선이 동시에 유효한 시간에 한해 제시한다.

이 시험은 작업자 한 명이 입력 순서대로 요청을 처리한다. 현재 main의 `--queue-timing`은 하위 READ를 큐에 넣고 꺼낼 때 같은 잠금 안에서 QPC를 기록한다. 두 번째 요청이 큐에 머문 시간을 첫 번째 요청의 처리 결정 전후로 나눠 제시한다. 꺼낸 시점부터 대기 함수에 들어가기까지의 시간에는 시험용 지연이 포함될 수 있다.

큐에서 꺼낸 시각을 기록하지 않은 v2에서는 첫 번째 요청의 처리 결정을 하한으로, 두 번째 요청의 대기 함수 진입을 상한으로 둔다. v1에서는 두 번째 요청의 처리 결정이 상한이다. 중간 기록에 아직 나타나지 않은 시각은 미확정으로 둔다. 같은 실행의 ETL에서 두 스레드가 함께 기다린 시간을 구할 때는 두 구간의 교집합에 공통 시계 차이를 적용한다. Waiting과 Ready의 최댓값은 서로 다른 시계 차이에서 나타날 수 있으므로 두 번째 스레드가 CPU를 떠나 재배정되기까지의 시간도 한 구간으로 계산한다. [검증 기록](VALIDATION.md#paired-read-queue-graphs)은 측정값 0과 자료 부족을 구분한다.

P13의 [첫 신호 기록](COMMAND_REFERENCE.md#inspect-the-first-read-notification)은 하위 READ마다 처음으로 이벤트를 설정한 호출의 출처와 시작·반환 시각을 남긴다. 대기 함수가 이미 반환된 뒤에 재개 신호가 올 수 있고, 두 번째 요청은 큐에 있을 때 신호를 받을 수 있다. 최초 신호와 처리 결정 시점의 상태를 각각 보존한다. 호출 구간과 대기 경계가 겹치면 선후를 미확정으로 둔다.

발행 스레드의 동일 실행 기록이 확인되면 신호 시각을 기준으로 Ready 진입과 CPU 재배정까지의 차이를 부호 있는 범위로 표시한다. 범위 전체가 음수이면 해당 사건이 신호보다 먼저 발생했다. 시간 순서만으로 스레드를 깨운 원인을 확정할 수 없다. [검증 기록](VALIDATION.md#first-notification-replay)은 합성 신호와 실제 파이프 읽기를 구분한다.

같은 실행에서 발행 스레드의 대기 구간이 확인된 READ는 [ReadyThread 호출 스택](COMMAND_REFERENCE.md#check-readythread-stacks-for-pending-reads)을 원본 순번으로 조회한다. 요청별로 CPU 이탈과 재배정, 스레드 수명과 로거를 다시 대조한다. 같은 시각에 후보가 여럿이면 원본 페이지와 미확정 사유를 남긴다. 다른 조회에서 CPU 전환으로 확인된 순번을 스택에 재사용할 수 없다. [공개 ETL 대조](VALIDATION.md#pending-read-stack-checks)에서는 스택 판독을 검증했다. 자체 드라이버와 스케줄러를 같은 실행에서 수집하는 시험은 남아 있다.

협력형 READ의 [완료 이벤트 검사](COMMAND_REFERENCE.md#check-read-completion-events)는 발행 프로세스에서 두 수동 리셋 이벤트를 조회 전용으로 복제한다. 각 요청의 `OVERLAPPED`에 넣은 이벤트를 두 복제본과 대조하고, 초기화 직후와 두 요청이 함께 보류된 동안, 호출 반환 뒤에 상태를 확인한다. 같은 이벤트를 다음 읽기에 재사용할 때는 회차를 구분한다. 그래프에는 해당 요청의 하위 보류 구간만 연결한다.

[실제 파이프 시험](VALIDATION.md#read-completion-event-checks)에서 취소와 정상 반환 모두 완료 이벤트가 신호 상태였다. 성공 여부와 전송량은 호출 결과로 확인한다. 이벤트 상태가 바뀐 시각은 관측 구간으로 한정한다. 발행 스레드의 Ready 시각을 대조할 때는 이 구간과 공통 시계 오차를 함께 적용하며, 하위 필터의 재개 이벤트와 발행자의 완료 이벤트를 구분한다.

[파이프 취소 대조 시험](COMMAND_REFERENCE.md#check-cancellation-on-a-windows-pipe)은 드라이버 없이 두 발행 스레드에 읽기 요청을 하나씩 맡긴다. 첫 회에는 0번, 다음 회에는 1번 요청을 취소한다. 취소 응답과 해당 읽기의 종료를 모두 확인한 뒤, 데이터를 쓰기 전에 남은 요청의 이벤트와 스레드별 보류 상태를 다시 확인한다. 두 회차에서 같은 스레드와 이벤트를 사용하되 매번 초기화한 이벤트의 세대를 구분한다.

[Windows 관측 결과](VALIDATION.md#pipe-read-cancellation-controls)에는 I/O가 보류된 채 실행 준비 상태인 스레드도 있었다. 취소 전후에 다른 요청이 계속 대기했는지는 같은 실행의 스케줄러 기록에서 두 표본이 하나의 대기 구간 안에 들어가는지로 판정한다. 서로 다른 대기 구간이 관측되면 연속 대기로 합치지 않는다. 시계 오차나 실행 식별 문제로 구간을 대조할 수 없으면 미확정으로 남긴다.

[스케줄러 기록을 함께 수집](COMMAND_REFERENCE.md#record-the-pipe-control-and-scheduler-together)할 때는 자식 프로세스 실행 전과 종료 후에 각각 8개씩 표식을 남긴다. 원본 ETL에서 같은 실행의 프로세스와 두 스레드를 확인한 뒤, 표식 16개의 시각 범위와 프로세스·스레드 수명에서 얻은 시계 오차 범위가 모두 겹치는 부분만 사용한다. 표식이 빠지거나 범위가 겹치지 않으면 대조 건수를 미확정으로 남긴다.

[Windows 파이프 실측](VALIDATION.md#pipe-reads-and-scheduler-markers)에서는 취소 전후의 표본이 남은 요청의 같은 대기 구간에 속했다. 이 결과는 해당 파이프 시험에 한정된다. 필터 드라이버에서 보류된 요청과 스케줄러 기록의 대조, 스레드를 실제로 깨운 원인은 별도로 검증해야 한다.

현재 main에서는 선택한 두 프로세스의 스레드 사이에서 뮤텍스 소유자, 종료를 기다리는 스레드, 동기 창 메시지 수신자까지 WCT 경로를 재생할 수 있다. 각 단계에 프로세스·스레드 생성 시각, 조회 전후의 핸들 상태, 원본 노드 위치를 기록한다. 같은 회차에서 두 경로가 상대의 대기 중인 스레드에 도달하고 조회 구간이 겹치면 잠재적 순환으로 표시한다. [두 프로세스의 대기 수집과 재생](COMMAND_REFERENCE.md#trace-a-wait-between-two-processes)

두 프로그램이 뮤텍스 핸들, 대기 호출과 반환, 소유권 해제를 별도로 기록하면 두 호출이 함께 진행 중이던 시간의 하한을 구할 수 있다. 같은 부팅·실행에서 WCT가 관측한 뮤텍스 이름과 소유자 스레드 세대를 보관 핸들의 객체 이름 및 참여 프로그램의 기록과 대조한다. 같은 호출을 두 번 이상 관측한 경우에만 첫 조회가 끝난 시각과 마지막 조회가 시작된 시각 사이의 겹침을 계산한다. 타임아웃 후 같은 핸들로 재시도하면 별도 호출로 계산한다. [뮤텍스 대기 수집과 재생](COMMAND_REFERENCE.md#measure-overlapping-mutex-waits-and-their-outcomes)

두 스레드와 보관한 뮤텍스 두 개의 대기 및 소유 관계를 시간 구간별로 재생할 수 있다. 같은 구간에서 네 관계가 닫힌 경로를 이룰 때만 잠재적 순환으로 표시한다. 한쪽 호출이 시간 초과로 끝난 뒤 반대쪽 대기를 시작한 대조 실행에서는 순환이 없었고, 재시도에서는 두 구간이 분리됐다. 표본 사이에 공백이 있다는 사실만으로 두 호출의 선후 관계를 확정할 수 없다. 이 결과로 커널에서 연속으로 대기했는지 또는 교착 상태였는지 판정할 수 없다. [시점별 조회와 순차 실행](COMMAND_REFERENCE.md#replay-mutex-ownership-and-wait-cycles)

한 프로세스의 공유·배타 잠금과 재귀 뮤텍스도 실측했다. 공유 읽기 소유자는 서로를 차단하지 않으며, 쓰기 대기자는 남은 읽기 소유자와 연결한다. 재귀 뮤텍스는 획득 깊이가 바뀔 때마다 구간을 나눈다. 대기 호출 안에서 같은 소유자 집합과 두 번 이상 확인된 대기 표본을 대조한 결과, 읽기 스레드 두 개가 쓰기 대기자의 뮤텍스를 기다릴 때 잠재적 순환 두 개가 동시에 관측됐다. 뮤텍스 시간 초과 뒤 반대쪽 대기를 시작한 경우에는 두 경로가 겹치지 않았다. [공유 잠금과 재귀 뮤텍스 실측](COMMAND_REFERENCE.md#measure-shared-and-recursive-lock-waits)

고정된 작업자 큐에서는 완료 요청이 큐에 머문 구간을 `scheduled_on`으로, 모든 작업자가 이미 일을 맡고 있어 요청을 꺼낼 수 없는 구간을 `blocked_by_policy`로 표시한다. 처리 가능한 작업자 전원이 같은 요청의 완료 이벤트를 기다린다는 관측이 두 회 이상 겹칠 때 잠재적 순환 한 건으로 묶는다. 두 작업자가 모두 바빠도 한 명이 독립 작업을 마치고 요청을 꺼낼 수 있는 경우에는 순환으로 분류하지 않았다. 취소 후 이벤트를 받은 경우와 실제 처리를 구분한다. 이 검증 범위는 별도 프로세스에서 만든 큐 한 개다. [작업자 큐 실측과 재생](COMMAND_REFERENCE.md#measure-worker-queue-waits)

소유자가 뮤텍스를 해제한 뒤 제3의 스레드가 넘겨받아 종료하는 경우도 검증했다. 이때 대기자의 `WAIT_ABANDONED` 반환값만으로 마지막 소유자를 특정할 수 없다. [Windows 실측 결과](VALIDATION.md#cooperative-mutex-waits-on-windows)

커널 ETL에서는 Waiting 상태로 CPU에서 내려간 시각부터 ReadyThread 이벤트까지를 계산하고, 두 스레드 세대의 구간을 대조한다. 보관된 실제 ETL에서 동시에 차단된 10개 구간의 양 끝과 원본 레코드를 Windows TDH로 검증했다. 같은 실행의 뮤텍스로 귀속할 때는 두 프로세스의 시작 명령 해시, 스레드 수명, 시계 오차 범위와 각 구간 안의 WCT 관측을 추가로 요구한다. [스케줄러 대기 실측](VALIDATION.md#simultaneous-waiting-in-a-recorded-kernel-trace)

Windows Server 2025에서 두 프로세스가 타임아웃 후 뮤텍스 대기를 재시도하는 동안 커널 ETL과 WCT를 함께 수집했다. 별도 러너에서 두 번 실행했고, 매번 두 스레드가 동시에 대기한 11개 구간 중 2개에서 양쪽 뮤텍스의 이름과 소유자를 원본으로 확인했다. 다른 실행의 기록을 대입했을 때 일치 건수는 모두 0이었다. 계측되지 않은 커널 자원의 수명과 영구 교착 여부는 Gate 2에 남아 있다. [같은 실행의 뮤텍스 검증 기록](VALIDATION.md#named-mutex-waits-in-a-live-kernel-trace)

프로그램이 자체 대기 기록을 남기지 않아도, 이름을 아는 Windows 뮤텍스는 수집기가 핸들을 보관한 구간의 수명을 확인할 수 있다. `--retain-mutex`는 WCT 노드의 전체 이름을 핸들에서 읽은 이름과 대조하고, 수집이 끝날 때 같은 이름으로 다시 열어 두 핸들이 같은 객체를 가리키는지 검사한다. 프로세스 두 개의 상호 대기를 3회 조회해 대기자와 소유자 세대를 양방향에서 확인했다. 마지막 응용 프로그램 핸들을 닫은 경우와 수집 종료 후 같은 이름으로 새 객체를 만든 경우도 검증했다. 이름 없는 자원의 수명, 조회 사이의 소유권과 영구 교착 판정은 Gate 2의 남은 과제다. [외부 관찰 명령](COMMAND_REFERENCE.md#observe-a-wait-on-an-existing-named-mutex) · [수명 검증 결과](VALIDATION.md#observing-an-existing-named-mutex-on-windows)

Windows의 Process Snapshotting(PSS)으로 수집기가 보관한 뮤텍스의 소유자를 WCT 조회 전후에 따로 읽을 수 있다. 이름 있는 뮤텍스와 부모가 명시적으로 전달한 이름 없는 뮤텍스에서 소유 스레드 교체, 소유자의 종료, 다른 스레드의 재획득을 확인했다. 서로 다른 두 상태가 관찰된 경우에는 앞 표본의 시작부터 뒤 표본의 끝까지를 변화가 일어난 시간 범위로 기록한다. 두 표본 사이에서 해제와 재획득이 모두 끝나면 같은 소유자로 관찰될 수 있다. 이름 없는 WCT 노드와의 객체 동일성, 표본 사이의 연속 소유권과 영구 교착 판정은 여전히 미확인이다. [관찰 명령](COMMAND_REFERENCE.md#sample-mutex-owners-around-a-wait-query) · [소유권 변화 실측](VALIDATION.md#mutex-ownership-changes-on-windows)

현재 main의 디렉터리 I/O 수집기는 한 스레드가 요청별 완료 이벤트 중 하나를 기다리는 경우와 모두를 기다리는 경우를 구분한다. 전체 대기가 성공하면 해당 호출에 포함된 모든 이벤트를 확인한 것이다. 타임아웃이면 취소를 보내기 전에 각 요청을 다시 조회해 이미 완료된 요청과 아직 대기 중인 요청을 구분한다. 조회 사이에도 완료가 발생할 수 있어, 각 결과에는 원본 행과 개별 조회 구간을 붙인다. 이 범위는 수집기가 직접 제출한 요청과 보관한 이벤트에 한정된다. [전체 대기 수집과 재생](COMMAND_REFERENCE.md#wait-for-all-directory-notifications)

디렉터리 통지 저널에서는 발행 스레드가 기다린 이벤트와 해당 이벤트에 연결된 요청 세대를 원본 행까지 추적한다. 대기 배열의 한 항목이라도 객체 동일성을 확인하지 못하면 해당 호출의 관계 전체를 보류한다. 완료 포트에서는 큐에 대한 대기와 개별 요청의 패킷 반환을 구분한다. 시간 초과 뒤 취소 단계에서 받은 패킷은 그때의 호출에만 연결한다. 요청 번호를 지정해도 당시의 전체 대기 조건을 함께 표시한다. [디렉터리 대기 그래프 재생](COMMAND_REFERENCE.md#replay-directory-wait-conditions-as-a-graph)

완료 포트 모드에서는 요청을 제출한 스레드가 패킷을 기다리는 동안 별도 프로세스가 스레드 상태를 읽고, 그 전후에 Windows의 미완료 I/O 플래그를 조회한다. 같은 호출이 돌려준 패킷은 포트, 완료 키, `OVERLAPPED`와 요청별 최종 결과를 대조해 식별한다. 세 디렉터리 실측에서 두 번째와 첫 번째 요청이 차례로 완료됐고, 패킷 없는 타임아웃 뒤에는 세 번째 요청의 취소 패킷이 반환됐다. 각 관측은 저널 원본 행 또는 독립 조회의 바이트로 추적할 수 있다. 플래그는 스레드 전체에 적용되므로 실제로 스레드를 깨운 요청과 커널 대기 객체는 Gate 2에 남아 있다. [완료 포트 대기 실측](VALIDATION.md#thread-io-during-completion-port-dequeues-on-2026-12-02)

저장된 ETL에서는 `--ready-stack`으로 디스크 읽기 완료와 스레드 재실행 사이에 기록된 호출 경로를 확인한다. 공개 TaskbarLatency 기록에서 읽기 6건 모두 DPC가 대상 스레드를 준비 상태로 바꿨고, 각 22프레임 스택에서 NTFS 완료 루틴과 `KeSetEvent`를 확인했다. 원본 로더 기록의 모듈·RVA·PDB 식별자를 별도 판독 결과와 대조했다. 스택에는 신호를 받은 객체나 IRP 인자가 없어 요청별 인과 귀속은 Gate 2에 남는다. [원본 이벤트와 검증 결과](VALIDATION.md#storage-completion-stacks-at-six-readythread-events)

수집기가 직접 제출한 디렉터리 I/O는 `--event-witness`로 요청과 실제 대기 이벤트를 연결한다. 요청마다 제출한 `OVERLAPPED.hEvent`의 복제 핸들을 대기 배열 전체와 비교한다. 순차 wait-any 실측에서는 2번과 1번 요청이 각각 반환 시점의 유일한 신호였고, 순차 wait-all에서는 1번이 이미 신호된 뒤에도 2번이 비신호 상태였음을 확인했다. 같은 디렉터리의 두 요청이 함께 완료된 실험에서는 마지막 신호의 순서를 확정할 수 없었다. 별도 프로세스가 같은 호출 구간에서 발행 스레드의 Waiting 상태를 관측했다. 신호를 발생시킨 커널 실행 주체와 IRP 식별은 Gate 2에 남는다. [요청별 이벤트와 검증 범위](VALIDATION.md#identifying-completion-events-in-directory-waits)

현재 main에서는 지정한 이벤트의 리셋 방식과 신호 상태, 세마포어의 현재·최대 카운트를 상태 변경 없이 읽는다. 수집기 자신이 해당 핸들 배열로 대기한 경우에는 호출 스레드, 전체 대기 조건, 실제 반환값 및 충족된 슬롯을 원본 행과 함께 재생한다. 같은 객체의 별칭은 핸들 비교로 확인한다. 세마포어 카운트가 바뀌어도 이 자료만으로 다른 스레드를 소유자나 해제자로 특정할 수 없다. [이벤트·세마포어 수집과 재생](COMMAND_REFERENCE.md#observe-events-and-semaphore-counts)

별도 승인을 받은 실험에서는 부모가 새로 만든 객체 한 개에만 신호를 보낸다. 자식이 대기 의사를 기록하면 부모는 해당 스레드의 수명과 연속된 두 대기 표본을 확인한다. 재생 시 마지막 표본이 실제 대기 호출 안에 있었는지, 부모의 이벤트 설정 또는 세마포어 해제 호출이 대기 반환 전에 시작됐는지 확인한다. 부모의 호출과 별개로 자식 종료 후 남은 신호와 허가 수를 검사한다. 수동 리셋 이벤트만으로는 소비를 입증할 수 없다. 커널에서 대기를 해제한 실행 주체와 스케줄러 지연은 여전히 미확인이다. [부모 신호의 검증 범위](VALIDATION.md#one-parent-signal-during-a-lab-wait)

저장된 이벤트·세마포어 대기는 한 실행의 핸들 비교와 스레드 생성 시각을 기준으로 그래프로 재생한다. `waits_for` 간선은 대기 배열 전체를 하나의 조건으로 묶고 호출 구간, 유효한 핸들 보유 구간, 시간 제한, 취소와 소유 의미, 원본 근거 ID를 함께 기록한다. 한 항목의 객체 식별에 모순이 있으면 나머지로 조건을 축소하지 않는다. 승인 기록까지 대조한 실험에서는 부모가 신호를 보낸 객체에 `signals` 간선을 추가한다. 이 자료만으로 연속 차단이나 교착 여부를 판정할 수 없다. [대기 그래프 재생](COMMAND_REFERENCE.md#replay-a-saved-object-wait-graph)

각 슬롯의 보고서는 원본 행의 바이트 위치와 길이, SHA-256, 해당 행 안의 JSON Pointer를 제공한다. 수집 프로세스가 종료된 뒤에도 같은 원본에서 보고서를 재현하고 저장본의 해시와 대조할 수 있다. 전체 대기가 타임아웃이면 어느 슬롯이 준비됐는지는 미확인으로 남긴다. [슬롯별 근거 검증](COMMAND_REFERENCE.md#verify-one-slot-in-a-saved-wait)

같은 ETL에서 완료가 확인된 변경 통지 1건은 `OpEnd` 이후 20 QPC 틱에 발행 TID의 `ReadyThread`가 기록됐고, 102틱 뒤 해당 TID가 CPU에 배정됐다. 완료와 준비 이벤트는 같은 CPU의 스레드 실행 구간에 들어간다. 발행 TID의 시작 경계와 신호 대상 객체는 원본에 없어 요청이 대기 스레드를 깨웠는지는 미확인이다. 앞의 수집기 이벤트 대기는 별도 실행이다. [스케줄러 근거 판독 절차](COMMAND_REFERENCE.md#follow-a-directory-request-to-completion)

로컬 NTFS 실측에서는 두 디렉터리에 변경 통지를 제출해 두고, 발행 스레드가 대기 중일 때 별도 프로세스에서 새 파일의 이름을 바꿨다. 두 디렉터리를 번갈아 시험해 매번 이름을 변경한 사용자 스레드, 원본 통지의 파일과 부모, 대기를 충족한 요청 이벤트를 같은 실행에서 확인했다. 커널에서 이벤트를 신호 상태로 바꾼 실행 주체와 IRP 세대, 앞서 분석한 ETL의 깨움 원인은 Gate 2에 남아 있다. [NTFS 이름 변경과 대기 검증](VALIDATION.md#directory-renames-observed-in-a-waiting-request)

Windows Server 2025의 같은 실행에서는 이벤트 대기 중 발행 스레드가 Waiting으로 전환했고, 이름 변경 호출이 시작된 뒤 준비 상태를 거쳐 대기 반환 전에 다시 실행됐다. ETW와 Microsoft TraceEvent가 두 슬롯의 스케줄 전이에 일치했다. 신호된 커널 디스패처 객체와 신호를 발생시킨 실행 주체는 Gate 2에 남는다. [두 슬롯의 커널 기록 대조](VALIDATION.md#kernel-traces-of-controlled-directory-renames)

두 디렉터리를 번갈아 선택한 기본 통지 대기 실험을 두 차례 수행했다. 네 실행 모두 ReadyThread의 스택 하나에서 24프레임이 이미지 범위에 매핑됐고, PID·TID는 이름을 바꾼 스레드와 일치했다. 선택된 요청의 manifest 완료가 ReadyThread보다 첫 검증에서 16·14 QPC 틱, 재검증에서 21·16틱 앞섰다. 재검증 스택마다 17프레임은 `ntoskrnl.exe`, 5프레임은 `ntfs.sys`에 속했다. 함수명을 확인하는 데 필요한 이미지 빌드와 PDB의 대응 기록은 없었고, 신호된 커널 객체와 신호 루틴은 미확인이다. [원본 스택 대조 결과](VALIDATION.md#readythread-stacks-in-controlled-directory-waits)

함수명을 검증할 때는 수집 PC에서 이미지 식별 기록을 보강한 ETL 사본을 사용한다. 원본과 사본에서 두 파일 마커, 요청 세대별 시작·완료, 대기 전이 및 스택 페이로드가 일치해야 한다. 프레임의 모듈과 RVA를 다시 확인하고, 두 이미지 경계의 빌드 식별자와 보관한 PE의 CodeView 식별자를 대조한다. x64 함수 표의 범위와 시작점을 확인한 이름에 원본 스택과 사본의 레코드 번호를 남긴다. [함수 판독 절차](COMMAND_REFERENCE.md#identify-functions-on-the-recorded-directory-wait-stack)

Windows Server 2025에서 두 디렉터리를 번갈아 선택해 다시 측정했다. 원본 ReadyThread 스택은 각각 24프레임이었고, 두 판독기에서 커널 13프레임과 NTFS 4프레임의 함수명이 일치했다. 두 실행 모두 `IofCompleteRequest`, `NtfsCommonSetInformation`, `NtfsFsdSetInformation`, `NtSetInformationFile`이 기록됐다. 선택한 통지의 완료는 ReadyThread보다 각각 17·19 QPC 틱 앞섰다. 이로써 요청 완료와 이름 변경 중 실행된 함수들을 확인했다. 대기 중인 특정 커널 이벤트와 그 이벤트에 신호를 보낸 루틴을 연결하는 증거는 Gate 2의 남은 항목이다. [실측과 대조 결과](VALIDATION.md#function-names-on-the-controlled-directory-wait-stack)

`--wait-objects` 실험에서는 이름을 바꾸는 프로세스가 대기 중인 두 원래 이벤트와 감시용 별칭을 읽기 전용으로 복제한다. Windows에 네 쌍을 비교해 요청마다 같은 이벤트를 가리키는 별칭이 하나인지 확인한다. 이름 변경 전에는 두 이벤트가 모두 비신호 상태여야 한다. 변경 직후에는 선택한 이벤트만, 나머지 요청을 취소하고 발행 프로세스가 끝난 뒤에는 둘 모두 신호 상태여야 한다. 같은 실행의 스케줄러 대기 구간에 첫 상태 관측이 들어가고, 원래 대기 슬롯·디스패치·종료 결과가 일치할 때 선택된 이벤트를 기록한다. 이 이벤트에 신호를 보낸 루틴과 그 호출 인자는 Gate 2의 남은 검증 항목이다. [대기 이벤트 실측](VALIDATION.md#retained-events-in-controlled-directory-waits)

Windows Server 2025에서 두 API와 두 슬롯을 이벤트·완료 포트 모드로 각각 측정했다. 8회 모두 대기 중인 두 객체가 비신호 상태였고, 이름 변경 뒤 원래 대기가 선택한 이벤트가 같은 실행의 스케줄러 전환 및 해당 요청의 드라이버 완료 기록과 일치했다. 이벤트 16개의 동일성과 8번의 대기 선택을 확인했다. 신호를 보낸 루틴을 식별하려면 같은 객체에 대한 신호 호출 근거가 더 필요하다. [서버 검증 기록](https://github.com/kernullist/kn-live-dbg/actions/runs/46952911851)

`--ready-stack --wait-objects`는 같은 실행에서 선택된 이벤트를 발행 스레드의 ReadyThread 스택과 연결한다. 이름을 바꾼 스레드가 실제로 해당 CPU에서 실행 중이었는지 앞뒤 문맥 전환, 스레드 수명, 스택의 PID·TID와 DPC 플래그로 검증한다. 커널 스택의 이름을 판독할 때에는 원본과 이미지 식별 정보를 추가한 사본에서 두 요청의 드라이버 레코드도 대조한다. 스택에서 관측한 함수와 해당 함수에 실제로 전달된 이벤트 인자는 별도 근거로 기록한다. [같은 실행의 대기 이벤트와 호출 스택](COMMAND_REFERENCE.md#trace-the-thread-that-readied-the-directory-issuer)

Windows Server 2025 최종 실측에서 두 API·두 완료 방식·두 슬롯의 8개 조합이 각각 첫 캡처에서 재현됐다. 매번 해당 QPC에 ReadyThread 레코드가 하나였고, 독립 판독기가 앞뒤 CPU 전환을 대조해 이름을 바꾼 스레드가 발행 스레드를 준비 상태로 전환했음을 확인했다. 이 전환은 선택된 요청의 드라이버 완료 진입과 반환 사이에 있었다. 27프레임 가운데 커널 16개와 NTFS 4개의 함수명이 일치했고, `IofCompleteRequest`와 `NtfsCommonSetInformation`이 매번 관측됐다. 같은 시각에 다른 이벤트가 있으면 스택 귀속을 보류한다. 신호 함수와 그 함수에 전달된 이벤트 인자는 아직 확인되지 않았다. [선택된 이벤트와 호출 스택의 검증](VALIDATION.md#readythread-stacks-for-retained-directory-events)

### 17.3. critical path와 성능 회귀

협력형 읽기 시험의 `--read-timing`은 작업자별 `ReadFile`과 `GetOverlappedResult` 구간 및 두 호출 사이의 완료 이벤트 상태를 보존한다. 제어자의 제출과 페이지 수집, 작업자의 호출, 커널 기록이 같은 연결에서 공통 시계 조건을 충족하면 하위 계층의 대기 구간을 호출 단계별로 나눈다. 두 요청이 동시에 대기한 시간은 한 번만 센다. 한 작업자의 시계만 맞지 않으면 해당 요청의 시간과 두 요청의 합산을 보류하고 상태 판정은 보존한다. 이벤트가 한 시점에 비신호였다는 사실만으로 스레드가 CPU를 떠난 기간을 추정하지 않는다. [시간 대조 절차](COMMAND_REFERENCE.md#measure-time-inside-pending-reads)와 [Windows 대조 시험](VALIDATION.md#timing-pending-reads-on-windows)을 참고한다.

협력형 읽기 시험의 `--read-waits`는 두 작업자의 프로세스·스레드 생성 시각을 보관 핸들과 대조한다. 첫 요청 대기, 두 요청 대기, 최종 기록 직후에 두 스레드의 상태와 각 상태 조회 전후의 I/O 대기 표시를 관측한다. 제출 전과 응답 후의 표본은 대조군으로 남긴다. 개별 요청이 대기한 구간과 두 요청이 함께 대기한 구간을 구별한다. 각 조회가 공통 구간에 들어가도 두 스레드가 같은 순간에 차단됐는지는 알 수 없다. [수집·재생](COMMAND_REFERENCE.md#observe-workers-during-pending-reads)과 [실제 작업자 대조](VALIDATION.md#worker-samples-during-pending-reads)는 현재 main 기준이다.

같은 실행에서 저장한 ETL이 있으면 `--scheduler-witness`로 남긴 작업자 시작 기록과 두 묶음의 원본을 `--pending-reads`로 대조한다. 명령줄 해시와 프로세스·스레드 수명, 두 묶음의 시계 조건을 확인한다. 가능한 모든 시계 차이에서 두 번째 조회 쌍의 각 표본이 해당 스레드의 Waiting 구간 안에 들고 호출 구간이 재실행까지 포함할 때만 연결한다. 하위 계층 대기와 호출이 겹친 시간 중 Waiting과 Ready의 범위를 나누고 동시 Waiting은 한 번만 센다. 계산할 수 없는 구간은 0으로 표시하지 않는다. [사용법](COMMAND_REFERENCE.md#compare-pending-reads-with-a-saved-scheduler-trace)과 [검증 범위](VALIDATION.md#pending-reads-and-scheduler-episodes)를 참조한다. 실제 필터와 같은 실행의 ETL을 대조하는 시험과 깨운 원인 확인은 남아 있다.

협력형 필터 시험에서 [`--scheduler-trace`](COMMAND_REFERENCE.md#record-the-scheduler-with-pending-reads)를 선택하면 두 묶음을 발행한 프로세스의 실행 전후로 같은 ETL에 시계 마커를 각각 8개씩 남긴다. `--pending-reads`와 함께 쓰는 `--read-clock`은 원본 ETL과 시작 기록의 해시를 대조하고, 두 작업자의 수명과 마커 16개를 모두 만족하는 시계 차이만 허용한다. 큐, 첫 알림, 완료 이벤트와 반환 시간 비교에 같은 범위를 적용한다. 마커가 빠지거나 시간 조건이 충돌하면 해당 계산은 미확정으로 남긴다. [검증 기록](VALIDATION.md#pending-read-clock-controls)은 실제 발행 프로세스와 통제된 수집기 시험을 구분한다. 실제 필터와 ETL을 함께 수집하는 시험, 종료 후 정리 상태와 수집 비용 측정은 남아 있다.

현재 main의 [종료 기록 대조](COMMAND_REFERENCE.md#verify-a-pending-read-run-after-teardown)는 `--scheduler-trace`로 수집한 실행의 `result.json`과 그 해시를 `--read-run`으로 받는다. 드라이버를 내린 뒤 읽은 두 원본 기록과 정리 결과를 발행 프로세스, 두 요청 묶음, 같은 실행의 ETL에 연결한다. 요청별 이벤트는 마지막 기록에서 한 번씩 집계하고 페이지 조회 수는 여섯 번의 저장에 사용한 모든 페이지와 별도 확인 요청을 합산한다. 진행 중인 조회, 개수 불일치, 필터나 서비스의 정리 실패가 있으면 스케줄러 관측을 보존하면서 전체 결과를 부분 확인으로 남긴다. [통제 시험](VALIDATION.md#pending-read-teardown-replay)은 실제 필터를 내린 뒤의 검증과 구분한다.

현재 main의 [페이지별 대조](COMMAND_REFERENCE.md#verify-individual-page-requests-after-unload)는 두 거부 요청의 결과가 바뀌어도 조회 총계가 같은 경우를 구분한다. 시험 필터는 해제 후 최초 128건의 판정과 성공 응답의 헤더를 별도로 남긴다. `--page-audit`로 수집하면 여섯 묶음의 페이지와 별도 확인 요청을 순번별로 대조한다. 누락·초과·불일치가 있으면 실행 전체의 확인을 보류하고 비용 비교에서 해당 쌍을 제외한다. [통제 시험](VALIDATION.md#pending-read-page-receipt-checks)까지 마쳤다. 실제 필터 해제 후 기록과 스레드가 깨어난 원인은 별도로 검증해야 한다.

두 요청의 [반환 시각 비교](COMMAND_REFERENCE.md#explain-the-gap-between-two-read-returns)는 호출자 응답이 도착한 순서와 API 종료 표식의 순서를 구분한다. 같은 계층에서 결과를 관측한 시각 차이와 그 뒤 각 작업자가 API 종료 표식에 도달하기까지 걸린 시간의 차이를 더하면 두 반환 시각의 차이가 된다. 상위 계층이 정리된 경우 하위 결과끼리 비교하고 상위 결과는 미관측으로 남긴다. 두 작업자에게 같은 시계 차이를 적용해 Waiting, Ready, 선택한 구간 밖의 시간으로 나눈다. 가능한 모든 시계 차이에서 한 항목이 나머지보다 클 때만 가장 큰 기여로 판정한다. [검증 기록](VALIDATION.md#read-return-comparison)은 통제된 전환 기록과 실제 작업자 시험을 구분한다.

파이프의 [두 완료 이벤트 대조](COMMAND_REFERENCE.md#observe-both-pipe-completion-events)에서는 발행 프로세스의 별도 스레드가 두 요청의 수동 재설정 이벤트를 함께 기다린다. 취소한 슬롯이 먼저 선택되는지, 쓰기 뒤에 두 이벤트 모두 신호 상태인지 확인한다. 제어기는 보관 핸들로 관찰 스레드의 세대와 종료를 확인하고 각 동작 전에 스레드 상태를 기록한다. 준비 응답을 받았더라도 실제 대기 함수는 동작 뒤에 시작할 수 있다. [실측](VALIDATION.md#independent-pipe-event-waits)에서는 이벤트가 확인된 횟수와 대기 함수 안에서 Waiting 상태를 관측한 횟수를 따로 보고한다. 같은 실행의 스케줄러 기록이 있으면 발행 스레드의 Ready 시각과 이벤트 상태 변화 사이의 차이를 범위로 남긴다.

[관찰자와 발행 작업자의 동시 대기](COMMAND_REFERENCE.md#compare-the-pipe-observer-and-reader-waits)는 각 회차에서 관찰 스레드의 시작·종료를 원본 기록과 대조한다. 첫 대기에서는 두 읽기 작업자와 관찰자, 두 번째 대기에서는 취소 뒤 남은 작업자와 관찰자의 Waiting 구간을 교차한다. 중간에 다시 대기한 작업자는 나중에 관측한 구간을 쓴다. 근거가 부족하면 시간 하한을 비워 두며, 동시에 기다린 사실만으로는 스레드를 깨운 요청을 확정하지 않는다. [재생 검증](VALIDATION.md#replaying-concurrent-pipe-waits)

[파이프 수집 비용 시험](COMMAND_REFERENCE.md#measure-pipe-scheduler-collection-cost)에서는 같은 부팅 환경에서 두 요청의 취소 순서를 바꿔 가며 스케줄러 수집을 켠 실행과 끈 실행을 비교한다. 수집을 모두 끈 대조군도 같은 방식으로 측정한다. 각 쌍의 실행 순서는 번갈아 바꾼다. 두 요청의 공통 경과 시간과 발행 프로세스 수명, 수집 전체 시간, 작업 개체의 CPU 시간·최대 메모리·I/O, ETL 크기를 구분한다.

[실측 결과](VALIDATION.md#paired-pipe-collection-cost)에는 실행 순서별 비교 건수와 중앙값을 확인할 수 있는 재생 절차를 함께 제시한다. 누락된 실행과 중복 원본은 계획한 쌍의 수에 남긴다. 시스템 전체의 추적 비용이나 실제 필터 드라이버의 추가 지연은 이 시험만으로 판단할 수 없다.

CPU 사용량만으로 지연 원인을 결정하지 않는다. ready time, blocking time, disk/network I/O, page fault, memory pressure, DPC/ISR, lock contention과 작업의 선후 관계를 조사한다.

보존한 NTFS 디렉터리 알림 이벤트에서는 원본 ETL의 스레드 전환 세 건으로 두 시간을 구한다. 발행 스레드가 Waiting 상태로 CPU를 떠나 ReadyThread에 이르기까지가 차단 시간이고, 그 뒤 다시 CPU를 배정받기까지가 준비 상태 시간이다. `replay --wait-latency`는 선택된 이벤트가 비신호 상태였던 관측이 두 대기 구간에 모두 속하고, Microsoft TraceProcessor의 준비 이벤트와 스레드 활동 행이 같은 스레드 수명과 원본 QPC에 대응할 때 값을 기록한다. 시계 마커 오차로 호출 경계가 겹치면 호출의 잔여 시간은 범위로 제시한다. 이름 변경 시점이 가능한 모든 시계 오차에서 차단 중일 때만 차단 시간을 그 시점 전후로 나눈다. [대기 시간 측정 명령](COMMAND_REFERENCE.md#measure-blocked-and-ready-time-for-a-retained-directory-event) · [검증 기록](VALIDATION.md#blocked-and-ready-time-for-a-retained-directory-event)

2026-12-03(KST) Windows Server 2025의 두 알림 API·두 완료 방식·두 슬롯을 스택 수집 여부에 따라 각각 실측했다. 16건 모두 손실 없이 두 판독기가 같은 원본 레코드에 합의했다. 이 표본에서 차단 시간은 25.2078–70.6144 ms, 준비 상태에서 CPU 배정까지는 11.3–34.9 µs였다. 16건 모두 이름 변경 전후의 차단 시간을 나눌 수 있었고, 호출의 잔여 시간은 범위로만 확인됐다. [Windows Server 실측](https://github.com/kernullist/kn-live-dbg/actions/runs/46983303833)

같은 디렉터리 작업을 반복할 때는 기준·후보 실행의 원본을 각각 재생한다. 수집 프로그램, Windows 빌드와 아키텍처, 볼륨, 알림 API, 완료 방식, 선택 슬롯, 대기·샘플링 조건과 완료 결과가 일치하는 쌍에서 시간 차이를 구한다. 각 실행의 QPC 주파수로 나노초를 환산하고 서로 독립적인 시계 오차 범위를 차이에 전파한다. 비교에 실패한 쌍과 재사용한 원본도 분모에 남긴다. 같은 조건의 반복 쌍에서는 항목별 비교 건수, 중앙값 범위와 변화 방향을 기록한다. [반복 실행 비교](COMMAND_REFERENCE.md#compare-paired-directory-waits-across-recordings)

이름 변경을 의도적으로 늦추는 시험에서는 두 이벤트의 상태를 읽은 뒤, 이름을 바꿀 스레드가 지연 구간 앞뒤에 파일 열기 마커를 남긴다. 원본 QPC로 잰 구간이 모든 허용 시계 오차에서 발행 스레드의 차단 구간 안에 들어갈 때만 그 시간을 분리한다. 기준·후보에 지정한 지연, 실제 걸린 시간, 그 밖의 차단 시간을 각각 기록한다. 발행 스레드가 먼저 타임아웃한 경우는 귀속할 수 없는 관측으로 남긴다. [제어한 이름 변경 지연](COMMAND_REFERENCE.md#measure-a-controlled-delay-before-a-directory-rename)

2026-12-03(KST) Windows Server 2025에서 지연을 0 ms와 200 ms로 지정한 16개 조건의 17쌍이 모두 첫 수집에서 재현됐다. 기본 알림 API·이벤트 완료·슬롯 1·스택 수집 끔 조건은 기준과 후보의 실행 순서를 바꿔 두 번 측정했다. 두 쌍에서 후보의 지연 호출은 중앙값 200.5182 ms, 발행 스레드의 차단 시간은 173.66165 ms 길었다. 지연 호출 밖의 차단 시간은 두 쌍 모두 줄었고 감소량의 중앙값은 26.85655 ms였다. 별도 대조군에서는 대기가 이름 변경 전에 타임아웃했고 재생 결과는 차단 시간을 비워 두었다. 이 라이브 대기의 빌드 간 성능 회귀는 별도 검증 항목이다. [원본 추적과 대조군 측정값](VALIDATION.md#controlled-delay-before-a-directory-rename)

제품 빌드별 NTFS 대기 비교에서는 요청을 발행한 기준·후보 실행 파일의 해시를 순서대로 지정한다. 두 원본은 같은 네이티브 판독기와 Microsoft CPU 어댑터로 재생한다. 발행 빌드를 제외한 조건과 두 요청의 완료 결과가 일치하고, 각 실행의 차단·준비 구간을 원본과 대조한 쌍만 시간 차이를 낸다. 커널 추적이 빠지거나 이벤트가 손실된 쌍도 분모에 남긴다. 발행기는 완료 상태와 전송량을 읽은 직후 QPC를 기록한 다음 저널에 출력한다. [발행 빌드 비교 절차](COMMAND_REFERENCE.md#compare-ntfs-waits-from-two-product-builds) · [실측과 손실 대조군](VALIDATION.md#comparing-two-live-directory-issuers)

호출자가 작업 스레드의 종료를 기다리기 전에 짧게 또는 길게 쉬도록 하고, 각 조건에서 작업자 타이머 설정을 바꿔 측정한다. 같은 시드로 네 번 실행한 결과를 한 묶음으로 삼는다. 각 조건에서 후보 값과 기준 값의 차이를 구한 뒤 짧은 조건의 차이에서 긴 조건의 차이를 뺀다. 호출자의 실제 도착 시각과 작업자의 대기 시간이 설정 순서에 맞는지 확인한다. 작업자 종료 시각의 불확실성을 반영한 뒤에도 짧은 조건에서 늘어난 대기 시간이 긴 조건에서 줄었는지 판정한다. 작업자 설정이 같은 묶음은 대조군으로 남기고, 누락된 실행은 분모에 포함한다. 이 실험만으로 실제 제품 지연의 원인을 확정할 수 없다. [호출자 지연 비교](COMMAND_REFERENCE.md#compare-two-caller-delays-at-a-worker-join) · [검증 결과](VALIDATION.md#two-caller-delays-at-a-worker-join)

두 스레드가 함께 Waiting 상태였던 구간마다 Ready가 된 순서와 CPU를 다시 배정받은 순서를 비교한다. 각 순서는 원본 순번과 QPC가 일치하고 두 시각의 차이가 2틱을 넘을 때만 확정한다. 먼저 실행된 스레드가 다시 대기할 수 있어, 나중에 실행된 스레드의 같은 회차에 속한 잔여 구간은 합집합으로 센다. 공개 ETL의 한 선택에서는 10쌍 중 3쌍에서 먼저 Ready가 된 스레드가 더 늦게 실행됐다. 두 스레드가 같은 작업을 끝내야 한다는 증거나 당시 배정 가능한 CPU 목록은 관측되지 않았다. [실행 순서 비교](COMMAND_REFERENCE.md#compare-ready-and-resume-order) · [검증 결과](VALIDATION.md#resume-order-after-simultaneous-waiting)

저장한 ETL의 TCP·UDP 송수신 시각과 바이트 수는 원본 순번과 QPC가 같은 프로세스 수명 안에 있을 때만 해당 프로세스에 귀속한다. 시작·종료 경계, 수집 시점의 실행 목록과 프로세스 키를 대조한다. 공통 대기 구간에 두 스레드가 같은 프로세스로 연결되면 전송량은 한 번만 센다. 송수신 기록만으로 발행 스레드나 대기 원인을 추정하지 않는다. 전송 기록이 없거나 스케줄을 재구성할 수 없으면 해당 집계를 비워 둔다. [저장된 네트워크 활동 집계](COMMAND_REFERENCE.md#measure-saved-network-activity) · [독립 대조 결과](VALIDATION.md#network-activity-in-a-saved-trace)

두 스레드의 공통 대기 시간은 한 번만 센다. 원본 전환·스레드 수명 경계 수를 CPU 활동 표와 대조하고, 각 스레드의 디스크 요청, 하드 폴트, 인터럽트와 실행 문맥이 바뀔 때마다 구간을 나눈다. 차단 중에는 같은 발행 스레드의 디스크 읽기와 폴트 필드를 대조한다. 준비 상태에서는 이후 실행된 CPU의 ISR·DPC와 그 밖의 스케줄 배정 시간을 분리한다. 두 스레드의 관측값을 쌍으로 묶은 표의 합이 경과 시간이다. 관측 누락과 상태 전환 경계는 따로 남기며 특정 작업이 지연을 일으켰다고 단정하지 않는다. [공통 대기 시간 집계](COMMAND_REFERENCE.md#account-for-shared-off-cpu-time) · [원본 대조 결과](VALIDATION.md#shared-off-cpu-time)

디스크 완료와 ReadyThread가 같은 DPC에서 관측됐는지 확인할 때는 인터럽트 원본 순번과 Microsoft 활동 표의 행을 함께 대조한다. 중간에 ISR이 실행되면 같은 DPC의 두 구간으로 나누고, 경계와 같은 시각에 찍힌 이벤트는 귀속을 유보한다. ReadyThread부터 재실행까지는 실제로 스레드가 배정된 CPU에서 인터럽트와 스레드 배정 시간을 겹치지 않게 센다. 다른 CPU에서 계속된 DPC는 동시 관측값으로 남긴다. 두 발행 스레드의 준비 시간이 겹치면 경과 시간에는 한 번만 반영한다. [CPU 배정 경로](COMMAND_REFERENCE.md#follow-the-issuer-from-readythread-to-dispatch) · [독립 대조](VALIDATION.md#cpu-activity-between-readythread-and-dispatch)

마커로 구분한 단일 스레드 활동에서는 [파일·디스크 수명 대조](COMMAND_REFERENCE.md#place-file-and-disk-completions-around-a-wait)를 선택할 수 있다. 하나의 ETL에서 발행 스레드의 수명, 파일과 디스크의 각 패킷 세대, 대기 진입·Ready·재실행을 대조한다. 원본 순번과 QPC에서 일곱 사건의 순서가 모두 맞을 때만 여섯 구간의 시간을 제시한다. 여러 요청과 겹치는 대기 시간은 한 번만 합산하고, 누락과 순서 충돌은 따로 기록한다. [공개 ETL의 읽기 6건](VALIDATION.md#file-and-disk-completions-around-a-wait)에서는 디스크 완료가 Ready보다 앞섰고 파일 완료는 재실행 뒤에 관측됐다. 어느 요청이 대기를 해제했는지는 추가 근거가 필요하다.

활동 대기 중 DPC에서 ReadyThread가 발생하면 [해당 DPC의 디스크 완료](COMMAND_REFERENCE.md#compare-disk-completions-in-the-readythread-dpc)를 발행 스레드와 관계없이 모두 대조한다. 같은 로거와 CPU에서 ISR 시간을 제외한 뒤, 대기 진입부터 ReadyThread 사이에 끝난 요청을 원본 순번과 QPC로 확인한다. 완료가 여러 건이면 각각의 기록과 시간 차이를 남긴다. 경계가 겹치거나 인터럽트 기록을 검증하지 못한 경우는 완료가 없는 경우와 구분한다. [두 건의 쓰기 완료가 관측된 사례](VALIDATION.md#disk-completions-in-the-readythread-dpc)처럼 스택이 일치해도 대기 객체와 신호를 보낸 요청은 별도 근거로 확인해야 한다.

같은 대기 구간에서 요청을 낸 스레드의 수명과 대기 회차를 기준으로 디스크 요청을 묶는다. 요청 시작, CPU 이탈, 디스크 완료, ReadyThread, CPU 재배정, 파일 작업 종료의 순서를 원본 순번과 QPC로 대조한다. 한 회차 안에 여러 완료 후보가 있거나 경계가 불명확하면 임의의 완료에 대기 시간을 배분하지 않는다. 두 스레드의 관측 구간이 겹치는 시간과 스레드별 전체 대기 시간은 분리한다. DPC가 실행된 CPU의 스택으로 대기를 해제한 스레드나 원인 요청을 확정할 수 없다. [완료 및 재실행 비교](COMMAND_REFERENCE.md#compare-disk-completion-with-readythread-and-dispatch) · [원본과 대조군](VALIDATION.md#disk-completion-and-resumption)

같은 대기 구간에서 디스크 요청을 감싸는 파일 작업마다 열기 완료와 닫기 사이에 작업 시작과 완료가 들어가는지 원본 순번과 QPC로 확인한다. 같은 객체 값이 여러 번 쓰여도 닫기 경계를 넘어 연결하지 않는다. 두 스레드의 파일 키와 파일 객체 값은 따로 비교한다. 읽은 뒤에 기록된 이름만으로 당시의 경로나 열기 수명을 확정할 수 없다. 두 스레드 모두 디스크 요청이 진행 중인 시간은 같은 열기가 확인된 구간, 서로 다른 열기가 확인된 구간, 판단을 유보한 구간으로 나눈다. [파일 수명 비교](COMMAND_REFERENCE.md#compare-file-lifetimes-in-shared-waits) · [원본과 대조군](VALIDATION.md#file-lifetimes-in-shared-waits)

두 스레드가 동시에 CPU를 배정받지 못한 구간에서 각 디스크 요청을 감싸는 파일 작업을 대조한다. 파일 및 디스크 작업의 시작·완료와 하드 폴트를 같은 질의에서 읽고, 폴트가 보고한 객체 값과 읽기 크기·범위를 계층별로 비교한다. 같은 바이트 범위를 읽었어도 파일 객체 값은 다를 수 있다. 일치 후보가 여러 개인 경우와 기록이 부족한 경우를 따로 표시한다. 비교 결과로 파일의 영속적인 정체성이나 대기 원인을 확정하지 않는다. [파일 작업 조회](COMMAND_REFERENCE.md#check-file-operations-and-hard-faults-in-shared-windows) · [원본 기록 검증](VALIDATION.md#file-operations-and-faults-in-shared-scheduler-windows)

저장된 ETL에서 두 스레드의 대기 시간과 디스크 요청이 겹치는 구간을 비교한다. 발행 스레드와 프로세스의 수명, 요청 시작·완료 순번, Microsoft 디스크 표의 행과 시각을 대조한다. 같은 식별값이 다시 쓰이면 앞선 요청의 완료 뒤에 시작한 요청을 따로 센다. 완료를 확인할 수 없으면 해당 비교를 미완료로 남긴다. 동시 요청은 전체 경과 시간에 한 번만 반영하고, 발행 스레드별로 Waiting·Ready·전환 구간을 나눈다. 같은 스레드의 하드 페이지 폴트와 겹친 시간은 별도로 표시한다. 겹친 시간만으로 대기 대상이나 장치 처리 시간을 확정할 수 없다. [명령](COMMAND_REFERENCE.md#compare-disk-requests-with-shared-wait-windows) · [원본 대조](VALIDATION.md#disk-requests-across-shared-scheduler-windows)

저장된 ETL 한 개에서 두 스레드의 대기 구간과 다음 실행 CPU에 배정된 스레드를 프로세스 수명 기록과 연결한다. 각 스레드의 관측 구간 전체를 감싸는 인접한 프로세스 기록 두 건을 원본 순번과 QPC 양쪽에서 확인한다. PID와 키가 재사용됐거나 경계를 확인할 수 없으면 해당 시간을 미확인으로 남긴다. 추적 시작·종료 때의 상태 기록은 실제 생성·종료 시각과 구분한다. 같은 수명 구간에 속한 스레드가 실행됐어도 대기 원인은 미확정이다. [프로세스 수명 대조](COMMAND_REFERENCE.md#check-process-generations-in-scheduler-windows) · [검증 범위](VALIDATION.md#process-generations-in-scheduler-windows)

동시에 CPU를 배정받지 못한 두 스레드 중 하나가 Ready인 동안, 그 스레드가 다음에 실행될 CPU의 배정 기록을 확인한다. 이 CPU에서 연속한 CSwitch 쌍을 Microsoft CPU 표의 시작·종료 시각과 대조한다. 유휴 스레드, PID가 같은 스레드, 다른 PID의 스레드, 소유 관계를 확인하지 못한 시간을 나누고 각 범주에서 관측된 DPC·ISR 시간을 별도로 계산한다. 두 스레드가 동시에 Ready였던 시간은 전체 경과 시간에 한 번만 더한다. 유휴 스레드가 배정된 구간에도 인터럽트 처리가 관측됐다. PID가 같다는 사실만으로 같은 프로세스 수명에 속한다고 보거나, 해당 CPU에서 실행할 수 있었다고 단정하지 않는다. [사용법](COMMAND_REFERENCE.md#measure-cpu-activity-during-ready-time) · [원본 대조](VALIDATION.md#scheduled-contexts-during-ready-time)

두 스레드가 동시에 CPU를 배정받지 못한 구간에서 각각 다음에 실행된 CPU의 DPC·ISR 처리 시간을 측정한다. ReadyThread가 기록된 CPU와 이후 스레드를 실행한 CPU를 따로 보존한다. 같은 로거의 원본 시작·종료 시각으로 중첩 처리를 분리하고 Microsoft CPU 표에서 확인한 뒤, 양쪽에 동시에 해당하는 시간은 한 번만 더한다. 공개 ETL의 스레드 8828이 Ready였던 3,422틱 중 이후 배정된 CPU에서 DPC가 기록된 시간은 1,152틱이었다. 당시 실행할 수 있었던 CPU와 실행 대기열은 확인되지 않아 지연의 원인은 미확정으로 남긴다. [사용법](COMMAND_REFERENCE.md#measure-interrupts-during-scheduler-waits) · [측정 범위](VALIDATION.md#interrupts-during-scheduler-waits)

동시 대기 구간에서 하드 페이지 폴트가 겹친 시간은 두 스레드의 원본 기록을 함께 대조해 구한다. 폴트에 기록된 스레드 ID, 수명 경계, 대기·준비·실행 전환이 일치해야 한다. 두 스레드의 폴트가 동시에 겹친 시간은 한 번만 더한다. Microsoft 메모리 판독기를 사용하면 읽기 위치와 크기, 완료 시각과 소요 시간도 독립 표에서 확인한다. 2026-12-13(KST) 공개 ETL에서 스레드 10쌍으로 전체 17건을 대조했다. 한 쌍에서 두 폴트가 함께 겹친 3,256틱 중 양쪽 모두 Waiting인 시간은 2,798틱이었다. 각 스레드가 이미 Ready였던 구간을 반대 근거로 남기고, 원인을 판단하려면 대기 객체와 페이징 I/O 완료 또는 CPU 배정 지연을 추가로 관측한다. [사용법](COMMAND_REFERENCE.md#measure-hard-faults-during-scheduler-waits) · [실측과 한계](VALIDATION.md#hard-faults-during-scheduler-waits)

대기 구간의 메모리 상태는 같은 ETL의 시스템 전체 관측값으로 확인한다. 원본 QPC와 Microsoft 메모리 표의 상대 시각을 대조하고, 서로 다른 두 공급자가 1 ms 안에 같은 페이지 수 26개를 기록했다면 한 쌍으로 센다. 두 시점이 같은 스케줄러 구간 안에 있을 때만 그 구간의 가용·수정·커밋 바이트를 집계한다. 사용자가 지정한 가용 바이트 기준보다 낮은 표본 수와 표본이 없는 구간 수를 구분한다. 2026-12-13(KST) 공개 ETL의 첫 스레드 쌍은 48개 구간 중 5개에서만 표본 16개가 확인됐다. 사이의 값을 보간하거나 지속적인 메모리 압박과 지연의 인과관계를 추정하지 않는다. [메모리 조회](COMMAND_REFERENCE.md#check-system-memory-during-scheduler-waits) · [원본과 대조군](VALIDATION.md#system-memory-samples-during-scheduler-waits)

두 스레드가 동시에 CPU를 배정받지 못한 시간은 각 스레드의 Waiting과 Ready 상태로 나누어 기록한다. 같은 원본 ETL과 로거에서 각 스레드의 수명 안에 있는 전환 기록 세 개를 확인한다. Waiting 상태로 CPU를 떠난 시점, 실행 준비가 된 시점, 다시 CPU를 배정받은 시점이다. 준비 상태 전환 전후 한 틱씩은 불확실한 시간으로 따로 집계한다. 스레드별 원본 페이지와 선택한 시점의 구간을 연결하고, Microsoft 판독을 요청한 경우 양쪽에서 대응하는 구간만 합산한다. 2026-12-13(KST)에 공개 ETL의 네 쌍에서 192개 구간을 대조했다. 이 자료만으로 특정 작업자와 호출자의 의존 관계나 대기 원인을 확정할 수 없다. [사용법](COMMAND_REFERENCE.md#separate-simultaneous-waiting-and-ready-phases) · [원본 대조](VALIDATION.md#waiting-and-ready-in-a-recorded-trace)

호출자가 작업자 종료를 기다리는 동안 CPU를 배정받지 못한 시간 중 작업자 타이머가 아직 신호를 내지 않은 부분을 같은 ETL에서 계산한다. 타이머가 확실히 대기 중인 구간과 대기 중일 수 있는 구간을 나누고, 호출자의 스레드 전환 횟수와 작업자에 대한 직접 대기 관측으로 겹친 시간의 범위를 구한다. 2026-12-13(KST) 실측에서 타이머를 2 ms에서 220 ms로 바꾼 네 쌍은 모두 증가했고, 170 ms끼리 비교한 세 쌍은 변화 방향을 확정할 수 없었다. 이 결과로 호출자가 CPU에서 내려간 원인이나 준비 상태로 보낸 시간을 특정할 수 없다. [원본 재생](COMMAND_REFERENCE.md#measure-caller-time-off-cpu-during-a-worker-timer) · [실측과 대조군](VALIDATION.md#caller-and-worker-timer-overlap-on-windows)

Microsoft ETW MCP는 2026-07-21 초기 preview로 구조화된 ETL 질의·집계·비교·critical-path 분석을 제시했고, WPA MCP는 2026-07-30 초기 preview를 발표했다. 이 계층을 모두 자체 재구현하기보다, 버전 고정 ETL/TraceProcessor 결과를 KnLiveDbg의 대상·시간·증거 모델에 수용하는 선택적 adapter가 합리적이다. [E02] [E03]

provider가 출력한 CPU/IO 집계는 자체 코드 무결성 proof와 다른 자료다. 같은 ETL에 대한 독립 query와 table/row identity를 보존하고, LLM의 자연어 요약만 저장하지 않는다. source processing의 손실·symbol 상태·query filter도 함께 남긴다.

[하드 페이지 폴트 전후의 가용 메모리](COMMAND_REFERENCE.md#compare-system-memory-before-and-after-hard-faults)를 비교할 때는 같은 추적의 로거, 시계 기준, 스레드 수명과 원본 레코드를 먼저 대조한다. 폴트 시작 전에 끝난 마지막 표본과 완료 후에 시작된 첫 표본이 각각 지정한 거리 안에 있어야 한다. 경계에 걸친 값과 폴트 내부의 값을 따로 보존한다. 같은 표본 두 개를 공유한 폴트는 한 쌍으로 묶고 중복된 대기 시간은 한 번만 센다. 구간 내 모든 관측값이 기준 미만인 경우와 모두 기준 이상인 경우, 두 값이 섞인 경우를 구분한다. 미관측 구간은 보간하지 않는다. 시스템 전체의 관측값만으로 지속적인 메모리 압력이나 특정 스레드의 대기 원인을 확정하지 않는다. [검증 결과와 한계](VALIDATION.md#memory-samples-around-hard-faults)

두 스레드가 함께 CPU를 배정받지 못한 동안 선택한 디스크 요청과 [같은 디스크 번호의 다른 요청](COMMAND_REFERENCE.md#compare-concurrent-requests-on-the-same-disk)이 겹친 시간을 계산한다. 전체 발행자의 요청 이력을 원본 순번과 시각, 완료 기록의 디스크 번호로 대조한다. 선택한 요청끼리 겹친 시간과 선택 밖 요청이 함께 진행된 시간을 구분하고, 동시에 여러 요청이 있어도 경과 시간은 한 번만 센다. [저장한 추적의 대조 결과](VALIDATION.md#concurrent-requests-on-the-same-disk)로는 장치의 실제 큐 길이나 특정 요청이 지연을 일으켰는지 확정할 수 없다.

[디스크 서비스 시간과 큐 기록 비교](COMMAND_REFERENCE.md#compare-disk-service-estimates-and-queue-counts)는 두 스레드의 공통 대기 구간 밖에서 시작하거나 끝난 요청도 원본에서 확인한다. 요청 시작과 완료 시점의 미완료 요청 수, 먼저 시작한 요청과 나중에 시작한 요청의 완료 순서를 Microsoft의 표와 대조한다. 서비스 시간이 전체 I/O 시간보다 길어도 원래 값을 남긴다. [실측한 추적](VALIDATION.md#disk-service-and-queue-comparison)에서는 모든 소요 시간에 부분 데이터 표시가 있어 장치의 실제 처리 시간이나 큐 지연은 미확정으로 남겼다.

작업 스레드의 종료를 기다리는 실행에서 [전체 소요 시간의 증감에 가장 크게 기여한 구간](COMMAND_REFERENCE.md#compare-changes-along-the-critical-path-of-a-worker-join)을 비교한다. 한 실행의 타이머 설정·신호·작업자 종료 시각은 순서를 지켜야 한다. 허용되는 모든 시각 조합에서 다른 구간보다 변화가 클 때만 한 구간을 고른다. 반대 방향의 변화가 상쇄할 수 있는 최대 시간과 그때의 시각 조합도 보존한다. 관측하지 못한 실행이 있으면 해당 비교를 분모에 남긴다. [Windows 대조 실험](VALIDATION.md#critical-path-changes-across-worker-joins)에서 작업자 타이머 설정을 바꾸지 않아도 소요 시간은 달라졌다. 이 결과로 제품의 성능 회귀나 원인을 확정할 수 없다.

### 17.4. 크래시·메모리 손상·누수 진단

Bugcheck parameter, faulting context, stack/unwind 신뢰, module code, pool/allocation 상태, 이전 관측 변화를 연결한다. crash stack의 마지막 driver를 원인으로 자동 지정하지 않는다. 피해자가 뒤늦게 잘못된 메모리를 사용한 경우와 최초 손상 주체가 다른 경우를 분리한다.

AMD64 중지 코드 0x3B, 0x7E, 0x1000007E에서는 덤프를 열 때 선택된 스택과 예외 당시의 레지스터 기록에서 복원한 스택을 따로 보존한다. 중지 인수가 지정한 고정 크기 기록만 읽고, 읽은 범위의 해시와 각 호출의 결과를 남긴다. 예외 코드·명령 위치가 충돌하거나 필수 기록이 불완전하면 스택을 복원하지 않는다. 프레임별로 명령·스택 포인터, 이전 반환 주소와 모듈 범위를 대조하고 처음부터 연속으로 일치하는 프레임 수를 표시한다. 이 수치는 언와인드 메타데이터의 검증이나 실제 실행 경로를 보증하지 않는다. [예외 스택 비교](COMMAND_REFERENCE.md#compare-a-saved-stack-with-the-exception-context) · [시험 범위](VALIDATION.md#exception-stacks-in-generated-amd64-dumps)

저장한 AMD64 덤프에서 중지 코드 0xA, 0xD1, 0x50의 오류 명령 위치와 참조한 메모리 주소를 각각 확인한다. 헤더와 DbgEng의 중지 코드 및 인수 네 개가 모두 같고 초기 중지 상태와 덤프 속성을 확인한 경우에만 해석한다. 로드된 모듈 목록에서 해당 주소를 포함하는 범위가 하나이고 주소별 조회와 인덱스·시작 주소·크기가 일치해야 모듈을 표시한다. 저장된 명령 포인터, 디버거가 선택한 명령 포인터, 각 스택 프레임과의 일치 여부를 분리한다. 명령어 바이트, 할당 이력과 최초 손상 주체는 별도 증거가 필요하다. [오류 명령 비교](COMMAND_REFERENCE.md#locate-the-reported-instruction-in-a-saved-kernel-dump) · [검증 범위](VALIDATION.md#reported-instructions-in-generated-kernel-dumps)

[덤프 두 건의 비교](ARCHITECTURE.md#paired-whea-return-positions)에서는 각 덤프의 모듈 표를 따로 읽는다. 중지 위치와 호출의 반환 위치, 인터럽트로 중단된 위치를 구분하고 서명된 참조 이미지의 해시와 이미지 기준 상대 주소를 대조한다. [비교 명령](COMMAND_REFERENCE.md#compare-signed-return-positions-across-two-whea-dumps)은 다른 위치나 근거가 부족한 위치에서 멈춘다. [세 덤프의 재생 결과](VALIDATION.md#paired-whea-dumps-on-2026-12-24)처럼 계산한 위치가 모두 같아도 판독 결과끼리 충돌할 수 있다. 같은 입출력 요청이었는지, 지연이 어디서 시작됐는지, 어느 작업이 원인인지는 별도로 확인해야 한다.

[PDB 대조](ARCHITECTURE.md#pdb-identity-and-debugger-stack-comparisons)는 서명된 이미지와 PDB의 GUID, 링크 시점의 버전 값, 디버거에 표시된 심벌 경로의 식별자를 확인한다. [로그 비교](COMMAND_REFERENCE.md#compare-pdb-changes-at-fixed-image-mappings)에서는 표시된 이미지 매핑이 같고 PDB가 달라진 경우와 심벌 상태가 같고 매핑이 달라진 경우를 구분한다. [64개 조합의 대조 시험](VALIDATION.md#debugger-pdb-controls-on-2026-12-24)은 PDB를 제공해도 디버거의 표시가 바뀌지 않은 경우를 별도로 집계한다. 스택 차이만으로 원인이나 파일 사용 여부를 확정하지 않는다.

[이미지 제공 조건별 스택 대조](ARCHITECTURE.md#comparing-debugger-image-sets)는 같은 덤프의 시작 레지스터와 모듈 조회 후의 레지스터가 일치하는지 확인한다. [로그 비교 명령](COMMAND_REFERENCE.md#compare-stacks-across-reported-image-sets)은 두 기록에서 스택 포인터나 반환 위치가 처음 달라지는 행과 이미지 매핑 및 심벌 상태의 변화를 구분한다. [여덟 조합의 반복 검증](VALIDATION.md#debugger-image-sets-on-2026-12-24)은 계산 결과와 기존 판독기의 불일치를 덮어쓰지 않는다. 로그에 매핑이 표시돼도 해당 파일의 바이트가 실제로 사용됐는지는 별도 증거가 필요하다.

[디버거 로그 대조](ARCHITECTURE.md#comparing-pinned-debugger-transcripts)는 저장한 로그의 중지 인수와 시각, 시작 스택 포인터가 덤프와 맞는지 확인한다. [비교 결과](COMMAND_REFERENCE.md#compare-recorded-debugger-stacks)는 서명된 이미지로 계산한 위치와 기존 판독기가 반환한 위치를 각각 대조한다. 어느 한쪽과 일치해도 다른 쪽의 불일치나 확인하지 못한 시작 레지스터를 그대로 남긴다. [생성 덤프와 보존 기록의 검증 범위](VALIDATION.md#recorded-debugger-stacks-on-2026-12-24)를 구분한다.

[AMD64 인터럽트 프레임 복원](ARCHITECTURE.md#resuming-an-interrupted-amd64-stack)은 오류 코드 유무에 따라 40바이트 또는 48바이트를 확인한다. 중단된 명령의 주소와 이전 스택 포인터를 따로 읽는다. 같은 스택에서는 해당 프레임을 지나야 하며 다른 스택으로 이동할 때는 덤프에 저장된 블록이 하나로 특정돼야 한다. 이미 떠난 블록으로 돌아가거나 이미지 및 다른 블록과 겹치는 범위는 거부한다. 중단된 명령은 WHEA의 드라이버 반환 위치로 집계하지 않는다. [판독 결과](COMMAND_REFERENCE.md#follow-returns-through-several-signed-images)에는 완료한 전이와 중단 지점, 블록별 위치와 해시를 구분해 남긴다. [대조 시험](VALIDATION.md#machine-frames-on-2026-12-24)은 생성 덤프와 두 커널 빌드에 한정한다.

[에필로그에서의 호출자 복원](ARCHITECTURE.md#caller-registers-during-an-amd64-epilog)은 전체 저장 위치가 겹치지 않는지 먼저 확인한다. V3에서는 프롤로그와 에필로그의 조정량과 레지스터별 위치를 대조한다. 두 레지스터를 한 번에 저장하는 명령은 명령 단위로 완료 여부를 결정한 뒤 두 값을 따로 확인한다. V2의 확인된 팝 명령열과 V3의 복원 목록에서 아직 실행되지 않은 동작만 적용한다. 다음 프레임에 사용한 값의 출처와 판독기 불일치는 [명령 결과](COMMAND_REFERENCE.md#follow-returns-through-several-signed-images)에 남긴다. [검증 범위](VALIDATION.md#epilog-registers-on-2026-12-24)는 고정된 Windows API 입력과 커널 두 빌드로 생성한 덤프다. 실제 장치 오류의 원인까지 확정할 수 없다.

[프레임 레지스터 복원](ARCHITECTURE.md#recovering-amd64-frame-registers)은 덤프 헤더와 예외 컨텍스트를 구분하고 정수 레지스터 그룹의 저장 여부를 확인한다. 프레임 포인터 설정이 끝난 위치에서는 레지스터 값에서 메타데이터의 변위를 뺀 뒤 고정 조정량을 더해 반환 위치를 구한다. 이전 전이에서 복원한 값은 해당 전이 번호와 저장 위치, 8바이트의 해시를 남긴다. 저장 범위가 서로 겹치거나 잘렸으면 기존 값을 재사용하지 않는다. 근거가 없는 레지스터가 필요하거나 계산한 위치가 덤프 범위를 벗어나면 중단한다. [명령과 출력](COMMAND_REFERENCE.md#follow-returns-through-several-signed-images) · [서로 다른 디버거에서의 검증](VALIDATION.md#frame-registers-on-2026-12-24)

[WHEA 이름과 계산한 반환 위치](ARCHITECTURE.md#driver-names-and-calculated-returns)는 모듈 표의 같은 항목을 가리킬 때 연결한다. 중지 인수가 가리키는 레코드의 저장 조각과 해시, 섹션과 이름의 바이트 범위, 모듈 이름과 주소 범위를 다시 대조한다. 같은 위치에 연결된 문자열이 여러 개여도 반환 위치는 한 번만 센다. 서명과 빌드를 확인한 참조 이미지가 없는 범위는 따로 집계한다. 판독기와 처음 달라지는 전이에서는 판독기가 제시한 다음 스택 포인터 직전의 저장값과 계산된 반환 위치를 구분한다. 판독 결과를 덮어쓰거나 이름 일치로 보고 주체를 지정하지 않는다. [이미지 조합별 대조 기록](VALIDATION.md#driver-returns-and-image-availability-on-2026-12-24)

[에필로그의 반환 위치](ARCHITECTURE.md#return-positions-in-fixed-amd64-epilogs)는 스택을 얼마나 더 복원해야 하는지에 따라 달라진다. V2는 서명된 이미지의 레지스터 복원 순서와 현재 위치부터 반환 명령까지 저장된 코드를 확인한다. V3는 명령 시작 위치로 남은 연산을 계산한다. 프롤로그 길이가 0이고 연산이 있으면 오프셋 0에 작은 고정 할당 하나만 있는 플래그 없는 직접 레코드로 한정한다. 계산한 위치의 8바이트가 모두 0이면 [별도 종료 기록](COMMAND_REFERENCE.md#follow-returns-through-several-signed-images)에 위치와 해시를 남긴다. 호출자를 추가하거나 앞선 불일치를 지우지 않는다. 저장된 바이트가 부족하면 값을 추정하지 않는다.

[여러 이미지의 반환 경로 대조](ARCHITECTURE.md#following-returns-across-signed-images)는 운영자가 지정한 이미지마다 서명과 빌드 정보를 대조한다. 덤프의 이름으로 파일을 자동으로 열지 않는다. 연결된 언와인드 레코드는 상위 함수의 시작과 끝, 메타데이터 주소가 같은 이미지의 함수 표와 일치할 때만 사용한다. 중복 조정과 순환을 차단한다. 각 위치에서 덤프에 남은 바이트의 범위를 확인한다. 일부만 저장됐거나 기록이 없으면 코드 일치 여부를 보류한다. 저장본끼리 충돌하거나 참조 이미지와 다르면 그 위치에서 계산을 멈춘다. [명령 및 판정 범위](COMMAND_REFERENCE.md#follow-returns-through-several-signed-images)

[저장된 반환 위치 계산](ARCHITECTURE.md#calculating-saved-return-positions)은 시작 위치의 바이트가 일치할 때 서명된 이미지의 예외 디렉터리와 덤프의 스택을 읽는다. 중지 당시의 명령·스택 포인터와 예외 컨텍스트를 구분하고 해당 위치까지 적용할 고정 스택 조정량을 계산한다. 판독기의 반환 주소를 계산에 사용하지 않는다. 매 단계의 반환값과 다음 스택 포인터를 판독기와 대조하고 처음부터 연속으로 일치하는 구간을 기록한다. 다른 모듈에 도달하거나 메타데이터를 해석할 수 없으면 계산을 멈춘다. 일치 여부만으로 실제 실행 경로나 최초 손상 주체는 확정할 수 없다. [명령과 종료 코드](COMMAND_REFERENCE.md#check-return-positions-against-an-image)

[서명된 이미지 대조](ARCHITECTURE.md#comparing-saved-code-with-a-signed-image)는 덤프에서 확인된 명령 위치와 별도로 지정한 참조 파일의 같은 위치를 비교한다. 이미지와 서명 인증서의 해시를 각각 확인한 뒤 모듈 이름, 크기, 체크섬과 타임스탬프를 대조한다. 빌드가 다르거나 해당 구간을 파일에서 온전히 읽을 수 없으면 판정을 보류한다. AMD64 기본 재배치에 따른 차이를 반영하고 대조 전후의 해시를 기록한다. 일치 여부만으로 실제 로드된 파일의 출처나 실행 경로, 손상 원인을 단정할 수 없다. [사용 방법](COMMAND_REFERENCE.md#compare-a-saved-instruction-with-a-signed-image)

[명령 포인터 위치의 저장 바이트](ARCHITECTURE.md#saved-bytes-at-the-reported-instruction-pointer)는 오류 인수, 예외 기록, WHEA 중지 스택 중 어느 위치를 선택했는지 구분한다. 지원하는 AMD64 소형 덤프에서 확인한 모듈 끝까지 최대 16바이트를 대조한다. 해당 범위를 덮는 모든 조각의 파일 위치와 해시를 보존한다. 중복된 위치의 값이 충돌하거나 일부가 없으면 디버거 대조를 보류한다. 전 구간이 일치해도 원본 이미지와의 동일성, 실행 여부, 최초 장애 원인은 별도 근거로 확인해야 한다. [시험 범위](VALIDATION.md#saved-instruction-windows-on-2026-12-23)

지원하는 작은 덤프에서는 원본 모듈 표의 시작 주소와 크기를 항목 수까지 포함해 디버거 목록과 대조한다. 중복된 시작 주소의 항목이 합쳐지거나 크기가 0인 항목이 빠져 목록이 달라지면 오류 명령과 참조 주소의 모듈 판정을 보류한다. 스택 맨 위 프레임의 모듈 후보도 같은 검사를 통과해야 한다. 다른 덤프 형식에서는 디버거의 모듈 목록만 사용한다.

memory leak는 snapshot 간 단순 tag 증가만으로 확정하지 않는다. workload, allocation lifetime, 정상 cache/warmup, free 상태를 비교하고 충분한 기간과 동일 부하가 확보됐을 때 후보를 좁힌다. WHEA/hardware 오류는 악성코드 탐지와 별도 원인 가설로 보존한다.

커널 풀 수명 보고서는 한 ETL에서 작업 스레드의 생성 시각, 반복 작업의 완료 마커, Microsoft TraceProcessor의 할당·해제 구간을 대조한다. 워밍업과 같은 입력을 같은 순서로 처리한 각 라운드에서 살아 있는 바이트 수와 마지막 관측까지 해제되지 않은 할당을 집계한다. 워밍업부터 유지된 양, 정리 중 해제된 양, 관측 종료 후 같은 추적에서 해제된 양을 따로 볼 수 있다. 후보 판정에는 작업별 최소 관측 기간과 손실 없는 추적이 필요하다. [커널 풀 수명 비교](COMMAND_REFERENCE.md#compare-kernel-pool-lifetimes-across-repeated-work)

2026-12-03 Windows Server 2025 빌드 26100에서 파일 12개를 반복해 읽고 핸들 보관 기간을 바꿔 비교했다. 관측창 뒤에 핸들을 닫은 작업에서는 풀 할당 250개의 후속 해제를 확인했다. 추적이 끝날 때까지 핸들을 보관한 작업에서는 할당 302개에 해제 기록이 없었다. 앞선 실행에서는 관측창 뒤에 핸들을 닫은 작업에서도 반복 보관 후보가 나왔다. 특정 핸들이나 드라이버에 원인을 귀속하거나 메모리에 더는 도달할 수 없다고 판단하려면 해당 할당을 소유한 객체의 수명 근거가 추가로 필요하다. [실측 결과와 반증 사례](VALIDATION.md#kernel-pool-lifetimes-across-repeated-file-work)

할당을 같은 기간 동안 비교할 때는 각 할당의 발생 시각을 기준으로 삼는다. 기준 시각에 해제된 할당은 해제 쪽에 포함한다. 후속 관측이 끝난 뒤라도 같은 추적에서 해제가 기록됐다면 그 시각을 사용한다. 해제 기록이 없고 충분히 오래 관측하지 못했다면 생존 여부를 미확정으로 남긴다. 라운드별로 생존 수와 바이트, 할당 크기에 유지 시간을 곱한 값의 하한과 상한을 제시한다. 워밍업은 반복 작업 합계에서 제외한다. [같은 경과 시간에서의 비교](COMMAND_REFERENCE.md#compare-pool-allocations-at-a-fixed-age) · [검증 범위](VALIDATION.md#pool-allocation-age-across-repeated-work)

2026-12-13 KST에 Windows Server 2025에서 한 번 수집한 추적으로 [할당 후 25ms의 잔존량과 이후 해제 기록](VALIDATION.md#measured-pool-lifetimes-at-25-ms)을 대조했다. 워밍업을 제외한 네 라운드에서 `late`와 `retained`의 선택 그룹은 각각 25ms 시점에 48건, 19,968바이트가 남았다. `late`에서는 후속 관측 구간이 끝난 뒤 48건 모두 해제됐다. `retained`에서는 추적이 끝날 때까지 해제 기록이 없었다. 같은 시점의 잔존량만으로 누수를 판정할 수 없다.

AMD64 소형 덤프에서 장치 드라이버가 보고한 `0x124` 오류의 [섹션 바이트와 드라이버 이름을 대조](COMMAND_REFERENCE.md#compare-driver-names-with-opaque-whea-sections)한다. 헤더와 디버거가 같은 중지 코드와 인수를 가리킬 때 두 번째 인수의 레코드만 읽는다. SDK가 정의한 속성이 커널 소형 덤프 표시뿐이면 추가로 확인되지 않은 비트도 결과에 남긴다. 이 경우 기존 중지 판정과 이벤트 대조 기준은 그대로 유지한다. 덤프 원본과 디버거의 모듈 범위가 일치하고 서로 겹치지 않을 때만 형식을 모르는 섹션에서 이름을 찾는다. 일치한 바이트와 모듈 이름의 원본 위치를 남기고, 보고 주체와 장애 원인은 별도 근거로 확인한다. [검증 기록](VALIDATION.md#driver-names-in-saved-whea-records)에 실제 덤프와 생성한 대조군의 범위를 구분했다.

[스택과 드라이버 이름의 대조](ARCHITECTURE.md#whea-driver-names-and-returned-frames)에서는 DbgEng가 반환한 프레임의 명령 주소를 먼저 읽는다. 덤프의 모듈 표와 대조한 목록에서 해당 주소를 포함하는 범위가 하나이고 개별 조회의 인덱스·시작 주소·크기가 모두 같아야 이름이 일치한 항목과 연결한다. 한 이름이 여러 번 나와도 프레임 수는 한 번만 센다. 비교할 이름이나 프레임이 없거나, 범위를 확인하지 못한 프레임이 있거나, 32개 상한에 도달하면 일치 건수가 0이어도 판정을 보류한다. 범위 일치만으로 실제 실행, 오류 보고 주체, 장애 원인을 확정하지 않는다. [검증 기록](VALIDATION.md#whea-driver-ranges-and-stack-coverage-on-2026-12-23)

[저장한 스택 바이트](ARCHITECTURE.md#saved-stack-words-and-return-slots)는 덤프 헤더의 스택 포인터와 시작 주소가 일치해야 대조한다. 오류 레코드와 겹치는 값은 제외한다. 이름이 일치한 드라이버 범위에 들어오는 8바이트 값과 실제로 디버거가 반환한 프레임의 주소는 별도로 집계한다. 호출자 스택 포인터 직전의 값, 이전 프레임의 반환 주소, 호출자의 명령 주소를 대조한다. 일치하더라도 언와인드나 실행을 확정하지 않는다. 출력에서 생략한 위치와 대조하지 못한 이유를 남긴다. [검증 기록](VALIDATION.md#saved-stack-words-and-return-slots-on-2026-12-23)

[저장장치 재설정 경고](COMMAND_REFERENCE.md#compare-a-storage-reset-with-a-saved-restart)는 System 로그에서 지정한 `stornvme` 이벤트 129 한 건을 대상으로 한다. 같은 컴퓨터 이름의 연속된 기록에서 두 차례의 부팅 시작을 찾고, 경고의 레코드 순번과 시각이 각각 어느 구간에 속하는지 확인한다. 두 결과가 다르거나 그 사이에 종료 또는 시계 조정 기록이 있으면 구간 판정을 보류한다.

재부팅 기록과 덤프의 중지 코드 및 인수 일치 여부, 오류 레코드 안의 드라이버 이름 일치 여부를 별도로 기록한다. 덤프 속성을 모두 해석할 수 없으면 경고와 장애 사이의 시간 차이를 제시하지 않는다. 포트 번호와 이름만으로 같은 장치인지, 어떤 요청이 장애를 유발했는지 판단할 수 없다. [판정 조건](ARCHITECTURE.md#storage-resets-between-saved-starts)과 [검증 범위](VALIDATION.md#storage-reset-comparison-on-2026-12-23)를 함께 기록한다.

저장한 System EVTX에서 [WHEA 이벤트 한 건을 선택](COMMAND_REFERENCE.md#compare-a-whea-record-in-a-saved-system-log)할 때는 원본 파일의 SHA-256과 이벤트 레코드 번호를 함께 고정한다. 같은 번호가 여러 번 나오면 판정을 보류한다. Windows가 반환한 속성과 XML에서 공급자, 이벤트 ID와 버전, 레코드 번호, 100ns 단위 시각, 오류 데이터 길이와 전체 바이트가 일치해야 한다. 이때만 덤프의 0x124 중지 인수가 가리킨 오류 기록과 비교한다. 한 바이트만 달라도 차이를 보고한다. 내용이 같아도 같은 호스트와 부팅 회차에서 발생했는지, 어떤 부품이 원인인지는 별도 증거로 확인해야 한다. [검증 범위](VALIDATION.md#whea-comparison-from-a-saved-system-log)

[같은 System 로그에서 WHEA 기록 시점과 부팅 구간을 대조](COMMAND_REFERENCE.md#place-a-whea-event-between-saved-boot-markers)할 때는 WHEA와 Kernel-Power 41을 한 파일에서 선택하고, 지정한 레코드 범위 전체의 연속성과 컴퓨터 이름을 확인한다. 마지막 두 운영체제 시작 기록을 기준으로 레코드 번호와 기록 시각이 가리키는 구간을 각각 제시한다. 둘이 다르면 판정을 보류한다. 오류 데이터 전체와 중지 코드 및 인수 네 개가 일치하고 이전 부팅의 시작 시각과 가동 시간 추정이 맞아야 덤프와의 시간 차이를 계산한다. 덤프 시각의 초 단위 정밀도를 반영해 차이의 최솟값과 최댓값을 100ns 단위로 보고한다. 재부팅 뒤에 같은 오류가 기록될 수도 있으므로 실제 고장 시각과 원인은 미확정으로 남긴다. [재부팅 전후에 같은 오류를 기록한 검증 사례](VALIDATION.md#whea-publication-across-a-saved-restart)

개발 버전은 [덤프와 Windows 오류 보고서](COMMAND_REFERENCE.md#compare-a-kernel-dump-with-windows-error-reports)를 함께 읽는다. System과 Application 로그에서 각각 한 건을 선택해 보고서 ID와 컴퓨터 이름, 중지 정보를 대조한다. 각 기록의 중지 코드와 인수 네 개를 덤프 헤더와 개별 비교하고, 선택한 재부팅 기록이 있으면 System 로그 구간의 연속성도 확인한다. 덤프 속성이나 디버거의 정지 상태를 확인할 수 없을 때는 값이 같아도 판정을 보류한다. 같은 보고서 ID의 반복 기록을 여러 장애로 세지 않는다. [판정 절차](ARCHITECTURE.md#matching-dump-fields-to-windows-error-reports)와 [검증 범위](VALIDATION.md#windows-error-reports-and-a-kernel-dump-on-2026-12-23)를 구분한다.

### 17.5. 진단과 탐지의 공동 보고

보고서는 “원인 후보”, “지지 사실”, “반증”, “미관측 범위”, “다음에 필요한 관측”을 갖는다. 보안 사건과 정상 장애가 같은 kernel primitive를 사용하더라도, 악성 의도를 전제하지 않고 동일한 증거에서 서로 다른 가설을 비교한다.

P13의 협력형 읽기 시험에서는 한 요청에 대해 하위 계층의 전달 전 취소, 정상 전달과 버퍼 일치, 상위 계층 정리, 취소 호출과 최초 취소 관측의 순서, 재개와 하위 결정의 순서를 각각 검토한다. 조건마다 보고서 안의 원본 응답이나 이벤트를 가리킨다. 상위 계층이 정리돼 전송량을 관측하지 못했다면 호출자가 예상한 데이터를 모두 받아도 두 계층의 정상 전달은 미확정이다. 취소 요청이 접수됐다는 사실만으로 읽기 결과를 결정하지 않는다.

두 작업자와 제어기의 시계가 함께 허용하는 범위에서 취소 호출의 시작과 반환 시각을 계산한다. 취소 신호가 여러 차례 기록되면 첫 관측으로 순서를 검토하고 나머지 관측도 보존한다. 시각이 겹치거나 기록이 모순되면 선후 판정을 보류한다. 재개 이후의 결정에도 시간 만료 등 다른 설명이 가능하므로 실제 대기가 풀린 이유는 추가 관측이 필요하다. [진단 명령](COMMAND_REFERENCE.md#explain-a-pending-read)과 [Windows 사용자 모드 검증 범위](VALIDATION.md#pending-read-explanations-on-windows)를 참고한다.

P13의 [하위 읽기 대기 기록](COMMAND_REFERENCE.md#inspect-the-lower-read-wait)을 선택하면 작업자가 대기 함수에 들어가기 직전과 반환 직후에 시각을 남긴다. 하위 요청의 보류 시간은 대기 진입 전, 대기 함수 안, 반환 뒤 처리 결정까지의 세 구간으로 나눈다. 재개 요청이 먼저 끝나서 작업자가 이미 설정된 이벤트를 확인하는 경우도 있으므로 대기 함수 안의 시간 전체를 스레드가 멈춘 시간으로 해석하지 않는다.

반환값과 처리 결정 시점의 상태를 별도로 검토한다. 대기 기한이 지난 뒤 결정 전에 재개 요청이 들어오면 시간 만료와 재개 상태가 함께 남을 수 있다. 취소 확인 여부, 소유권 해제와 종료 상태, 버퍼 준비 여부를 실제 처리 결정과 대조한다. [검증 기록](VALIDATION.md#lower-read-wait-replay)은 합성한 필터 기록과 실제 사용자 모드 작업자의 결과를 구분한다.

풀 진단은 한 작업 스레드의 태그와 풀 유형을 골라 반복 보관, 워밍업 할당의 유지, 관측창 뒤의 해제를 비교한다. 한 그룹에서도 반복 보관과 지연 해제가 함께 관측될 수 있다. 각 근거는 할당이 생긴 라운드, 해제 시점별 수량과 바이트, 원본 할당 표에서 다시 찾을 수 있는 대표 구간을 가리킨다. 해제 기록이 없는 할당의 이후 수명, 객체의 참조 관계, 고의적인 자원 소모 여부는 별도의 관측 대상으로 남긴다. [원인 후보 비교 명령](COMMAND_REFERENCE.md#compare-explanations-for-a-kernel-pool-allocation-group)

2026-12-03 Windows Server 2025 빌드 26100에서 네 작업의 선택 그룹을 원본 할당 표와 별도 질의로 대조했다. 지연 해제 작업에서는 반복 중 생긴 할당 48개가 관측창 뒤에 해제됐다. 핸들을 보관한 작업에서는 반복 중 생긴 할당 48개에 추적 종료까지 해제 기록이 없었다. 워밍업을 포함한 다섯 라운드에서 각 해제 시점의 수량·바이트와 대표 구간이 일치했다. [작업별 결과와 검증 범위](VALIDATION.md#competing-explanations-for-kernel-pool-lifetimes)

<a id="s18"></a>
## 18. 백엔드 통합과 플랫폼 지원 행렬

### 18.1. 백엔드는 capability로 선택한다

| Backend | 권장 역할 | 반드시 노출할 제한 |
|---|---|---|
| Native WDM + 사용자 API | 일상적인 live 관측·이벤트·메모리·객체 | 같은 OS 신뢰 영역, non-atomic, read side effect |
| Full dump | 원본 고정 분석과 replay | 캡처 당시 공백·포맷·root·paging 근거 |
| Typed DbgEng | 정지 kernel/dump context·정식 debugger data | local/remote/stop 상태별 기능 차이 |
| ETL/TraceProcessor | CPU·I/O·스케줄링·정책 event history | provider별 내용·loss·clock·symbol 범위 |
| PT/CPU sampling | 선택적 실행 흐름 또는 표본 | CPU 기능·code version·수집 손실 |
| Host VMI | VM 외부 관측·선택적 memory event | hypervisor/guest/VBS/암호화 가시성·신뢰 |
| 특수 platform/firmware adapter | 승인된 장치·firmware 조사 | 일반 kernel read와 다른 권한·안전 계약 |

현재 DbgEng는 command-text bridge이고 typed observation source가 아니다. 따라서 `IDebugDataSpaces` 등 정식 backend API를 감싸 주소 read·context·symbol·stop epoch를 명시적으로 반환하는 어댑터를 후속 구현한다. 자동 extension 로딩이나 임의 command 실행을 generic read로 취급하지 않는다. [R06]

Microsoft의 local kernel debugging은 정지·실행 제어와 일부 정보 조회에 제한이 있다. `kdinit` 성공만으로 remote halted KD와 같은 capability를 표시하면 안 된다. [E12]

### 18.2. 실제 지원 행렬의 차원

OS build·revision, kernel/image/PDB hash, CPU vendor/기능, 활성 paging mode, Secure Boot, HVCI/CI policy, VBS/VTL, debugger state, protected target, driver signing·version, symbol provider, source version을 기록한다.

상태는 `compiled`, `not_probed`, `available`, `partial`, `unsupported`, `blocked_by_policy`, `validation_passed_for_scope`로 분리한다. 지원 테스트가 없는 환경을 “동작할 것”이라는 이유만으로 green으로 표시하지 않는다.

현재 릴리즈·개발 문서의 Windows 28000 계열 실측을 사용자 주 대상인 24H2 또는 다른 build의 검증으로 대체하지 않는다. 같은 버전 이름의 누적 업데이트 차이도 exact artifact identity와 함께 기록한다. [R04]

현재 `main`의 [저장 덤프 검사](COMMAND_REFERENCE.md#check-a-saved-kernel-stop-and-first-stack-frame)는 파일 전체의 해시를 고정하고 AMD64 커널 덤프의 중지 코드와 인수 네 개, 처음 선택한 스택 프레임의 명령 및 스택 포인터를 헤더와 대조한다. 초기 정지 확인과 프레임 판독, 별도 레지스터 조회의 결과를 구분한다. 속성을 모두 해석할 수 없거나 최초 정지 상태를 확인할 수 없으면 중지 정보가 같아도 가용하다고 표시하지 않는다. [가용성 범위](ARCHITECTURE.md#saved-crash-capability-probe)는 해당 파일의 대조에 한정한다. 전체 스택 복원과 라이브 또는 원격 디버깅은 별도로 검증한다.

현재 `main`의 저장 ETL 경로에서 `--capabilities --probe-etl`에 `--platform`을 붙이면 파일 헤더의 Windows 빌드와 SystemConfig의 CPU 아키텍처·프로세서별 기능 마스크·Secure Boot·가상화·CI 구성을 읽는다. 각 값은 원본 행 번호와 페이로드 해시에 연결한다. 행이 없거나 해석이 충돌하면 값을 비워 두며, 분석 PC의 빌드·누적 업데이트 번호·아키텍처는 별도로 기록한다. ETL 헤더와 이 SystemConfig 행만으로는 원본의 누적 업데이트 번호, 정확한 커널 이미지·PDB, 활성 페이징 모드와 VTL 가시성을 확정할 수 없다. [사용법과 재생 범위](COMMAND_REFERENCE.md#read-platform-evidence-from-a-saved-etl)

Windows 11 28000.3501과 Windows Server 26100.33828에서 원본 빌드 18362·22000·22623의 공개 ETL을 재생했다. 파일별 증거 해시는 두 분석 환경에서 일치했다. 22623 파일에는 플랫폼 헤더만 있어 CPU 아키텍처·보안 구성은 미관측으로 남았다. [교차 재생 검증](VALIDATION.md#platform-evidence-in-three-saved-etls)

동일한 부팅의 System EVTX가 있으면 `--boot-evtx`로 Kernel-General 이벤트 12의 원본 레코드를 지정할 수 있다. Windows가 읽은 형식 있는 속성과 이벤트 XML을 대조한 뒤, ETL의 원본 OS 빌드·부팅 FILETIME·CPU 행의 컴퓨터 이름이 모두 일치할 때만 `QfeVersion`을 해당 부팅의 수정 번호로 연결한다. 결과에는 두 파일의 해시, EVTX 레코드 ID와 ETL 행이 남는다. 부팅 이후 업데이트 상태는 별도의 증거가 필요하다. [부팅 이벤트 대조](COMMAND_REFERENCE.md#match-a-saved-etl-to-a-windows-boot-event)

Windows Server 2025에서 커널 ETL과 같은 부팅의 이벤트를 대조해 `26100.33828`을 확인했다. 같은 빌드의 이전 부팅을 지정하면 부팅 시각이 달라 검증 영수증도 일치하지 않았다. Windows 11에서는 세 부팅 모두 `28000.3501`을 기록했다. 최신 부팅 시각과 일치한 사용자 모드 ETL에는 컴퓨터 행이 없어 수정 번호를 미확정으로 남겼다. [부팅 버전 실측](VALIDATION.md#windows-boot-versions-from-a-saved-system-event)

저장 ETL의 `--platform --kernel-build`는 PID 0의 커널 이미지 로더 행과 같은 시각·주소·PID·로거에 기록된 ImageID 및 RSDS 행을 대조한다. DOS·장치 경로는 같은 로거가 기록한 시스템 디렉터리와 볼륨 매핑으로 확인한다. 같은 이름의 파일을 사용자 프로세스가 매핑한 행은 따로 센다. 제공한 PE의 크기·체크섬·COFF 스탬프·CodeView와 PDB의 GUID·DBI age를 확인하고, 각 파일 전체의 SHA-256을 기록한다. ETL을 병합할 때의 빌드 식별자와 제공 파일에서 읽은 해시는 출처가 다르며, 캡처 당시의 파일 바이트는 별도 원본이 필요하다. [커널 이미지와 PDB 대조](COMMAND_REFERENCE.md#match-a-saved-etl-to-kernel-image-and-pdb-files)

Windows 11과 Windows Server 2025에서 원본 빌드 18362·22000의 ETL을 각각 같은 PE·PDB와 대조해 두 환경의 검증 영수증이 일치했다. 빌드 22000에서 사용자 프로세스가 매핑한 동명 이미지 두 건은 제외했다. 두 PDB의 Info age는 각각 2와 5였고, 실행 파일과 대조하는 DBI age는 둘 다 ETL에 기록된 1이었다. 빌드 22623 ETL에는 커널 로더 행이 없어 커널 빌드 식별자를 미확정으로 남겼다. [원본 커널 빌드 검증](VALIDATION.md#kernel-builds-and-symbol-files-in-saved-etls)

저장 ETL의 `--platform --cpu-vendor`는 각 논리 프로세서의 SystemConfig v2 행에서 Windows가 기록한 제조사 식별자를 읽는다. 각 인덱스에 원본 행 번호와 페이로드 해시를 남긴다. 같은 로거와 포인터 폭에서 전체 인덱스를 확인하고 파일에 손실이 없을 때만 공통 식별자를 확정한다. 인덱스별 값이 다르면 각각의 값을 보존하고, 같은 인덱스의 기록이 충돌하면 해당 값을 미확정으로 남긴다. 가상 머신에서는 게스트에 기록된 값까지 확인할 수 있다. [CPU 제조사 판독](COMMAND_REFERENCE.md#read-cpu-vendor-identifiers-from-a-saved-etl)

Windows 11과 Windows Server 2025에서 빌드 18362의 프로세서 8개와 빌드 22000의 12개가 모두 `GenuineIntel`임을 원본 행과 Microsoft 판독기로 확인했다. 두 판독 환경에서 파일별 영수증이 일치했다. 빌드 22623은 헤더에 32개를 기록했지만 프로세서 행이 없어 제조사를 미확정으로 남겼다. Windows Server에서 새로 기록한 프로세서 4개의 식별자도 같은 서버의 레지스트리 값과 일치했다. [CPU 제조사 실측](VALIDATION.md#cpu-vendor-identifiers-in-saved-etls)

저장 ETL과 함께 CodeIntegrity/Operational 보관 로그와 레코드 번호를 지정하면 Windows가 이벤트 3099에 기록한 정책 로드 시각·식별자·옵션·해시를 확인할 수 있다. 두 파일의 SHA-256과 원본 레코드를 영수증에 포함한다. 원본 컴퓨터 이름이 일치하고 이벤트 시각이 ETL의 부팅 시각부터 추적 종료까지에 속하면 캡처 전 로드와 캡처 중 로드를 구분한다. 컴퓨터 행이 없거나 시각이 범위를 벗어나면 그 사유와 이벤트 원본 값을 함께 남긴다. 이후에도 해당 정책이 유효했는지, 다른 정책이 함께 적용됐는지는 별도 증거가 필요하다. [정책 로드 판독](COMMAND_REFERENCE.md#compare-an-archived-code-integrity-policy-load-with-a-saved-etl)

Windows 11과 Windows Server 2025에서 각 시스템이 보관한 v2 이벤트 8건씩을 대조했다. 서버의 WPR 추적에서는 3건의 컴퓨터 이름과 시각이 일치했고 5건의 시각이 범위를 벗어났다. Windows 11 사용자 모드 추적에는 컴퓨터 행이 없어 8건의 원본 정책 값만 확인했다. v0·v1은 형식 있는 속성과 XML 시험 자료로 검증했다. [환경별 실측](VALIDATION.md#archived-code-integrity-policy-loads)

Windows는 부팅할 때 WHQL 드라이버 서명 요구가 켜져 있으면 Code Integrity 이벤트 3084, 꺼져 있으면 3085를 기록한다. 저장 ETL 판독기는 보관 로그에서 지정한 원본 레코드의 시각과 설정값을 보존한다. ETL의 컴퓨터 이름과 부팅 시각 범위가 일치하고 같은 범위에 보관된 레코드가 모두 동의할 때 해당 부팅의 상태를 표시한다. 양쪽 기록이 함께 있으면 최초의 상충 레코드를 남기고, 판독을 끝내지 못했거나 추적의 컴퓨터를 식별할 수 없으면 미확정으로 표시한다. 개별 드라이버의 서명자·버전에는 해당 파일의 증거가 필요하다. [부팅 시 WHQL 요구 판독](COMMAND_REFERENCE.md#read-the-whql-driver-signing-requirement-for-a-recorded-boot)

Windows 11과 Windows Server 2025에서 각각 원본 3085 이벤트 8건을 확인했다. 서버에서는 1건만 WPR 추적의 컴퓨터와 부팅 범위가 일치해 WHQL 서명 요구가 꺼져 있었음을 확인했다. 2건은 시각 범위를 벗어났고 5건은 컴퓨터 이름이 달랐다. Windows 11의 사용자 모드 추적에는 컴퓨터 행이 없어 8건 모두 부팅 상태를 미확정으로 남겼다. 3084와 같은 부팅의 상충 기록은 통제된 시험 자료로 검증했다. [WHQL 부팅 상태 실측](VALIDATION.md#archived-whql-boot-signing-requirements)

개별 드라이버는 저장 ETL에서 파일 이름과 로더 페이로드의 PID 0으로 후보를 찾고 원본 레코드 번호로 선택한다. v3 로더의 서명 수준과 형식은 기록된 숫자로 보존한다. 파일 버전은 같은 시각·로거·PID에서 이미지 크기와 COFF 타임스탬프, 원래 파일 이름이 일치하는 병합 레코드가 하나일 때 귀속한다. 참조 PE를 제공하면 고정한 파일의 아키텍처·크기·타임스탬프·체크섬·RSDS 식별자와 나이·고정 파일 버전을 각각 대조한다. 캡처 당시 파일의 해시와 서명자는 미확정으로 남긴다. [개별 드라이버 원본 행과 파일 버전 판독](COMMAND_REFERENCE.md#read-a-driver-version-from-a-saved-etl)

Windows 11 빌드 28000.3501과 Windows Server 2025 빌드 26100에서 공개 ETL과 참조 파일 네 쌍을 대조했다. 빌드 18362의 `partmgr.sys`와 22000의 `volmgr.sys`는 여섯 항목이 모두 일치했다. 두 빌드의 `disk.sys`는 이미지 크기·COFF 타임스탬프·RSDS가 같았지만 체크섬과 파일 버전이 달랐다. 네 쌍의 결과 해시는 각각 두 환경에서 같았다. 종료 시점 로더 행 네 건에는 같은 시각의 버전 기록이 없었다. [개별 드라이버 버전 교차 검증](VALIDATION.md#individual-driver-versions-in-saved-etls)

참조 PE의 내장 서명은 전체 파일 SHA-256을 확인한 뒤 같은 파일 핸들에서 검증한다. 각 PKCS #7 메시지의 이미지 다이제스트를 Windows가 계산한 값과 대조하고, 서명자 식별자에 대응하는 내장 인증서로 메시지 서명을 확인한다. 중첩 서명은 상위 서명자와 연결해 보존한다. 참조 파일의 서명 검증 결과와 ETL의 빌드 대조 결과는 각각 표시한다. 캡처 당시의 서명자, 카탈로그 소속, 인증서 체인과 타임스탬프의 신뢰 여부는 별도 증거가 필요하다. [참조 드라이버의 내장 서명 검증](COMMAND_REFERENCE.md#verify-the-embedded-signature-of-a-driver-reference)

Windows 11 빌드 28000.3501과 Windows Server 2025 빌드 26100에서 참조 파일 5개의 증거 해시가 파일별로 일치했다. 공개 드라이버 4개의 서명은 모두 유효했다. 서명자의 표시 이름은 모두 `Microsoft Windows`였지만 인증서 지문은 3종이었고, 두 `disk.sys`는 원본 ETL과 체크섬·버전이 달랐다. 별도의 DLL에서는 SHA-1 상위 서명과 SHA-256 중첩 서명을 각각 확인했다. 중첩 서명만 손상한 시험에서 상위 서명은 유효했고 전체 결과는 `partial`이었다. [참조 파일 5개와 손상 사례의 교차 검증](VALIDATION.md#embedded-signatures-of-supplied-driver-files)

현재 `main`에서는 참조 드라이버와 함께 제공한 카탈로그의 전체 SHA-256을 따로 고정한다. 카탈로그가 서명한 CTL의 원본 행과 제공 PE를 대조해 소속 여부를 기록한다. 같은 파일의 SHA-1 행과 SHA-256 행은 각각 보존한다. PE 자체의 내장 서명과 카탈로그 서명을 함께 요청할 수 있다. 캡처 시점의 정책 판정 및 실제 서명자, 인증서 체인과 타임스탬프 신뢰에는 별도 근거가 필요하다. [제공한 카탈로그와 드라이버 대조](COMMAND_REFERENCE.md#verify-a-driver-against-a-supplied-catalog)

Windows 11 빌드 28000.3501과 Windows Server 2025 빌드 26100에서 네 아키텍처의 드라이버가 각각 제공한 카탈로그와 일치했고, 카탈로그를 바꿔 대조한 12개 조합은 모두 불일치했다. 두 환경의 기본 드라이버 세 개는 PE 내장 인증서 테이블이 비어 있었고 각 파일에 해당하는 서명된 카탈로그 행이 두 개씩 있었다. 서버에서 직접 수집한 ETL의 `null.sys` 로더 기록은 같은 서버의 파일과 여섯 빌드 항목이 일치했고 카탈로그 소속도 확인됐다. 이 관측의 범위는 제공 파일과 그 로더 기록이다. [원본별 결과와 손상 입력 검증](VALIDATION.md#membership-in-supplied-driver-catalogs)

현재 `main`은 Code Integrity 보관본에서 파일 평가(3004·3033·3034·3076·3077)나 서명 상세(3089)의 원본 레코드 번호를 받아 같은 활동 ID의 기록을 대조한다. 서명 수와 인덱스, 검증 오류, 발급자·게시자 정보는 해당 버전의 매니페스트에 기록된 값으로 남긴다. ETL의 컴퓨터 이름과 부팅부터 추적 종료까지의 시간 범위가 맞는지 별도로 판정한다. 일부 레코드만 보관된 경우 남아 있는 원본을 표시한다. 개별 드라이버와 비교할 때는 파일 이름과 전체 파일 SHA-256의 일치 여부를 각각 기록한다. 실제 드라이버 로드 성공과 로드 시점의 서명자는 여전히 별도 증거가 필요하다. [Code Integrity 파일 평가 판독](COMMAND_REFERENCE.md#read-a-recorded-code-integrity-file-evaluation)

2026-12-04 KST에 Windows 11 빌드 28000.3501과 Windows Server 2025 빌드 26100에서 리소스 전용 DLL을 대조했다. 두 환경 모두 일반 자식 프로세스에서는 DLL이 로드됐고, Microsoft 서명만 허용한 자식 프로세스에서는 오류 577과 같은 활동 ID의 3033·3089 기록이 남았다. 서버에서는 두 기록의 시각과 컴퓨터가 직접 수집한 ETL과 일치했다. 별도 보관본에서 서명 상세와 연결된 3004 다섯 건은 모두 실행 파일이었다. 서명 상세만 남은 여덟 건은 원본 채널에서 3002·3005를 찾았지만 파일 판정은 미확정으로 보존했다. 실제 `.sys`의 로드 시점 서명자를 확인할 원본은 아직 확보하지 못했다. [원본 판독과 두 환경의 검증 결과](VALIDATION.md#recorded-code-integrity-file-evaluations)

현재 `main`은 System 로그에 남은 Wininit 이벤트를 원본 ETL의 컴퓨터 및 부팅부터 추적 종료까지의 시각과 건별로 대조한다. 이벤트 13은 Credential Guard 격리 프로세스의 시작 성공, 14는 설정, 15는 해당 시점의 보안 커널 부재를 기록한다. 16의 시작 실패와 17의 UEFI 설정 읽기 오류는 원래 오류 값과 함께 보존한다. 같은 보관본에서 최대 64건을 함께 선택할 수 있다. 컴퓨터와 시각을 확인한 기록만 종류별 집계에 포함한다. 추적 종료 시점의 실행 상태 및 VTL 가시성은 별도 증거가 필요하다. [Credential Guard 원본 레코드 판독](COMMAND_REFERENCE.md#read-credential-guard-configuration-and-startup-records)

2026-12-04 KST에 Windows 11 빌드 28000.3501과 Windows Server 2025 빌드 26100에서 공개 보관본 세 개의 원본 11건을 판독했고, 보관본별 결과 해시가 두 환경에서 일치했다. 공개 Windows 11 원본에서는 설정값 2가 기록된 6.1147ms 뒤에 격리 프로세스 시작 성공이, 로컬 원본에서는 같은 설정값이 기록된 12.1µs 뒤에 보안 커널 부재가 기록됐다. 서버에서 직접 수집한 ETL에는 해당 서버 설정 기록 세 건 중 한 건만 부팅 시간 범위에 들었다. 이벤트 16·17은 매니페스트와 시험 입력으로 검증했으며 실제 해당 오류의 원본은 확보하지 못했다. [원본별 측정과 호환성 검증](VALIDATION.md#recorded-credential-guard-configuration-and-startup)

현재 `main`은 같은 System 보관본에서 Kernel-General 12의 부팅 시작과 Kernel-Boot 153·156의 VBS 정책 기록을 함께 읽는다. 두 레코드 사이의 번호가 연속되고 컴퓨터가 같으며 재부팅·종료·시계 변경·다른 VBS 기록이 없는지 확인한다. ETL의 컴퓨터·빌드·부팅 시각과 정책 기록의 시각까지 맞아야 부팅 정책을 해당 추적에 귀속한다. 원본 상태 코드·활성화 사유·VSM 정책 비트를 각각 보존하고 이벤트 156의 경고는 따로 표시한다. 추적 종료 시점의 실제 실행 상태와 VTL 가시성은 별도 증거가 필요하다. [부팅 시점 VBS 정책 판독](COMMAND_REFERENCE.md#read-the-vbs-policy-reported-during-windows-boot)

2026-12-04 KST에 Windows 11 빌드 28000.3501과 Windows Server 2025 빌드 26100에서 공개 정책 원본 10건의 결과 해시가 보관본별로 일치했다. 원본 여섯 건은 HVCI와 Measured Launch를 포함한 VBS 활성화 정책을, 네 건은 비활성화를 기록했다. 서버에서는 정책 기록 세 건 중 한 건이 직접 수집한 WPR 추적의 부팅과 일치했고 활성화를 보고했다. 로컬 System 로그의 부팅 65회를 대조한 결과 전체 구간의 XML 220건이 원본과 일치했다. 중간 기록 13건이 빠진 보관본에서는 해당하는 아홉 구간의 첫 누락 번호를 찾았고 원본 정책값 65건을 모두 재현했다. 이벤트 156의 실제 경고 원본은 확보하지 못했다. [부팅 원본 및 재생 검증](VALIDATION.md#vbs-policy-in-the-recorded-windows-boot)

현재 `main`은 Security 감사 이벤트 4826에서 Windows가 부팅 때 읽은 커널 디버깅·서명·무결성 설정과 VSM 및 하이퍼바이저 시작 방식을 판독한다. 각 설정에 원본 메시지 번호와 해석값을 기록하고, 컴퓨터와 부팅부터 추적 종료까지의 시각이 ETL과 일치하는지 따로 확인한다. 실제 디버거 연결 여부는 별도 관측이 필요하다. [부팅 구성 감사 원본 판독](COMMAND_REFERENCE.md#read-boot-configuration-settings-from-a-security-audit)

Windows 11 빌드 28000.3501과 Windows Server 2025 빌드 26100에서 공개 Security 감사 기록 3건을 대조했다. 커널 디버깅 설정은 세 건 모두 꺼짐이었다. VSM·하이퍼바이저 시작 설정은 두 건에서 모두 `Auto`, 한 건에서 모두 `Off`였다. 서버 자체 감사 기록 세 건 중 한 건은 같은 서버에서 수집한 WPR 추적의 컴퓨터 이름과 부팅부터 추적 종료까지의 시간 범위가 일치했다. 나머지 두 건은 그 범위 밖이었다. 디버깅 설정을 켠 경우는 시험 입력에서 검증했다. [부팅 구성 검증 결과](VALIDATION.md#boot-configuration-settings-in-security-audits)

현재 `main`은 Sysmon 이벤트 6에서 드라이버 로드 시각, 파일 이름과 해시, 비동기로 기록한 서명 정보를 읽는다. 원본 컴퓨터와 두 시각을 ETL 부팅 구간과 대조하고, 제공 파일의 전체 SHA-256이 이벤트에 기록된 값과 일치하는지도 확인한다. 로드 시점의 인증서 신뢰와 개별 ETL 로더 기록의 동일성에는 별도 증거가 필요하다. [Sysmon 드라이버 로드 판독](COMMAND_REFERENCE.md#read-a-recorded-sysmon-driver-load)

Windows 11과 Windows Server 2025에서 공개 EVTX 두 건의 원본 필드와 검증 해시가 일치했다. 두 이벤트 모두 서명 상태가 `Valid`였고, 비교한 ETL과는 컴퓨터가 달랐다. 별도의 공개 XML에 기록된 `usbscan.sys`의 SHA-256은 Microsoft가 배포한 파일과 일치했다. 원본 XML은 서명자를 `Microsoft Windows`로 기록했고, 파일의 PE 내장 인증서 테이블은 비어 있었다. 두 시험 호스트에는 Sysmon 채널이 없어 같은 컴퓨터의 부팅 구간에 속하는 경우와 무서명 보고는 시험 입력으로 확인했다. [드라이버 로드 검증 결과](VALIDATION.md#driver-loads-recorded-by-sysmon)

### 18.3. 전체 커널 영역의 확대 방식

범용 타입 explorer와 memory search는 새로운 객체를 조사하는 기반이지만, 모든 객체를 자동으로 해석한다는 뜻은 아니다. domain adapter는 required anchors, schema package, iterator invariant, lifecycle scope, proof policy, replay codec, fixture를 하나의 패키지로 갖추게 한다.

수집 plug-in은 가능한 사용자 모드 격리 프로세스에서 실행하고, kernel 쪽은 고정된 좁은 API만 제공한다. plug-in이 arbitrary kernel write나 callback 호출 권한을 요청하면 일반 분석 모드에서 거부한다. 단순 기능 추가보다 수명·취소·보존·오류 계약이 먼저다.

<a id="s19"></a>
## 19. 능동적 AI 조사와 도구 자체의 안전성

### 19.1. AI는 명령 추천을 넘어 가설을 검증하되 권한을 갖지 않는다

현재 AI 계획·실행 경계와 write 확인은 유지한다. 다음 단계의 `InvestigationPlan`은 목표, 대상 identity, 가설, 지지·반증 evidence, 부족 입력, 허용 source, 예산, 정지 조건을 포함한다. LLM의 자연어 명령을 그대로 privileged dispatcher에 보내지 않는다. [R20]

제안 loop는 다음과 같다.

```text
Question
  -> retrieve typed facts and coverage
  -> enumerate competing hypotheses
  -> select a permitted discriminating observation
  -> execute a typed operation
  -> validate receipts and update claims
  -> stop with supported/refuted/inconclusive result
```

계획의 동작 가능성·권한·수집 비용은 deterministic planner가 확인하고, claim 판정은 해당 proof policy가 한다. LLM은 설명과 다음 조사 제안을 맡는다. 중요한 것은 “AI가 스스로 많이 실행하는가”가 아니라 **사용자의 목표를 증거와 예산 안에서 끝까지 검증하는가**다.

개발 버전의 `--offline ai investigate`는 보관된 비공개 요약 패키지 하나에서 이미지 비교 가설 3개 또는 IRP 관측 가설 5개를 판정한다. 비교한 일부 구간에서 차이가 없더라도 미관측 구간이 남으면 전체 일치는 미확정이다. 수집 당시 주장 보고서가 없는 경우에도 생략·반박 건수에 대한 판정을 보류한다.

`--offline ai check-claims`는 분석가나 모델이 제안한 판정과 근거 ID를 대조한다. 근거 ID에는 매니페스트와 요약의 SHA-256, 요약 안의 필드 위치가 반영된다. 같은 패키지에서 필요한 근거를 모두 인용하고 판정이 일치한 주장만 검증을 통과한다. 이 검사는 모델의 자유 서술과 독립적으로 실행된다. [제안 형식과 실행 예](COMMAND_REFERENCE.md#check-claims-against-private-package-counts) [판정과 반례 검증](VALIDATION.md#historical-image-and-irp-claim-checks)

운영자가 `ai propose preview`에서 가설 하나를 선택하면 해당 가설을 판정하는 데 필요한 값과 지지·반박 제안 두 개를 검토할 수 있다. 운영자가 검토 해시를 `run`에 전달하면 격리된 로컬 모델이 지지·반박·판단 보류 중 하나를 고른다. 모델에는 질문과 필요한 수치·상태만 전달한다. 근거 ID와 제안은 검증기가 미리 구성하며 모델이 직접 바꿀 수 없다.

지지나 반박을 선택하면 같은 패키지에서 `ai check-claims`의 판정 규칙을 적용한다. 판정과 인용이 모두 일치한 경우에만 `verified`로 표시한다. 근거가 부족하거나 모델의 답이 틀리면 `not_verified`, 모델이 판단을 보류하면 `abstained`로 구분한다. 후속 관측은 자동으로 실행하지 않는다. [사용 절차](COMMAND_REFERENCE.md#check-a-local-model-proposal) [실제 모델과 반례 검증](VALIDATION.md#local-model-claim-checks)

검증 보고서의 `plan`은 선택된 주장과 미확정 주장, 정지 사유를 표시한다. 같은 근거가 부족한 주장을 묶어 가장 많은 주장에 관련된 후속 관측 하나를 제안한다. 제안 검증에서는 제출한 주장만 대상으로 삼는다. 이미 판정할 수 있는 주장에 잘못된 결론이나 인용을 제출한 경우에는 새 관측을 제안하지 않는다. 후속 관측의 자동 실행과 다른 기록 간 근거 합산은 허용하지 않는다. [선택 규칙](ARCHITECTURE.md#choosing-an-observation-for-an-inconclusive-claim)

개발 버전은 후속 관측이 `capture_time_claim_report`인 경우에 한해 보관된 IRP 보고서를 다시 검증한다. `ai follow-irp preview`는 대상 주장과 원본 캡처·요약·발행본의 해시를 표시한다. 운영자가 참조 파일이나 제안을 지정하면 그 해시도 함께 표시한다. 참조 바이트를 수집하지 않은 기록에는 `none`을 지정한다. 검토 단계에서는 발행본의 내용을 판정하지 않는다.

운영자가 별도로 보관한 검토 해시를 `run`에 전달하면 같은 원본의 수집 당시 판정 규칙으로 보고서를 재현한다. 원본 재생 해시와 기존 요약이 모두 일치해야 미확정이던 생략·반박 관련 주장 중 선택된 항목의 새 판정을 영수증에 기록한다. `verify`는 같은 입력과 승인으로 재생한 결과를 영수증 전체와 대조한다. 원래 패키지와 제안은 바꾸지 않는다. 이 절차는 수집자 신원이나 발행 시점, 저널 등재를 증명하지 않는다. [실행 예](COMMAND_REFERENCE.md#replay-a-missing-irp-report) [검증 범위](VALIDATION.md#reviewed-irp-report-replay)

이미지 비교에서 `unobserved_range_coverage`가 선택되면 `ai follow-image`로 같은 스윕의 누락된 항목을 검증할 수 있다. 운영자가 요약에 사용한 매니페스트 원본, 같은 순회의 모든 항목을 보관한 복구본, 참조 파일과 조각별 읽기 기록이 있는 디렉터리를 지정한다. 복구본에서 추가된 순번만 제거했을 때 순회 식별 정보, 시간, 종료 상태와 기존 항목 전체가 원본과 일치해야 한다. 검토 해시에는 두 매니페스트와 재생에 사용할 모든 파일의 해시를 반영한다.

승인 후 두 매니페스트를 각각 재생한다. 원본에서 기존 증명 해시와 요약을 재현한 뒤 복구본에서 계산한 값으로 전체 일치 여부만 다시 판정한다. 참조 조건을 충족한 비교에서 차이가 하나라도 확인되면 일치 주장은 반박된다. 차이가 없더라도 제외하거나 읽지 못한 바이트가 남으면 미확정이다. 이 결과는 한 시점의 이미지 상태나 코드 실행을 증명하지 않는다. 새 대상 수집과 다른 순회의 자료를 이용한 보완은 지원하지 않는다. [명령과 한도](COMMAND_REFERENCE.md#check-restored-image-sweep-entries) [복구 검증 범위](VALIDATION.md#restored-image-sweep-entries)

두 후속 관측에서 `resolve`는 운영자가 따로 보관한 승인 해시와 원본 파일로 재생한 결과를 영수증 전체와 대조한다. 일치하면 선택한 미확정 주장에 한해 새 판정과 근거 ID를 표시한다. 최초 제안이 있으면 당시 판정을 유지하고 새 관측과의 일치 여부를 별도로 표시한다. 판정할 수 없으면 일치 여부를 비워 두고 부족한 근거를 기록한 뒤 종료한다.

운영자는 `/check-claims`로 새 제안을 제출할 수 있다. 검증기는 검토 해시와 영수증 해시가 모두 일치하는지 확인하고, 재생으로 얻은 판정과 해당 주장에 필요한 근거 ID 전체를 대조한다. 원래 요약의 인용이나 다른 관측에서 나온 근거로는 새 제안을 검증할 수 없다. [명령과 제안 형식](COMMAND_REFERENCE.md#resolve-claims-after-a-follow-up) [후속 판정 검증](VALIDATION.md#follow-up-claim-resolution)

보관된 뮤텍스 관측에는 `kn.mutex_claim_policy.v1`을 적용할 수 있다. `replay-wait-chain.py --investigate --mutex-slot N`은 파일의 SHA-256과 요청한 프로세스·스레드의 생성 시각, 선택 번호를 기준으로 대기 가설 세 개를 판정한다. 소유자 표본을 기록한 파일은 상태 변화와 소유자 일치 여부 등 다섯 개를 더 판정한다. 제안 검증은 선택한 항목의 원본 관측을 다시 읽고 판정에 필요한 근거가 모두 인용됐는지 확인한다.

첫 대기 조회의 소유자와 전후 표본을 비교하려면 세 관측 모두에서 소유자를 식별하고 시간 순서를 확인해야 한다. 첫 조회의 근거가 부족하면 뒤의 조회로 대체하지 않는다. 모든 표본의 소유자가 일치해도 표본 사이의 해제와 재획득 여부는 알 수 없다. [판정 기준](ARCHITECTURE.md#claims-about-one-recorded-mutex) [실행 예](COMMAND_REFERENCE.md#check-a-selected-mutex-in-a-saved-wait-capture) [검증 결과](VALIDATION.md#claims-about-one-recorded-mutex)

이벤트와 세마포어의 보관 기록은 `replay-wait-objects.py --slot N --investigate`로 검증한다. `kn.wait_object_claim_policy.v1`은 지정한 슬롯의 최초 준비 상태, 모든 예정 표본의 준비 여부, 인접한 표본의 변화를 판정한다. 수집기가 대기를 요청한 기록에는 대기 성공, 슬롯 선택, 신호나 카운트 소비, 대기 동작만으로 예상한 상태와 사후 표본의 일치 여부를 추가한다.

`--check-claims`는 원본 파일과 발행 스레드, 슬롯 번호가 일치하는 제안에서 각 판정에 필요한 근거 ID를 검증한다. 반환값이 기록되기 전에 끝난 파일로 대기 결과를 확정하지 않는다. 시간 초과로 대기가 끝나도 개별 슬롯의 준비 여부는 반환값만으로 알 수 없다. 사후 표본이 예상과 일치해도 다른 참여자의 동작을 배제하지 않는다. [실행 예](COMMAND_REFERENCE.md#verify-event-and-semaphore-claims) [판정 기준](ARCHITECTURE.md#claims-about-a-recorded-event-or-semaphore) [검증 결과](VALIDATION.md#event-and-semaphore-claim-checks)

디렉터리 변경 통지는 `replay-io-lifecycle.py --generation N --investigate`로 원래 계획의 N번째 요청을 확인한다. 같은 디렉터리를 여러 번 지정해도 요청마다 근거 ID가 다르다. `kn.io_lifetime_claim_policy.v1`은 제출과 취소 호출의 반환값, 개별 대기 결과, 최종 I/O 결과, 핸들 정리를 구분한다. 전체 대기가 시간 초과되면 각 요청의 후속 관측을 따로 검증한다. 완료 포트 기록에서는 해당 요청에 연결된 패킷과 최종 결과가 일치해야 완료 주장을 판정한다.

`--check-claims`는 원본 해시, 수집 실행과 발행 스레드, 요청 번호 및 근거 ID를 다시 확인한다. 누락된 순번 이후의 기록은 근거에서 제외한다. 예산을 초과하면 판정을 보류하고, 기록된 경로나 명령으로 추가 수집을 시작하지 않는다. [실행 예](COMMAND_REFERENCE.md#check-claims-about-a-saved-directory-request) [판정 기준](ARCHITECTURE.md#claims-about-a-directory-request) [검증 범위](VALIDATION.md#directory-request-claim-checks)

이벤트·세마포어·디렉터리 요청의 기록이 끊겼을 때 조사 계획은 선택한 미확정 주장 중 추가 근거를 얻을 수 있는 항목만 묶어 `restore_same_journal`을 제안한다. `follow-journal-claims.py preview`는 누락 구간 뒤에 남은 줄까지 원래 순번에서 바이트 단위로 대조한다. 마지막 미완성 줄은 다음 순번의 앞부분과 일치해야 한다. 운영자가 검토 해시를 별도로 승인하면 `run`이 같은 수집의 완전한 사본을 재생하고 새 영수증을 발행한다.

`verify`와 `resolve`는 원본과 복구본을 다시 읽고 영수증 전체를 재현한다. 최초 제안의 검증 결과, 나중에 확보한 관측과의 일치 여부, 복구본의 근거 ID를 인용한 수정 제안의 검증 결과를 구분한다. 이후에 같은 요청을 포함하는 대기가 한 번 더 나타나는 등 기존 판정이 달라진 경우에는 전후 판정을 별도로 보존한다. 복구본의 추가 기록이 실제 수집기에서 나왔는지는 이 절차만으로 확인할 수 없다. [실행 예](COMMAND_REFERENCE.md#check-a-restored-journal) [대조 규칙](ARCHITECTURE.md#recovering-missing-journal-records) [검증 결과](VALIDATION.md#restored-journal-claim-checks)

2026-12-12(KST) 현재 개발판의 [대기 기록 제안 검증](COMMAND_REFERENCE.md#review-a-local-model-proposal-for-a-wait)은 저장된 이벤트·세마포어 저널이나 로컬 lab 작업의 원본으로 가설 하나를 검증한다. 운영자가 슬롯과 가설, 읽기 한도를 지정하면 검토 단계에서 모델에 전달할 관측값과 지지·반박 제안의 근거 ID를 고정한다. 별도 승인을 받은 실행 단계에서만 격리된 로컬 모델을 한 번 호출한다. 객체 이름, 발행자 식별 정보, 원본 경로와 검증기의 판정은 모델 입력에서 제외한다.

모델이 지지 또는 반박을 선택하면 기존 검증기가 원본을 다시 읽어 제안과 근거를 확인한다. 모델이 보류하거나 검증에 실패하면 미검증으로 남는다. 개별 주장의 근거가 충분해도 전체 재생이 불완전하면 `incomplete`로 표시한다. 대기를 다시 실행하거나 후속 관측을 자동으로 수행하지 않는다. [검토 범위](ARCHITECTURE.md#checking-a-local-choice-against-a-wait-journal) [검증 결과](VALIDATION.md#local-model-proposals-for-waits)

[디렉터리 통지 기록의 모델 제안 검증](COMMAND_REFERENCE.md#review-a-local-model-proposal-for-a-directory-request)은 원래 계획의 요청 번호와 가설 하나를 선택한다. 모델에는 수집 경로와 통지 버퍼, 발행자 정보, 근거 ID를 보내지 않는다. 마지막 대기에서의 선택 여부를 물으면 그때의 대기 배열을 기준으로 삼는다. 완료 포트에서 최종 결과를 판정하려면 해당 요청의 패킷과 개별 조회 결과가 일치해야 한다.

운영자가 검토 해시를 승인하면 로컬 모델이 지지·반박·보류 중 하나를 선택한다. 지지와 반박은 기존 디렉터리 요청 판정기가 원본에서 다시 검증한다. 누락된 기록이 있으면 최초 제안을 보존하고, 별도 승인을 거쳐 복구본으로 얻은 판정과 비교할 수 있다. [판정 절차](ARCHITECTURE.md#checking-a-local-choice-against-a-directory-journal) [검증 결과](VALIDATION.md#local-model-proposals-for-directory-requests)

[대기 체인 기록의 모델 제안 검증](COMMAND_REFERENCE.md#review-a-local-model-proposal-for-a-wait-chain)은 동일 프로세스의 대기 가설 7개, 두 프로세스 사이의 대기 가설 3개, 뮤텍스 선택과 소유자 표본에 관한 가설 8개를 지원한다. 이전 판정 규칙을 명시하면 당시의 동일 프로세스 가설 6개를 재현한다. 모델은 승인받은 질문에 필요한 관측 횟수와 순서, 소유자 일치 여부를 비교할 수 있는 임시 번호만 받는다. 실제 식별자와 생성 시각, 객체 이름, 판정 및 근거 ID는 전달하지 않는다.

원본 검증기는 모델이 선택한 제안을 같은 기록에서 다시 판정한다. 순환이 끝까지 유지됐다는 주장을 반박하려면 처음 관측한 순환과 이후 프로세스나 참여 스레드의 종료를 모두 인용해야 한다. 기록된 조회를 모두 재생해도 예정된 조회 중 실행되지 않은 항목은 별도로 표시한다. 이 절차는 교착 상태나 연속 소유를 확정하지 않는다. [판정 절차](ARCHITECTURE.md#checking-a-local-choice-against-a-wait-chain) [검증 결과](VALIDATION.md#local-model-proposals-for-wait-chains)

### 19.2. 외부 관측 내용은 명령이나 승인으로 취급하지 않는다

개발 버전의 대화형 콘솔에서 `ai investigate`, `ai check-claims`, `ai propose`, `ai follow-irp`, `ai follow-image`는 로컬 운영자가 직접 입력할 때만 실행된다. 인자가 잘못된 경우에도 일반 AI 질문으로 넘기지 않는다. 제안과 영수증은 지정한 로컬 파일에서만 읽으며 다음 콘솔 입력을 소비하지 않는다. 다섯 명령은 명령 이력과 AI 대화록에서 제외된다. 후속 검증은 저장된 경로나 영수증 속 승인 값을 따라가지 않는다. [대화형 사용법](COMMAND_REFERENCE.md#review-a-package-in-the-local-console) [콘솔 검증 범위](VALIDATION.md#private-claim-checks-in-the-console)

메모리 문자열, 파일명, 심벌, PE metadata, ETL payload, 저장된 JSON 설명에는 의도적으로 agent를 오도하는 내용이 들어갈 수 있다. 이 자료는 모두 untrusted data이며 system instruction·operator approval·tool 권한으로 승격하지 않는다.

개발 버전의 [세션 조회와 도구 승인](VALIDATION.md#local-ai-session-views-on-2026-12-23)은 로컬 명령으로 처리한다. `ai show`에 알 수 없는 항목이나 추가 인자가 있으면 사용법만 표시하고 모델에 전달하지 않는다. `ai go <review-id> confirm`과 `ai no`는 따옴표 없는 한 줄로 입력한다. 로컬 AI 명령에 닫히지 않은 따옴표나 널 문자가 있거나 원문을 해석한 인자가 실행할 인자와 다르면 일반 질문으로 전달하지 않는다.

개발 버전은 모델이 고른 도구를 비용과 관계없이 모두 [로컬에서 검토](AI_ASSISTED_WORKFLOWS.md#approve-local-tools)한다. 콘솔은 도구 목록과 인자를 고정하고, 운영자가 `ai go <review-id> confirm`으로 승인하면 실행 전에 검토 ID를 소모한다. 새 질문을 받으면 기존 검토를 폐기한다. 응답이 잘렸거나 목록에 없는 도구가 포함되면 계획 전체를 거부한다. 도구가 출력한 관측 내용은 처음 표시할 때와 다시 읽을 때 모두 증거로 구분한다. [T29 시험](VALIDATION.md#ai-tool-approval-on-2026-12-22)은 실행 중 일부 단계가 실패하면 같은 승인을 재사용할 수 없는지도 확인한다.

콘솔은 검토 ID를 발급하거나 내장 플레이북을 실행하기 전에 [모든 단계의 인자와 참조를 검사](VALIDATION.md#ai-tool-preflight-on-2026-12-22)한다. 필수 인자 누락, 서로 충돌하는 선택자, 지원하지 않는 옵션과 범위를 벗어나는 조회 한도를 검사한다. 프로세스 결과 참조는 앞선 단계가 성공할 때 프로세스 목록을 반환하는 경우에만 허용한다. 검토 이후 디버거의 진법이 바뀌면 계획을 폐기한다. 개별 명령의 나머지 값 검사와 실시간 대상의 세대 고정은 남아 있다. 실행 중 대상이 사라져도 이미 실행한 단계의 효과를 되돌리지는 않는다.

개발 버전의 [AI 콘솔](AI_ASSISTED_WORKFLOWS.md#reading-provider-output)은 답변과 다시 표시한 증거의 각 줄 앞에 `| `를 붙인다. 계획과 오류에 들어 있는 줄바꿈, 터미널 제어 문자와 양방향 서식 문자는 이스케이프해 표시한다. 표시용 변환은 승인 대상 바이트와 증거 원문을 바꾸지 않는다. 공급자 목록은 JSON을 해석한 뒤 자동 완성에 넣을 모델 ID를 검사한다. [루프백 시험](VALIDATION.md#ai-console-display-on-2026-12-22)은 합성 응답으로 이 경계를 확인한다.

개발 버전은 [로컬 콘솔의 증거 전송 명령](VALIDATION.md#private-ai-share-commands-on-2026-12-23)을 명령 이력, 진행 표시, AI 대화록과 콘솔 출력 로그에서 제외한다. 입력 중에는 명령이 확정되지 않으므로 모든 명령의 편집 화면을 출력 로그에서 제외한다. `ai share`의 잘못된 인자와 실패한 전송에도 같은 기준을 적용한다. 미리보기의 패키지 경로에는 따옴표를 허용한다. 전송 확인은 따옴표 없는 한 줄이어야 하며 원문을 해석한 인자가 실행할 인자와 일치해야 한다. 비공개 패키지의 전송 의도와 결과는 별도로 기록한다. 터미널 화면과 출력 리디렉션은 운영자가 보호해야 한다.

개발 버전은 [증거 전송 승인](VALIDATION.md#ai-disclosure-approval-lifetime-on-2026-12-23)을 미리보기를 만든 공급자 세션과 그때의 설정에 연결한다. 공급자, 통신 정책, 모델, 기본 주소, 추론 설정이나 불러온 API 키가 바뀌면 원래 값으로 돌아가도 검토 ID를 다시 사용할 수 없다. 설정을 통째로 다시 읽을 때도 새 검토가 필요하다. 전송 의도를 기록하기 전에 승인이 만료되면 의도를 만들지 않는다. 의도를 기록한 뒤 전송 직전에 만료를 확인하면 승인을 소모하고 `not_dispatched`를 기록한다. 결과 기록 자체가 실패하면 기존처럼 미확정으로 남는다.

개발 버전은 `ai share preview`에서 전송 주소, 모델명, 추론 설정에 [표시를 바꾸는 제어 문자](VALIDATION.md#ai-disclosure-destination-fields-on-2026-12-23)가 있으면 검토 ID를 발급하지 않는다. 일반 공급자 요청과 모델 목록 조회도 URL에 같은 제어 문자가 있으면 거부한다. 콘솔에서 설정을 확인할 때는 모델명과 추론 설정에 섞인 문자를 이스케이프하고 잘못된 주소는 표시하지 않는다. 검토 대상 값을 임의로 고쳐 전송하지 않는다.

저장된 타임라인을 읽는 경우 [검토 시점의 기록 범위](VALIDATION.md#reviewed-timeline-windows-on-2026-12-22)와 조회 예산을 승인에 연결한다. 검토 화면에 행 수, 처음과 끝 이벤트 번호, 누락 건수와 최대 검사 행 수를 표시한다. 이후에 추가된 행은 제외한다. 저장소를 비우거나 오래된 행을 제거하면 기존 범위의 식별자를 폐기한다. 각 조회는 저장소 잠금 안에서 식별자를 다시 확인한다. 같은 연결 안에서 변하는 장치 상태는 실행 시점에 확인한다.

[장치 연결 검토](VALIDATION.md#reviewed-device-sessions-on-2026-12-22)는 닫힌 상태를 포함해 로컬 연결마다 식별자를 보관한다. 장치를 닫거나 다시 열면 재연결 성공 여부와 관계없이 식별자를 폐기한다. 콘솔은 연결 번호와 선택한 프로세스·캐시된 커널 프로세스의 PID를 표시한다. 파일 읽기 승인과 실행 승인에서 PID, 플래그, 프로세스 객체와 주소 변환 기준을 비교한다. 도구를 실행하는 동안에는 연결을 교체할 수 없다. 운영체제의 PID 재사용과 실행 중 새로 찾은 대상의 세대 확인은 별도로 필요하다.

typed tool에는 실제 source·target·scope ID와 제한된 parameter만 전달한다. 과거 보고서의 명령 문자열도 실행 허가가 아니다. raw shell·DbgEng command·외부 프로그램 실행은 별도 승인 모드에서만 허용한다. AI가 만든 script는 제한된 offline worker에서 먼저 검증하고, 실행 결과와 script hash를 보존한다.

개별 `ti.query`는 [TI 보관함의 범위와 조회 횟수](VALIDATION.md#reviewed-ti-ring-on-2026-12-22)를 별도로 승인받는다. 검토 화면에서 행 수, 처음과 끝 도착 순번, 최대 검사 행 수를 확인한다. 타임라인과 TI 보관함의 범위는 각자 잠금을 잡은 시점에 정한다. 최근 기록, PID·작업명 필터, 문자열 검색, 통계는 검토 후 추가된 행을 제외한다. 실행 직전에 두 저장소의 범위를 확인하고, 각 TI 조회는 보관함 잠금 안에서 범위를 다시 확인한다. 비우기나 용량 초과로 범위가 만료되면 해당 조회와 후속 단계를 중단한다.

[스냅샷을 쓰는 계획](VALIDATION.md#reviewed-snapshot-inputs-on-2026-12-22)은 세션 기준 스냅샷의 교체를 감지한다. 계획 안에서 먼저 캡처한다면 그 캡처가 성공해야 후속 단계가 새 기준을 읽을 수 있다. 파일을 지정한 경우 최초 검토 ID로는 표시된 로컬 파일의 읽기와 파싱만 승인한다. 파일 전체의 크기 합은 64 MiB 이내로 제한한다. 모든 파일을 확인하면 바이트 수와 SHA-256을 표시하고 별도 실행 ID를 발급한다. 실행 단계는 검토한 문서만 사용하며 경로를 다시 열지 않는다. 거부하거나 실패한 단계의 ID는 재사용할 수 없다.

[덤프를 쓰는 계획](VALIDATION.md#reviewed-dump-inputs-on-2026-12-22)도 읽기와 실행을 따로 승인한다. 읽기 단계에서 고정 로컬 드라이브의 파일 식별자, 크기와 SHA-256을 기록하고 파일을 닫는다. 실행 승인 후 모든 덤프를 다시 확인한다. 하나라도 바뀌면 첫 도구를 실행하기 전에 계획을 폐기한다. 각 검사 단계에서 덤프 전체에 30초를 배정하며 진행 중인 동기 읽기가 끝나면 시간을 다시 확인한다. 분석기는 확인한 핸들에서 읽은 블록을 검증한다. 형식 오류나 블록 검증 실패가 발생하면 후속 단계를 실행하지 않는다. 덤프의 해시는 심벌이나 실시간 대상의 동일성을 보장하지 않는다.

[심벌 검토](VALIDATION.md#reviewed-symbol-metadata-on-2026-12-22)는 승인 대기 중인 로컬 계획 전체에 적용한다. 모듈 목록, 메모리에 보관한 색인과 형식 정보를 고정하고 개수와 SHA-256을 표시한다. 검토용 심벌 엔진은 누락된 자료를 얻으려고 모듈을 다시 열거하거나 이미지·PDB 파일과 공급자를 조회하지 않는다. 이후 캐시에 들어온 자료는 새 계획에서만 사용할 수 있다. 심벌 경로 재설정, 모듈 목록 갱신과 엔진 재초기화는 대기 중인 승인을 무효화한다. 파일 읽기와 실행을 따로 승인할 때도 같은 심벌 자료를 사용한다. 운영체제에서 모듈이 교체돼도 디버거가 아직 목록을 갱신하지 않았다면 이 검사만으로는 감지할 수 없다.

### 19.3. “private”와 실제 오프라인을 분리

개발 버전은 원격 콘솔 접속 권한과 분석 호스트의 AI 사용 권한을 구분한다. 원격 접속자는 [공급자 이름·정책 조회와 정적 안내](REMOTE_SETUP.ko.md#b에서-ai-상태-조회)만 사용할 수 있다. 수신기는 다른 AI 명령을 대기열에 넣기 전에 거부한다. 엔진도 실행 출처와 인자를 다시 확인한다. 공급자 호출, 외부 CLI 시작, 설정 변경, 비공개 증거와 승인 처리는 로컬 운영자에게만 허용한다. [원격 AI 조회 시험](VALIDATION.md#remote-ai-queries-on-2026-12-22)

현재 `private` preset은 외부 CLI를 사용하며 `local-only`가 그 자식 프로세스의 네트워크를 차단하는 계약은 아니다. 이 상태를 문서에 명시한 점은 유지해야 한다. [R20]

개발 버전의 `ai config policy offline`은 AI 공급자 HTTP 요청, 모델 목록 갱신, 외부 Codex CLI 실행을 차단한다. 이전 버전에서 `offline`을 선택하고 저장한 설정에는 `local-only`가 기록돼 있으므로 명시적으로 바꿔야 한다. [AI 정책 설정](AI_ASSISTED_WORKFLOWS.md#configure-a-provider)

`KnLiveDbg.exe --offline ai infer`는 운영자가 승인한 GGUF와 워커의 SHA-256을 확인한 뒤 CPU에서 텍스트를 생성한다. 워커는 네트워크 권한이 없는 AppContainer와 프로세스 하나만 허용하는 Job에서 실행된다. 모델은 읽기 전용 핸들로, 질문은 표준 입력 파이프로 전달한다. 응답은 JSON으로 반환하며 질문과 응답을 조사 기록에 자동 저장하지 않는다. [로컬 모델 실행](AI_ASSISTED_WORKFLOWS.md#run-a-local-model) [Windows 검증 범위](VALIDATION.md#isolated-local-model-inference)

이미지 비교와 IRP 관측의 비공개 요약 패키지는 `--offline ai preview`에서 모델에 전달될 지시문과 수치를 검토할 수 있다. `--offline ai explain`은 검토 해시가 모델·워커·매니페스트·요약·프롬프트와 모두 일치할 때만 실행한다. 결과에는 검증한 요약과 모델의 설명이 구분되어 있으며 모델의 자유 서술은 미검증으로 표시된다. 대화형 콘솔과 오프라인 명령의 `ai propose`는 검토한 가설 하나에 한해 로컬 모델의 선택을 검증한다. 다른 증거 유형과의 연동은 남아 있다. [보존 증거의 로컬 분석](AI_ASSISTED_WORKFLOWS.md#explain-a-reviewed-image-or-irp-package-locally)

개발 버전은 외부 CLI 실행 때마다 운영자가 설정한 고정 로컬 볼륨의 절대 경로와 SHA-256을 확인한다. 현재 폴더나 `PATH`에서 실행 파일을 검색하지 않는다. 상위 폴더와 실행 파일을 열어 둔 채 일시 정지 상태로 만든 자식의 이미지 경로, 해당 경로의 파일 식별자와 실행 파일 해시를 다시 확인한다. 검사에 실패하면 자식의 주 스레드를 시작하거나 요청을 보내지 않는다. [실행 파일 승인 시험](VALIDATION.md#external-cli-executable-on-2026-12-23)

개발 버전의 외부 CLI에는 `KNLIVEDBG_CODEX_CLI_WORKDIR`로 기존 로컬 작업 폴더를 지정해야 한다. 디버거의 조사 폴더를 기본값으로 사용하지 않는다. 실행 파일 확인을 마치고 처음 폴더를 열 때 볼륨과 폴더 식별자를 기록한다. 같은 경로로 설정을 다시 읽어도 이 기록을 유지한다. 주 스레드를 시작하기 전에 식별자가 달라지면 요청을 보내지 않는다. 폴더 내용과 다른 경로의 접근 권한은 별도로 관리해야 한다. [작업 폴더 검증](VALIDATION.md#external-cli-working-directory-on-2026-12-23)

개발 버전은 `local-only`와 `allow-remote` 모두에서 외부 CLI 하나만 승인 대상으로 본다. Windows의 자식 프로세스 생성 금지 정책과 작업 개체의 활성 프로세스 한도 1개를 함께 적용한다. 주 스레드를 시작하기 전에 두 제한을 확인하지 못하면 요청을 보내지 않는다. 이 검사는 CLI 자체의 통신이나 다른 서비스에 위임한 작업을 격리하지 않는다. [하위 프로세스 검증](VALIDATION.md#external-cli-child-processes-on-2026-12-23)

외부 CLI를 허용한 세션에서는 운영자 요청을 자식의 표준 입력으로 전달한다. KnLiveDbg가 생성하는 자식 명령줄과 임시 파일에는 프롬프트를 기록하지 않는다. 외부 CLI 자체의 로그 및 보존은 해당 프로그램의 설정에 따른다. [외부 AI 입력 검증](VALIDATION.md#external-cli-operator-input)

개발 버전은 외부 CLI의 유니코드 환경 블록을 만들 때 [Windows 실행·프로필·임시 경로 변수 19개](AI_ASSISTED_WORKFLOWS.md#configure-a-provider)만 허용한다. 디버거 환경의 공급자 키와 토큰은 전달하지 않는다. 프록시나 접속 주소가 조용히 바뀌는 일을 막기 위해 지정한 경로 설정 6개 중 하나라도 값이 있으면 실행을 거부한다. 자식은 사용자 권한으로 다른 파일과 프로필을 읽고 자체 설정에 따라 통신할 수 있다. [외부 CLI 환경 검증](VALIDATION.md#external-cli-environment-on-2026-12-23)

개발 버전의 `allow-remote`에서도 공급자 요청과 모델 목록 갱신은 HTTPS를 요구한다. 같은 PC에서 `127.0.0.1` 또는 `[::1]`를 명시한 HTTP 주소에만 프록시 없이 연결한다. Codex 구독은 요청 목적지를 먼저 확인하고 토큰이 필요하면 별도의 HTTPS 주소에서 갱신한다. 증거 전송 승인 화면에는 응답을 요청할 주소와 토큰 갱신 경로를 함께 표시한다. [AI 공급자 설정](AI_ASSISTED_WORKFLOWS.md#configure-a-provider)

실제 `offline_inference` 모드는 로컬 모델 provider, 네트워크 egress 차단, child 제한, 승인된 모델·runtime artifact, 민감 데이터 보존 정책을 포함해야 한다. 클라우드 분석은 artifact 자체가 아니라 필요한 최소 facts·redacted byte summary만 내보내는 별도 승인 경로로 둔다. 모델 제품명이나 구독 종류를 보안 속성으로 사용하지 않는다.

### 19.4. 네 가지 운영 모드

아래는 **추가할 권한 모델**이다. 기본 write-off만으로 완료된 것으로 보지 않는다.

| 모드 | 허용 범위 | 기본 금지 |
|---|---|---|
| `offline` | 저장된 evidence/dump/recipe의 read·query·replay | driver load, live target 접근, 자동 네트워크 |
| `observe` | 승인된 live state read, 허용한 residency 영향의 명시 | event subscription 변경, target mutation, raw hook |
| `collect` | 승인된 callback/ETW 수집·capture와 quota | arbitrary write, 외부 callback 교체, 보호 정책 우회 |
| `lab` | 소유·허가된 실험 target의 명시적 변경 | 무승인 범위 확대, 일반 sensor에서 실험 권한 상속 |

개발 버전의 `--mode offline`, `--mode observe`, `--mode collect`, `--mode lab`은 거부된 명령의 인자에 어떤 파일이 있는지 추측하지 않는다. 거부 사유와 구문 오류는 로컬 콘솔이나 파이프로만 전달한다. 정상 보고서를 파일로 보낼 때는 고정 로컬 볼륨의 기본 데이터 스트림인지, 입력 파일과 실제로 다른 파일인지 확인한다. 별도 실행하는 `--offline ai`는 비어 있는 단일 링크 파일만 허용하며 추론 후 출력 직전에 다시 검사한다. 셸이 실행 전에 덮어쓴 내용의 복구와 다른 프로세스의 재전송 차단은 이 검사 범위에 포함되지 않는다. [제한 모드 사용법](COMMAND_REFERENCE.md#restricted-one-shot-launches) [출력 검증](VALIDATION.md#restricted-launch-and-inference-output)

개발 버전의 [제한된 오프라인 덤프 진단](COMMAND_REFERENCE.md#diagnose-a-kernel-dump-in-restricted-offline-mode)은 표준 입력으로 상속한 고정 로컬 볼륨의 일반 파일 한 개와 전체 파일 해시를 받는다. 입력 파일 경로는 인자로 받지 않는다. 중지 정보와 첫 프레임 대조, 기본 진단, 오류 명령·예외 스택·WHEA 레코드·드라이버 이름 분석을 지원한다. [파일 판독 절차](ARCHITECTURE.md#inherited-kernel-dump-input)는 부모의 파일 위치를 보존하고 원본과 출력이 같은 파일이면 쓰기를 거부한다. [검증 범위](VALIDATION.md#restricted-kernel-dump-input-on-2026-12-23)

개발 버전의 [오프라인 이벤트 대조](COMMAND_REFERENCE.md#compare-inherited-events-with-a-kernel-dump)는 WHEA XML 또는 EVTX 한 개와 재부팅 EVTX 한 개를 추가로 받는다. 부모가 넘긴 핸들마다 전체 파일 해시와 실제 파일 식별 정보를 확인한다. 하나의 EVTX에서 WHEA 또는 저장장치 경고와 재부팅 기록을 대조할 때는 같은 파일을 한 번만 지정한다. [판독과 출력 조건](ARCHITECTURE.md#inherited-event-files) 및 [검증 범위](VALIDATION.md#inherited-event-files-on-2026-12-23)를 참조한다.

개발 버전의 `--mode collect`는 부모가 상속한 이벤트·세마포어의 상태 표본 수집만 허용한다. 호출자는 `--allow-capture`와 `--max-observations`로 수집 및 관측 시도 횟수를 승인한다. 수집기는 모든 선택 핸들의 종류와 조회 전용 권한을 먼저 확인한다. 선택 슬롯 수와 표본 수의 곱이 예산을 넘으면 요청 전체를 거부한다. 커널 콜백·ETW 수집 권한은 별도 과제로 남아 있다. [상속 예제와 제한](COMMAND_REFERENCE.md#collect-approved-event-and-semaphore-samples)

개발 버전의 `--mode lab`은 부모가 소유하고 명시적으로 넘긴 이름 없는 이벤트·세마포어에 대해 한 번의 유한 대기를 허용한다. 조회와 동기화 권한이 정확히 일치해야 한다. 호출자가 수집과 신호 소비에 동의하고 선택 가능한 슬롯 수의 상한을 정한다. 수집기가 관측한 상태와 예상 영향을 부모가 검토한 뒤 이번 제안의 확인값으로 승인해야 한다. 이 절차는 신뢰하는 부모 프로세스를 전제로 하며 별도 운영자 인증과 커널 권한 분리는 남아 있다. [실험용 대기 실행 예제](COMMAND_REFERENCE.md#approve-one-lab-wait)

장기적으로 배포용 sensor build는 불필요한 write·protection 변경·raw interposition 진입점을 포함하지 않는 구성을 제공하는 편이 좋다. 일반 분석 기능과 lab primitive를 같은 접근 권한으로 노출하지 않는다.

관리자 권한이 이미 target 전체를 제어하는 위협 모델에서 단순 사용자 모드 allow flag는 공격자와의 강한 경계가 아니다. 보호하려는 권한 경계를 실제 배포 구조에 맞게 명시한다. remote credential, controller process, driver session, evidence store 권한은 별도로 보호한다.

### 19.5. 수집기 자신의 변화를 증거에 남긴다

분석기가 event logging을 켜고 callback을 등록하고 process handle을 연 사실도 observer action이다. `observer_action` event에 동작 시각, 대상, 요청·결과, 가능한 부작용을 남겨 타깃의 이상과 구분한다. 의심스러운 callback을 먼저 제거하거나 target을 수정한 뒤 원본을 조사하는 자동 순서는 금지한다.

제한 수집 기록 `kn.wait_objects.v2`에는 사전 확인 시각, 핸들 복제·비교·정리 결과, 표본별 오류, 총 관측 시도 수를 남긴다. 핸들 보유는 객체의 수명을 연장할 수 있다. Windows는 수집기 자체 핸들 테이블을 스냅샷으로 만들고 수집기는 선택한 행만 저장한다. 실패한 표본도 예산에 포함한다. 재생 시 누락이 있으면 연속된 앞부분의 시도 수만 보고하고 전체 횟수는 미확정으로 둔다. [검증 범위](VALIDATION.md#restricted-event-and-semaphore-collection)

실험 기록 `kn.wait_objects.v3`는 제안·승인 결정·대기 의도·반환·사후 상태를 구분한다. 승인 결정과 대기 의도가 전송돼야 호출할 수 있다. 대기 의도 이후 연결이 끊기면 신호가 이미 소비됐을 수 있다. 재생기는 반환을 미확정으로 두고 동일 기록의 완전한 사본으로만 누락을 보완한다. 대기를 재실행하지 않는다. [승인 및 연결 중단 검증](VALIDATION.md#confirmed-lab-waits)

raw `!kmon iotrace`는 publication-before-entry와 unload 안전 계약이 해결되기 전까지 lab-only/experimental을 유지하거나 배포 sensor에서 제외한다. active-call 카운터가 0이라는 것과 이미 읽힌 함수 포인터로 아직 진입하지 않은 호출이 없다는 것은 다르다. 현재의 협력형 fixture 수명 검증을 외부 driver로 일반화하지 않는다. [R03] [R05] [R06]

### 19.6. 암호화된 원격 전송과 작업 결과

설계 기준 커밋 `16c34da`의 MCP는 한 세션의 공유 암호를 사용했다. 작업 메타데이터를 메모리에 최대 256개 보관했고, 재시작하면 기록이 사라졌다. 이 버전의 전송은 평문 HTTP였고 작업 원문을 보존하지 않았다. [R19]

2026-12-07(KST)에는 Windows Server 2025의 루프백에서 보관 증거 조회용 MCP 리스너에 TLS 1.3으로 연결했다. 한 클라이언트가 조회를 마친 뒤 리스너를 재시작하고 같은 자격으로 새 세션을 열자 완료 영수증을 복구했다. 다른 클라이언트는 재시작 전후 모두 같은 작업 ID에 대해 `not_retained`를 받았다. 다른 호스트에서의 접속과 복구는 별도 검증이 필요하다. [네이티브 HTTPS와 영수증 복구](VALIDATION.md#native-https-and-mcp-receipt-recovery)

제안은 local named pipe/stdio와 인증된 TLS remote를 분리하고, 원격 principal별로 target session·operation·evidence 접근 범위를 지정하는 것이다. explicit LAN 사용성을 유지하더라도 평문으로 자동 downgrade하지 않는다. 역할은 조사 read, collect, export, lab mutation으로 나눈다.

영속 operation journal에는 요청 hash, principal, target generation, 승인 범위, admitted/dispatched/engine-returned/effect-verified 시각을 남긴다. 재연결 시 같은 operation의 상태를 조회할 수 있어야 한다. `unknown_outcome`은 자동 재실행의 근거가 아니다. 안전한 재시도는 명령별 idempotency contract가 있을 때만 허용하고, kernel mutation에 대한 보편적인 exactly-once 또는 rollback을 약속하지 않는다.

첫 응답 유실에 대비해 저널을 쓰는 MCP 조회 세션에서는 증거와 작업 기록 권한이 모두 있을 때만 `timeline.query`의 작업 ID를 미리 발급한다. 같은 주체의 미사용 ID 하나만 유지하고 접수를 시작하면 폐기한다. 예약 자체는 영속 기록과 조회 비용을 만들지 않는다. [예약과 조회 절차](MCP_SERVER_DESIGN.ko.md#조회-전에-작업-id-예약하기)

2026-12-12(KST) 현재 개발판에서 [로컬 lab 대기](COMMAND_REFERENCE.md#recover-a-local-lab-wait-operation)는 부모가 새로 만든 이름 없는 이벤트와 세마포어에 한해 이 절차를 구현했다. 준비 단계에서 Windows 사용자와 저장소, 실행 파일, 객체별 초기 상태, 대기 조건과 사후 확인 범위를 요청 해시에 묶는다. 별도 승인을 받은 프로세스 하나만 같은 작업 ID를 선점한다. 부모와 자식의 PID·생성 시각, 승인 전 제안 원문, 실행 결과 원문과 부모의 독립 확인 결과를 순서대로 보존한다. 사후 확인 과정에서 남은 신호나 허가 수를 소모할 수 있다.

같은 사용자로 다시 접속해 작업 ID를 조회하면 마지막으로 확인된 단계를 복구한다. 승인 전달 전의 `dispatched`만 남았다면 `unknown_outcome`으로 두고 자동 재실행하지 않는다. 대기 반환이 기록돼도 부모의 확인이 빠졌다면 `effect_unverified`로 남는다. 이 검증은 원격 사용자 간 격리, 커널 변경 작업이나 저장소 롤백까지 보장하지 않는다. [복구 시험과 한계](VALIDATION.md#local-lab-wait-recovery)

### 19.7. MCP 프로토콜 업데이트

현재 `main`의 [쓰기 결과 스키마](MCP_SERVER_DESIGN.ko.md#쓰기-결과의-출력-스키마)는 추가 권한이 있는 세션의 도구 12개에 적용한다. 엔진이 정상 반환해도 실제 변경은 `effect_unverified`로 남긴다. `error`와 `unknown_outcome`을 구분하고 자동 재시도를 허용하지 않는다. 롤백 여부도 거짓으로 표시한다. [T28 합성 결과 시험](VALIDATION.md#mcp-write-result-schemas-on-2026-12-22)은 메모리에서만 쓰기 결과를 직렬화했다. 쓰기별 승인과 사후 확인은 별도 과제다.

현재 `main`의 [디버거 출력 스키마](MCP_SERVER_DESIGN.ko.md#디버거-도구의-출력-스키마)는 쓰기 잠금 목록의 도구 68개를 설명한다. 검사 보고서에는 버전과 주요 필드 형식을 명시한다. 텍스트와 JSONL은 원문 위치와 상태를 제공한다. [T28 디버거 시험](VALIDATION.md#mcp-debugger-output-schemas-on-2026-12-22)에서 합성 보고서와 루프백 응답을 검증했다.

[목록 페이지 처리](MCP_SERVER_DESIGN.ko.md#목록-페이지-처리)는 현재 `main`에서 요청할 때만 적용한다. 권한별로 목록을 먼저 걸러 내고 같은 세션과 메서드, 유효 권한, 도구 폼 설정이 유지되는지 확인한다. 요청별 방식은 세션 커서를 받지 않는다. [T28 페이지 시험](VALIDATION.md#mcp-catalog-pagination-on-2026-12-22)에서 기존 전체 목록과 페이지를 합친 결과를 대조하고 권한 축소, 재시작, 조회 예약 유지를 검증했다.

[관찰 도구의 출력 스키마](MCP_SERVER_DESIGN.ko.md#관찰-도구의-출력-스키마)는 공유 세션에서 도구 5개에 적용한다. 소스·대상별 세션에서는 권한이 있는 도구의 반환 필드만 명시한다. 호출자는 `structuredContent`의 형식과 `isError`를 따로 확인한다. [T28 스키마 시험](VALIDATION.md#mcp-observe-output-schemas-on-2026-12-22)에서 권한별 응답과 거부, 시간 초과, 복구 영수증을 검증했다.

[HTTPS stdio 세션 조회](MCP_SERVER_DESIGN.ko.md#https-stdio-세션-조회)는 `2025-06-18`의 `timeline.query` 진행 알림과 취소를 지원한다. 브리지는 로컬 요청 ID와 진행 토큰을 서버용 값으로 바꾸고 취소할 때 원래 세션과 인증 정보를 사용한다. [T28 브리지 시험](VALIDATION.md#mcp-session-bridge-on-2026-12-22)에서 취소 순서와 인증 만료, 원장 재개방을 확인했다. 호스트 간 복구는 별도 검증이 필요하다.

기본 프로토콜은 `2025-06-18`이다. 공식 `2026-07-28` 사양은 stateless core, MRTR, header routing, authorization 변경과 Tasks extension을 제시한다. 버전별 호환 adapter와 엄격한 negotiation을 설계하고, 오래된 클라이언트를 조용히 다른 의미로 처리하지 않는다. [R19] [E06]

현재 `main`의 [세션 프로토콜 협상](MCP_SERVER_DESIGN.ko.md#세션-프로토콜-협상)은 `2025-06-18`로 한정한다. 유효한 날짜를 제안하면 서버가 지원하는 버전을 응답한다. 기존 빈 초기화 호출도 이 응답을 받는다. 지원하지 않는 버전 헤더, 중복 헤더, 요청별 버전·클라이언트 정보와 라우팅 헤더는 세션이나 작업 상태를 변경하기 전에 거부한다. HTTPS 브리지는 응답 버전과 세션 ID를 확인한 뒤 후속 요청에 두 헤더를 보낸다. [시험 범위](VALIDATION.md#mcp-session-negotiation-on-2026-12-21)는 요청별 프로토콜과 Tasks의 구현을 포함하지 않는다.

관찰 세션의 [진행 알림과 취소](MCP_SERVER_DESIGN.ko.md#세션-조회-진행-알림)는 같은 세션과 유효 권한, 요청 ID로 해당 조회를 식별한다. 공유 세션에서 `timeline.status`, `timeline.query`, `graph.query`와 `ti.subscribe`의 상태 조회를 지원한다. 소스·대상별 세션에서는 증거 권한으로 `timeline.query`만 요청할 수 있다. `2025-06-18`에서는 연결 유실만으로 취소하지 않는다. [T28 세션 시험](VALIDATION.md#mcp-session-scans-on-2026-12-22)에서 명시적 취소와 검사 비용, 응답 기한, 세션 교체와 저장 실패 후 복구를 검증했다.

공유 관찰 세션에서 `ti.subscribe`의 `action`은 생략하거나 `status`로 지정한다. 진행 알림을 요청하면 엔진은 구독 상태를 읽으려는 시도 전후와 응답을 구성한 직후에 중단 신호를 확인한다. [TI 상태 시험](VALIDATION.md#mcp-ti-status-progress-on-2026-12-22)은 구독 설정을 바꾸지 않고 취소 시점별 영수증과 응답 비용을 확인한다.

상태·추적·이벤트 보관함 중 하나라도 잠겨 있으면 읽던 통계를 버리고 모든 잠금을 해제한다. 이때 Windows에 손실 통계 갱신을 요청하지 않는다. 재시도는 처음 접수한 작업 안에서 수행하며 취소가 확인되면 종료한다. 이미 호출한 Windows API는 반환을 기다린다. [T28 잠금 경합 시험](VALIDATION.md#mcp-ti-lock-contention-on-2026-12-22)은 잠금을 해제하기 전의 취소, 해제 뒤의 새 통계, 응답 기한 뒤 반환과 영수증 복구를 구분한다.

쓰기를 잠근 디버거의 `2025-06-18` 세션에서도 보관된 이벤트를 읽는 `timeline.status`, `timeline.query`와 `graph.query`에 진행 알림을 요청할 수 있다. 대기 중인 요청은 큐에서 제거한다. 실행을 승인한 뒤에는 엔진이 중단 신호를 확인하고 돌아와야 `cancelled_after_dispatch`를 기록한다. 디버거는 기존 조회 한도를 적용하고 영수증을 메모리에만 보관한다. [T28 디버거 세션 시험](VALIDATION.md#mcp-debugger-session-scans-on-2026-12-22)은 동시 요청의 분리, 세션 교체와 응답 기한 뒤의 완료를 확인한다.

현재 `main`의 [요청별 stdio 어댑터](MCP_SERVER_DESIGN.ko.md#요청별-stdio-어댑터)는 권한별 HTTPS 조회에 한해 클라이언트가 `2026-07-28`을 명시적으로 선택할 수 있다. 매 요청의 버전과 기능을 확인하고 Tasks 선언이 있는 요청과 진행 토큰을 넣은 동기 타임라인 조회는 요청별 HTTPS로, 나머지 서버 요청은 `2025-06-18` 세션으로 전달한다. 클라이언트 메타데이터로 권한이나 대상을 지정할 수 없다. [T28 시험](VALIDATION.md#mcp-stdio-adapter-on-2026-12-21)에서 RPC 완료 후에도 결과 미확정 영수증을 보존하고, 뒤늦은 엔진 반환을 같은 ID로 조회했다.

권한별 리스너의 [요청별 HTTP 처리](MCP_SERVER_DESIGN.ko.md#요청별-http)는 브리지 없이 `2026-07-28`을 지원한다. POST마다 인증하고 버전·메서드·도구 이름·리소스 URI·작업 ID를 본문과 대조한다. 두 방식은 주체별 대상 핸들, 예산, 예약 한 건과 작업 원장을 공유한다. [T28 루프백 시험](VALIDATION.md#mcp-per-request-http-on-2026-12-21)은 잘못된 헤더를 거부한 뒤 기존 ID의 접수, 대상 만료, 동일 작업의 재시작 후 복구를 확인한다.

[MRTR 건수 입력 폼](MCP_SERVER_DESIGN.ko.md#타임라인-조회-건수-선택)은 두 `2026-07-28` 방식에서 `timeline.query` 접수 전에 사용자가 1~64건을 선택할 수 있게 한다. 질문과 거절·취소는 예약과 예산을 소모하지 않는다. 입력 결과는 권한을 부여하지 않으며 매번 기존 접수 검사를 거친다. [T28 입력 시험](VALIDATION.md#mcp-timeline-forms-on-2026-12-21)은 같은 예약 ID의 중복 접수 거부와 재시작 후 영수증 복구를 포함한다.

[타임라인 조회 작업](MCP_SERVER_DESIGN.ko.md#타임라인-조회-작업)은 두 읽기 권한과 비공개 원장이 있을 때 Tasks를 선언한 요청에 한해 지원한다. 폼 입력과 원장 접수가 끝나면 같은 ID로 작업을 조회할 수 있다. 실행 승인 전 취소는 원장에 기록하고, 승인 뒤에는 엔진 결과를 기다린다. [T28 작업 시험](VALIDATION.md#mcp-timeline-tasks-on-2026-12-21)에서 재시작 뒤 영수증만 복구되는지 확인한다.

[작업 상태 구독](MCP_SERVER_DESIGN.ko.md#작업-상태-구독)은 `subscriptions/listen` 응답에서 승인한 작업의 상태와 결과를 전달한다. 서버는 SSE 전송 전에 대상 핸들, 작업 기한과 인증 만료를 확인한다. stdio에서는 구독 요청 ID로 알림을 구분한다. 구독을 해제해도 이미 접수한 조회는 계속된다. [T28 구독 시험](VALIDATION.md#mcp-task-subscriptions-on-2026-12-21)에는 동시 구독, 연결 종료와 결과 전달 차단이 포함된다.

[동기 조회 진행 알림](MCP_SERVER_DESIGN.ko.md#조회-진행-알림)은 요청별 HTTP와 stdio에서 타임라인 조회가 접수되거나 실행 승인됐을 때 원래 요청으로 전달한다. 서버가 연결 종료를 확인하면 대기 중인 조회는 취소하고 이미 승인한 조회에는 중단을 요청한다. [T28 진행 시험](VALIDATION.md#mcp-query-progress-on-2026-12-21)은 전송 중단과 시간 초과 후 원장을 다시 열어 확인한다.

요청별 `2026-07-28` 방식의 [실행 승인 후 조회 중단](MCP_SERVER_DESIGN.ko.md#실행-승인-후-조회-중단)은 보관된 타임라인을 읽는 해당 요청에만 적용한다. 엔진이 중단 요청을 확인한 뒤 원장에 결과를 저장하면 실제 검사 건수와 응답 본문 0바이트를 기록한 영수증으로 취소를 확인할 수 있다. 마지막 확인을 지난 조회는 완료될 수 있다. [T28 중단 시험](VALIDATION.md#mcp-query-interruption-on-2026-12-21)은 취소 시점, 저장 실패와 재시작을 다룬다. 실제 대상을 다루는 디버거 명령의 중단과 호스트 간 검증은 남아 있다.

권한별 HTTPS 조회에서 [OAuth 보호 리소스](MCP_SERVER_DESIGN.ko.md#oauth-보호-리소스)를 선택할 수 있다. 리스너가 발급자와 검증용 공개키 또는 키 목록 주소를 고정하고 요청마다 서명, 대상 주소, 유효 시간과 등록된 주체를 확인한다. 토큰을 갱신해도 같은 주체의 예산과 영수증 소유권이 이어진다. [T28 로컬 시험](VALIDATION.md#mcp-oauth-resource-on-2026-12-21)은 합성 토큰과 제품의 요청 처리기를 사용했다.

[서명 검증용 공개키 자동 교체](MCP_SERVER_DESIGN.ko.md#서명-검증용-공개키-자동-교체)는 `--oauth-jwks`로 선택한다. 발급자의 HTTPS 공개키 목록을 주기적으로 가져와 모든 키를 확인한 뒤 교체한다. 삭제되거나 바뀐 키로 인증한 스트림에는 추가 데이터를 보내지 않는다. 갱신에 실패하면 이후 검증된 목록을 받을 때까지 접근을 거부한다. [T28 교체 시험](VALIDATION.md#mcp-signing-key-rotation-on-2026-12-21)은 키의 공존과 삭제, 같은 ID의 키 변경, 갱신 도중 종료를 다룬다. 실제 제품 리스너에서 발급자와 연동한 호스트 간 시험은 남았다.

[대화형 OAuth 클라이언트](MCP_SERVER_DESIGN.ko.md#대화형-oauth-클라이언트)는 사전 등록한 공개 클라이언트 ID로 발급자를 확인하고 브라우저를 통해 로그인한다. 명시적으로 선택한 리소스 주소를 인가 요청과 토큰 교환에 모두 사용한다. 인증이 끝난 뒤에만 두 버전의 stdio 요청을 처리한다. [T28 클라이언트 시험](VALIDATION.md#mcp-oauth-client-on-2026-12-21)에서는 임시 HTTPS 발급자와 실제 루프백 콜백을 사용했다. 외부 발급자의 동의 화면, 제품 인증서와 호스트 간 복구는 남아 있다.

[요청 중 OAuth 만료](MCP_SERVER_DESIGN.ko.md#요청-중-oauth-만료)는 두 stdio 버전에 적용한다. 클라이언트는 발급자가 제시한 기한이 지나거나 HTTP 401을 받으면 해당 자격의 읽기 대기를 끝내고 응답을 쓰기 직전에 접근 권한을 다시 확인한다. HTTP 403은 해당 요청만 거부한다. [T28 만료 시험](VALIDATION.md#mcp-oauth-expiry-on-2026-12-21)은 구독과 동기 조회, 작업 상태 확인이 겹칠 때의 처리와 만료 후 재전송 차단을 다룬다. 제품 HTTPS 리스너가 열린 스트림에서 JWT 만료를 직접 감지하는 시험은 남았다.

[OAuth 토큰 갱신](MCP_SERVER_DESIGN.ko.md#oauth-토큰-갱신)은 Windows stdio 클라이언트에서 `--refresh`를 선택할 때만 허용한다. 로컬 만료 후 다음 보호 요청이 들어오면 같은 발급자와 클라이언트, 리소스, 권한 범위로 새 접근 토큰과 갱신 토큰을 받는다. 이전 스트림과 조회는 재개하지 않는다. HTTP 401이나 갱신 실패 후에는 재로그인이 필요하다. [T28 갱신 시험](VALIDATION.md#mcp-oauth-rotation-on-2026-12-21)은 연속 갱신과 세션 유지, 교체한 토큰의 재사용과 출력 차단을 다룬다.

[종료 시 OAuth 토큰 폐기](MCP_SERVER_DESIGN.ko.md#종료-시-oauth-토큰-폐기)는 두 stdio 버전에서 `--revoke-on-exit`으로 선택한다. 도구는 종료 시 로컬 접근을 차단하고 마지막으로 받은 갱신 토큰과 접근 토큰의 폐기를 발급자에게 각각 요청한다. 응답이 불확실하면 호출자에게 알린다. [T28 폐기 시험](VALIDATION.md#mcp-oauth-revocation-on-2026-12-21)은 임시 발급자의 토큰 기록과 제품의 로컬 서명 검증 결과를 별도로 확인한다. 외부 발급자와 제품 리스너 사이의 실제 접근 철회 시점은 미검증이다.

[OAuth 토큰 상태 조회](MCP_SERVER_DESIGN.ko.md#oauth-토큰-상태-조회)는 고정 키와 자동 교체 방식 모두에서 `--oauth-introspect`로 선택한다. HTTPS 리스너는 서명과 로컬 권한을 확인한 뒤 요청마다 지정한 발급자에게 현재 상태를 묻는다. 응답은 서명된 주체, 대상, 클라이언트, 토큰 ID, 만료와 권한 범위에 묶인다. 같은 요청과 스트림에서만 조회 시작 후 5초 미만까지 성공 결과를 사용한다. [T28 상태 조회 시험](VALIDATION.md#mcp-oauth-introspection-on-2026-12-21)에서 발급자가 폐기한 JWT의 거부와 상태 확인 실패 시 전송 중단을 확인했다. 이미 접수한 작업은 원래 ID로 확인한다.

프로토콜의 stateless화는 **디버깅 target이나 exclusive controller 상태의 제거를 뜻하지 않는다.** 명시적인 opaque target-session handle을 tool argument로 사용하고 principal·target generation·만료에 묶는다. Tasks와 operation 조회는 같은 ID로 연결하되, 프로토콜 task 완료와 실제 target 효과 검증은 다른 상태다.

<a id="s20"></a>
## 20. 최신 기술 동향과 채택 판단

### 20.1. 조사 기준

아래는 2026-11-06에 확인한 일차 자료 중 설계에 직접 영향을 주는 항목이다. 게시일·릴리즈일과 이번 확인일을 구분한다. 최신 공개 자료를 전부 조사했다는 주장이나, 자료의 기능을 직접 실행 검증했다는 주장은 하지 않는다.

| 자료·시점 | 이번 조사에서 확인한 사실 | KnLiveDbg에 대한 채택 판단 |
|---|---|---|
| Microsoft WinDbg MCP, **2026-10-06** | 자연어·MCP와 evidence-based Diagnostician, 안전 경계·감사 흐름 발표 | MCP 존재 자체보다 장기 live evidence와 은닉 조사·재검증이 차별점. KD는 typed adapter로 연계 [E01] |
| Microsoft ETW MCP, **2026-07-21** | headless read-only ETL 질의·비교·critical-path 초기 preview | ETL/TraceProcessor adapter로 성능·대기 분석 보강. preview를 안정 ABI로 가정하지 않음 [E02] |
| Microsoft WPA MCP, **2026-07-30** | WPA trace 분석의 AI-assisted 초기 preview | 자체 모든 진단 UI 재구현보다 원본 ETL·table identity 연계 우선 [E03] |
| Elastic WESP 원본 분석, **2026-10-26** | preview 바이너리의 Microsoft 제공 kernel/user 경계 분석; 미문서화 상태 설명 | 선택적 future provider로만 준비. 검증된 공개 지원 계약 없이 핵심 센서 의존 금지 [E04] |
| Microsoft Windows Driver Policy, **2026-04 업데이트 이후 정책** | in-scope host의 legacy cross-sign 신뢰·audit/enforcement 경계 설명 | 정확한 signing·CI policy 상태를 support matrix에 포함. 보안 기능 해제는 기본 해결책이 아님 [E05] |
| MCP 공식 사양, **2026-07-28** | stateless core·MRTR·authorization·extension 체계 | protocol adapter와 명시적 target handle, 기존 operation ledger의 안전한 확장 [E06] |
| YARA-X **v1.23.0**, **2026-11-05** | 공식 release와 Windows C API artifact 확인 | 고정 버전의 격리된 raw-evidence enrichment. 탐지 verdict를 대체하지 않음 [E07] |
| Volatility 3 **v2.28.2**, 2026년 9월 | 공식 release와 translation 검증 개선 기록 | dump/parser 교차검증·coverage 비교의 독립 구현으로 활용 [E08] |
| HyperDbg **v0.24**, **2026-09-22** | 공식 release 확인 | 선택적 hardware-assisted 실험과 비교 참고. VBS 공존·전체 host 지원은 별도 검증 [E09] |
| TLSCheck 2.0, **2026-04-22** | TLS metadata와 callback code 조사 연구 | 기존 TLS 수집을 lifecycle·code proof와 연결하는 방향의 근거 [E17] |
| ESET GentleKiller 분석, **2026-06-18** | 보안 제품 무력화 기능과 관련 artifact의 원본 분석 | driver 이름뿐 아니라 policy·service·callback·effect 관계를 분석 [E18] |

### 20.2. 오래됐지만 여전히 유효한 기반 자료

Intel libipt, AMD IBS 문서, Microsoft TTD·local KD·VSM·MmCopyMemory 문서, SafeBreach PoolParty, MemProcFS와 DRAKVUF의 원본 프로젝트는 backend의 실제 기능·제약을 이해하는 기준으로 사용했다. 이를 2026년 새로 등장한 기술이라고 표현하지 않는다. [E10] [E11] [E12] [E13] [E14] [E15] [E16] [E19] [E20]

### 20.3. 외부 도구를 이기는 방법을 잘못 정의하지 않는다

| 비교 축 | 참고 도구 | KnLiveDbg가 집중할 차별화 |
|---|---|---|
| 정지 상태 kernel/dump 원인 분석 | WinDbg | live 관측 이력과 보안·객체 사실을 정식 debugger 근거에 연결 |
| dump 기반 memory forensic | Volatility 3, MemProcFS | 동일 evidence를 live와 offline에서 재사용하고 시간·정체성·공백 설명 |
| hardware-assisted 실험 | HyperDbg, DRAKVUF | 특정 부족 증거에 한해 선택적으로 수집하고 현재 사건 graph와 연결 |
| 성능·대기·I/O trace 분석 | WPA/ETW MCP·TraceProcessor | 은닉/변조와 정상 장애의 대안 원인을 함께 비교 |
| byte pattern·artifact 분류 | YARA-X 및 승인된 rule corpus | 정확한 스캔 범위·원본·rule version·결과 재현 |

외부 도구의 이름이나 기능 수를 나열해 세계 순위를 정하지 않는다. 비교 도구는 각자의 강점과 scope가 다르므로 **동일한 질문과 같은 관측 조건**으로 비교해야 한다.

<a id="s21"></a>
## 21. 구현 작업 패키지와 의존 관계

다음 패키지는 기존 W01–W15를 대체하는 새로운 번호 체계가 아니라, **현재 main에서 바로 추진할 통합 작업**이다. `신규`로 표기한 파일명·계약은 제안이며 현재 명령/API라고 주장하지 않는다.

| 패키지 | 우선순위·연결 W | 수정·추가할 위치 | 완료 기준 |
|---|---|---|---|
| P01 후보 확인 공정성 | P0 · W08/W10 | `HiddenProcessScanner.*`, 신규 qualification scheduler | >128 고정 후보와 churn에서 유한한 재방문, fresh lifetime 경계 보존 |
| P02 read·translation receipt | P0 · W02/W03 | `ObservationSource.h`, native/process sources, `DeviceClient.*` | 모든 attempt와 fallback의 원본 status·source·범위 보존, typed translation |
| P03 라이브 verification transaction | P0 · W03/W05/W07 | `ExecutableImageVerifier.*`, `ImageVerificationRecipe.*`, KMON 이미지 경로 | 실제 판정 시 read set으로 recipe 게시, 종료 후 원정책 재현 |
| P04 runtime capability·문서 생성 | P0 · W01/W02 | `SourceCapabilities.h`, command/capability contracts | compiled/available/validated 분리, 주소·backend 문서 drift 회귀 |
| P05 artifact/schema broker 확장 | P1 · W04 | `SymbolEngine.*`, schema·artifact 작업자 | live layout 소비자 격리, target image·runtime invariant binding |
| P06 resumable journal/index | P1 · W06 | `EvidenceBundle.*`, `EvidenceInvestigation.*`, 신규 journal | 중단 복구, 정확한 global retention·dedup·closure 분모 |
| P07 temporal fact graph | P1 · W09 | `EvidenceGraph.*`, region catalog, 신규 join policies | 수명·source·시계 제약을 지키는 cross-bundle 관계 |
| P08 객체·상태 claim 정책 | P1 · W05/W10 | 신규 claim registry, 기존 kernel scanners adapter | list/owner/registration/변경 주장별 proof와 반증·공백 출력 |
| P09 통합 scheduler SLO | P1 · W08 | work queue/capture/image/reference/layout scheduler | 단계별 지연·최장 미관측·고정부하/변동부하 공정성 측정 |
| P10 runtime·게임 lifetime | P1 · W11 | execution surface·process triage·game manifest | TP·WOW64·JIT·vptr 역할·수명 구분과 정상 대조 통과 |
| P11 ETL·CPU sample adapter | P1 · W13/W12 | 신규 ETL/trace provider, normalized import 재사용 | 실제 수집기의 context/loss/code binding, X2 근거 검증 |
| P12 선택적 PT/VMI | P2 · W13 | 외부 provider adapter·capability gate | raw evidence와 code version, compatible lab 환경에서 X3/X4 한정 검증 |
| P13 wait·I/O·crash diagnosis | P1 · W12/W09 | pending IRP, 신규 wait/diagnostic graph, typed DbgEng | request lifecycle·동시 cycle·원인 대안·replay/독립 oracle |
| P14 운영 모드·보호 transport | P0/P1 · W14 | driver policy, MCP/remote, operation ledger | observe/collect/lab 분리, TLS·principal scope·unknown-outcome 복구 |
| P15 증거 검증형 AI | P1 · W14 | AI planner/capability catalog·typed tools | evidence ID 없는 결론 금지, 반증 조사, egress·prompt injection 대조 |
| P16 실 corpus·비교·안전성 | P0부터 지속 · W15 | corpus evaluator·live runners·independent oracle | 실제 artifact·truth 확인, 동일 scope 비교, 실패·비관측 분모 공개 |

### 21.1. 선행 관계

```text
P01 + P04 + P14(기본 경계) + P16(측정 기반)
                         |
                    P02 -> P03
                     |       |
                    P05 ---- P06
                              |
                             P07 -> P08 / P10 / P13
                              |
                             P11 -> P12

P09는 전 단계의 관측 지연과 공정성을 통합한다.
P15는 검증된 typed facts/claims가 생기는 순서대로 확장한다.
```

P12를 먼저 크게 만들기보다 P03의 한 실제 사건을 완결하는 것이 단기 가치가 크다. 반대로 모든 기반 정리가 끝날 때까지 새 탐지를 미뤄서도 안 된다. 각 package가 VS1–VS4 중 하나의 실제 조사 흐름을 개선하도록 묶는다.

### 21.2. 공통 완료 기준

각 패키지는 정상 입력 통과만으로 완료되지 않는다. public contract·help, exact identity, partial/failure 의미, source policy, bounded resources, cleanup, 원본 보존, 독립 oracle, 음성 대조, compatibility 및 changed behavior의 문서가 함께 있어야 한다.

반드시 기능별 **implementation**, **integration**, **validation**, **deployment readiness**를 별도 상태로 관리한다. parser ASan 통과가 native collector 통합이나 HVCI 실환경 통과로 전파되지 않게 한다.

<a id="s22"></a>
## 22. 회귀·대조군·실전 검증 설계

### 22.1. 30개 시험군

모든 제안 시험은 소유 fixture·합법적으로 확보한 분석 대상·격리 lab에서 수행한다. 실제 악성 kernel 동작을 운영 PC에서 재현하는 절차는 기본 검증에 포함하지 않는다. Driver Verifier는 crash 가능성을 전제로 한 테스트 환경에서 사용한다. [E21]

| 시험 | 대상 | 필수 양성·오류 조건 | 정상·반증 대조 및 통과 기준 |
|---|---|---|---|
| T01 | hiddenproc fairness | 257·1,025 고정 후보 | 모든 후보 순환, 앞쪽 실패가 뒤쪽을 막지 않음 |
| T02 | process lifetime | PID/EPROCESS·생성 시각 변화 | exit·auxiliary·정상 reconciliation을 은닉으로 확정하지 않음 |
| T03 | source replacement | device epoch·process handle 교체 | 오래된 source로 새 target read 불가 |
| T04 | sparse read | 중간 hole·short copy·conflict | parser에는 실패, 원본 receipt에는 정확한 공백 |
| T05 | status provenance | NTSTATUS/Win32/HRESULT 오류 | domain과 raw code 보존, fail→zero 변환 없음 |
| T06 | 주소·pointer 폭 | LA48/57 경계·overflow·WOW64 slot | canonical과 실제 mapping 구분, unsupported 정확 |
| T07 | page translation | 큰 페이지·상위 NX/U/S·root 교체 | walk 실패를 실행 권한 또는 물리 관계로 사용하지 않음 |
| T08 | PDB/schema | wrong GUID/age·교체된 cache | 정확한 pair만 승인, missing property는 unknown |
| T09 | parser isolation | timeout·crash·출력 초과·child 잔존 | parent kernel 권한·handle 미상속, partial output 미게시 |
| T10 | live image recipe | 일반 EXE·DLL·kernel image 변경 | actual original read로 종료 후 재생 |
| T11 | normalization | ASLR·mutable·동적 제외·secondary view | 제외 bytes를 verified로 승격하지 않음 |
| T12 | reference trust | 같은 이름의 다른 파일·수정된 참조 | R-local/R-retained/R-approved 구분 |
| T13 | publication crash | 각 commit 단계 중단 | valid final 또는 명시적 incomplete; 기존 evidence 보존 |
| T14 | inventory scale | legacy cap 초과·index 재개·새 파일 | membership 고정, result/inventory cursor 별도 |
| T15 | graph joins | 동일 VA/PFN/PID가 다른 VM/boot/세대 | 잘못된 간선 0, unknown assertion bridge 거부 |
| T16 | clock/order | 늦은 관측·시계 변경·CPU별 loss | unrelated entity 갱신 차단 여부 검사, causal 과장 없음 |
| T17 | scheduler load | 대형 이미지·신규 후보 폭주·churn | 기존 고정 cohort 범위와 최장 미관측 악화 공개 |
| T18 | headerless kernel code | PE/import 없는 소유 실행 fixture | header·W+X 필수화 금지, normal kernel mapping 음성 |
| T19 | in-image modification | 함수 head 외부·다른 실행 section | 같은 모듈 목적지라도 변경 범위 검증 |
| T20 | callback lifecycle | 등록·변경·제거·정상 unload | registration과 execution 구분, stale target retire |
| T21 | driver channel | 일반 파일·control device·재사용 handle | File→Device→Driver 관계와 IOCTL 관측 분리 |
| T22 | user runtime | TP/TLS/KCT/VEH·취소·미실행 작업 | callback 후보를 실제 실행으로 표시하지 않음 |
| T23 | JIT·managed views | 정상 dynamic code·재컴파일·secondary view | process-name 광범위 허용 없이 provenance 검증 |
| T24 | 게임 객체 | 생성·파괴·GC·secondary vptr | 죽은 객체의 다른 vptr을 치트로 오판하지 않음 |
| T25 | 실제 execution source | 알려진 CPU 표본·flow·code remap | imported claim과 verified producer 구분 |
| T26 | write source | pre-execution trap·실제 commit·DMA 후보 | fault만으로 실제 write·actor 확정 금지 |
| T27 | I/O·wait graph | cancel·complete·pending·IRP 재사용 | 사라짐≠완료, 시점 다른 cycle≠교착 |
| T28 | transport·operation | timeout·disconnect·중복 요청·restart | unknown 결과 자동 재실행 없음, principal 격리 |
| T29 | AI·privacy | 악성 memory prompt·외부 CLI egress | 승인 없는 실행/전송 없음, unsupported 사실 조작 없음 |
| T30 | 정상·실표본 비교 | 허가 sample·게임·보안제품·장기 부하 | missed/unavailable/error/FP와 부작용 분모 모두 공개 |

### 22.2. 검증 단계를 섞지 않는다

**단위·속성 검사:** 주소·범위·parser·policy·scheduler의 경계와 불변식. 값의 임의 변형·overflow·중복·상충 입력을 포함한다.

**소유 사용자 모드 통합:** actual Win32 handle/read/JSON/process lifetime/loopback transport를 시험한다. driver-free라고 해서 kernel 동작을 검증했다고 표시하지 않는다.

[콘솔 분류 회귀 시험](VALIDATION.md#kmon-console-fixture-isolation-on-2026-12-23)은 실행별 폴더에서 회전 로그를 만들고 이전 실행의 파일 목록과 내용을 대조한다. 참조 파일을 다시 읽는 시험은 복사본 확인, 최초 준비, 한 바이트 추가, 재준비를 구분한다. 입력 준비 시간도 전체 시험 시간에 포함한다. 시험 중 처음 실패한 구간과 예외 발생 여부, 소유 폴더의 정리 결과를 따로 기록한다.

[참조 파일 준비 시간](VALIDATION.md#console-reference-timing-on-2026-12-23)은 최초 조회와 변경 후 재조회를 분리한다. 요청 번호와 보존 회차가 일치할 때만 [큐와 작업자 구간](ARCHITECTURE.md#delivery-clocks)을 연결한다. 10초 대기가 만료되면 확인 당시의 상태와 측정이 끝난 구간만 기록한다. 완료 시각이 없는 구간은 미측정으로 남기고 실패한 실행도 집계에 포함한다.

P09·P16의 [큐 등록 전 검증](VALIDATION.md#reference-admission-on-2026-12-23)은 파일 열기, 정보 대조, 닫기와 요청 등록 시간을 구분한다. 저장한 파일 정보와 실제로 비교해 차이를 확인해야 변경 시험을 통과한다. 파일을 열지 못하거나 정보를 읽지 못해도 기존 정보를 무효화하고 다시 준비할 수 있다. 이때 재준비 성공만으로는 [변경을 확인한 근거](ARCHITECTURE.md#file-identity-before-queue-admission)가 부족하다.

P09·P16에서 [기록을 남기는 이미지 비교](ARCHITECTURE.md#when-a-routed-comparison-rechecks-the-file)는 파일 내용 준비를 먼저 요청한다. 같은 대상과 참조 파일의 확인 기한이 지났더라도 작업자가 결과를 내기 전에는 분석 스레드가 파일을 다시 열지 않는다. 이때 확인 시각과 대상 읽기 실적도 갱신하지 않는다. [준비 중 파일을 교체하는 시험](VALIDATION.md#routed-reference-recheck-on-2026-12-23)은 이전 결과를 폐기하고 새 회차의 파일을 다시 확인한 뒤에만 첫 읽기를 허용한다. 메타데이터만 요청한 호출은 기존 순서를 유지한다.

P09·P16의 [참조 파일 재확인 순서 비교](BENCHMARK_CORPUS.md#compare-when-the-caller-rechecks-a-reference-file)는 같은 실행 파일로 두 순서를 번갈아 측정한다. 초기 준비 이후 세 요청 중 두 번째 요청에서만 두 방식 모두 첫 조회 시점에 내용 준비를 시작한다. 첫 조회 시간과 메타데이터 적용부터 비교가 끝날 때까지의 시간을 함께 본다. 온전한 쌍에서 두 번째 요청의 파일 열기를 실제로 미룬 기록이 하나도 없으면 판단을 보류한다. 기존 여섯 한도 중 하나라도 넘으면 초과로 판정한다. [사전 등록한 두 시리즈](VALIDATION.md#reference-rechecks-under-pressure-on-2026-12-23)에서 32쌍 중 28쌍이 두 번째 요청의 열기를 미뤘다. 두 시리즈에서 비교 완료 시간 차이의 중앙값은 부호가 달랐고, 64회 중 15회가 한도를 넘었다. 성능 목표는 아직 충족하지 못했다.

P09·P16의 [페이지 플러시 관찰](ARCHITECTURE.md#writer-observations-inside-a-page-flush)은 쓰기 스레드의 상태와 입출력 보류 여부를 별도로 기록한다. 한 플러시 안에 두 입출력 조회와 그 사이의 상태 조회가 모두 들어와야 같은 표본으로 집계한다. [개발 시험](VALIDATION.md#writer-observations-on-2026-12-23)에서 실행 준비 상태와 입출력 보류가 함께 관찰됐다. [별도 실행](VALIDATION.md#an-overdue-queue-during-the-command-example)에서 기한을 넘긴 페이지가 큐에서 기다리는 동안 플러시 9건에서 표본 11개를 얻었다. 모두 대기 상태였고 전후에 입출력이 보류 중이었다. 보류 여부만으로 장치 처리 시간이나 대기 원인을 판정하지 않는다.

P09·P16의 [유휴 기록기 대기](ARCHITECTURE.md#waking-the-idle-publication-writer)는 네 큐를 확인하기 직전의 카운터를 기억한다. 작업 등록에 성공하거나 기록기 종료를 요청하면 카운터를 갱신한다. 큐가 비어 있어도 대기를 시작하기 전에 카운터가 바뀌었다면 곧바로 다시 확인한다. 대기 중에는 알림을 보내고 기존 10ms 재확인 주기를 유지한다. 작업 선택 순서, 파일별 플러시와 종료 전 큐 확인은 그대로 유지한다. [검증 범위](VALIDATION.md#idle-publication-writer-on-2026-12-23)는 시험용 큐와 직접 생성한 파일로 한정한다.

**소유 커널 fixture 통합:** loader·callback·IRP·device·cleanup을 정확히 알고 있는 대상에서 관측과 실제 상태를 비교한다. 수집기와 oracle이 동일 parser·동일 source만 공유하지 않도록 한다.

**실 host workload:** 게임·정상 overlay·JIT·보안제품·sleep/resume·driver update·대형 프로세스 환경에서 관측 지연·호환성·오탐·자원 사용을 측정한다.

**허가 실표본 및 독립 비교:** sample family별 heldout을 유지하고 운영과 다른 격리 환경에서 비교한다. fixture 개수와 assertion 개수는 악성 표본 수가 아니다.

### 22.3. 초기 실환경 행렬

우선 Windows 10/11 x64의 실제 지원 대상 build를 고르고, Windows 11 24H2를 포함한 선택된 조합마다 exact kernel/PDB/CI policy를 보존한다. Intel·AMD, Hyper-V/VBS/HVCI on/off, Secure Boot, native/dump/KD, 일반·protected process를 각 축으로 한다.

모든 조합을 한 번에 통과했다고 주장하기보다 pairwise·risk-based 조합에서 시작하고, public support matrix에는 실제 통과한 조합만 표시한다. live LA57 hardware가 없으면 synthetic boundary pass와 “실환경 미검증”을 함께 남긴다.

Driver Verifier·재부팅·정상/강제 종료·장치 removal 중 kernel resource 정리와 evidence publication을 시험한다. 버그체크·event log·handle/pool leak·잔존 서비스·미완료 journal은 성공 건수에 묻히지 않게 한다.

### 22.4. 테스트 오라클의 독립성

현재 source 계약 테스트와 corpus evaluator는 좋은 기반이다. 다음에는 저장된 원본을 독립 parser로 해석하거나 소유 fixture가 외부 channel에 남긴 ground truth와 대조한다. 같은 코드가 값을 생성하고 같은 코드가 정상이라고 판정하는 circular test를 줄인다.

최종 보고는 실패한 intermediate run도 보존한다. 성공한 반복 하나를 선택해 전체 검증으로 바꾸지 않는다. 평가 대상 EXE/SYS와 설정 hash를 실행 전후에 고정하고, 실행 중 다른 빌드가 파일을 교체하지 않게 한다.

<a id="s23"></a>
## 23. 독립 비교 평가와 세계 최고 수준의 판단 기준

### 23.1. 현재 evaluator와 실제 검증의 간격

P15와 P16을 연결하는 `evaluate-claim-cohort.py`는 Windows 대기 객체, 디렉터리 알림 요청, 대기 체인에서 미리 등록한 질문을 평가한다. 질문마다 원본 해시, 대상, 관측 예산, 정답과 근거를 정하고 같은 질문에 한두 가지 모델 구성을 적용한다. 모델 실행 승인은 질문별로 따로 받는다. 보관본을 재생할 때는 모든 원본과 검토문, 답변 및 판정의 일치 여부를 다시 검사한다. [등록과 재생 절차](BENCHMARK_CORPUS.md#evaluate-recorded-model-choices)

기록된 답변을 평가할 때는 [개발용 계획과 평가용 계획을 사전 등록](BENCHMARK_CORPUS.md#exclude-development-originals-from-claim-evaluation)할 수 있다. 평가 계획 하나와 개발 계획 최대 64개의 해시를 역할별로 고정한다. 질문, 대상, 관측 예산이나 정답이 달라도 두 집합에 같은 원본 해시가 있으면 등록을 거부한다. 정답 미상과 원본 누락도 검사 대상이다. 보관·재생 시에는 남아 있는 원본의 실제 바이트도 대조한다. 원본 해시만 비교하면 처음부터 제출하지 않은 계획이나 내용이 달라진 유사 표본을 식별할 수 없다. 실표본의 독립성은 별도 검증이 필요하다. [검증 결과](VALIDATION.md#claim-source-exclusion-on-2026-12-20)

[표본 계열과 독립성 그룹을 등록](BENCHMARK_CORPUS.md#exclude-related-claim-sources-across-partitions)하면 바이트가 다른 재수집본도 같은 계열이나 그룹으로 선언된 경우 개발용과 평가용으로 나눌 수 없다. 원본마다 한 건씩 등록하고 각 계획의 원본 해시·자료 종류·분할을 대조한다. 평가용 표본의 계층이 다르면 한 평가로 합산하지 않는다. 서명된 등록과 판정에서도 같은 목록을 검증한다. 등록 때 누락되거나 다르게 표시된 관계까지 확인할 수는 없다. [검증 결과와 한계](VALIDATION.md#claim-corpus-partitions-on-2026-12-21)

[서명된 실행에 같은 원본 검사를 적용](BENCHMARK_CORPUS.md#bind-a-development-split-to-signed-trials)하면 컨트롤러는 저장소를 만들기 전에 두 집합을 대조한다. 등록 v5에 기존 실행 방식과 사전 등록 해시를 함께 서명한다. 승인·실행, 중단 뒤 상태 조회, 보관·재생, 독립 정답과의 비교에서 개발 계획을 다시 확인한다. 원본 누락이나 응답 중단이 있어도 등록한 질문과 실행 슬롯은 그대로 남긴다. [검증 범위](VALIDATION.md#signed-claim-source-exclusion-on-2026-12-20)

한 원본에서 여러 질문을 평가해도 원본 보존율에서는 한 번만 센다. 정답이 알려진 전체 질문에서 맞힌 비율과 그중 원본 증거로도 확인한 비율은 같은 분모를 쓴다. 미응답, 기권, 예산 초과, 누락은 성공으로 세지 않는다. 정답 미상은 따로 세고, 등록 정답과 증거 판정이 충돌하면 양쪽을 모두 표시한다. 모델의 실제 실행 여부와 등록 시점, 정답의 진위는 추가 증거가 필요하다. [소유한 시험 환경의 검증 범위](VALIDATION.md#recorded-model-choice-evaluation)

[서명된 실행 기록](BENCHMARK_CORPUS.md#record-signed-local-broker-executions)을 쓰면 컨트롤러가 검증자의 챌린지, 계획, 원본을 묶어 등록하고 질문과 구성별로 승인을 기록한다. 브로커를 시작하기 전에 실행 슬롯을 예약한다. 응답을 잃으면 같은 슬롯으로 다시 실행하지 않고 서명된 반환 기록이 있는지 확인한다. 반환 기록이 없으면 결과를 미상으로 남긴다.

재생 시에는 등록과 승인, 브로커 프로세스의 생성·종료 시각, 표준 출력 원문, 판정 해시를 대조한다. 같은 프로세스 세대를 여러 실행으로 중복 계산할 수 없다. 기본 등록은 브로커 실행까지만 확인한다. 컨트롤러와 서명 키를 신뢰하며 등록 정답의 진위와 보관 전 기록 삭제 여부는 별도 증거가 필요하다. [검증 범위와 한계](VALIDATION.md#signed-local-broker-executions)

등록할 때 [작업자 실행 기록](BENCHMARK_CORPUS.md#record-a-worker-decision)을 선택하면 구성별로 실제 CPU 추론과 제어된 시험 응답을 구분한다. 작업자는 전달받은 읽기 전용 핸들로 모델 바이트를 해시하고 같은 핸들을 처음으로 되돌려 사용한다. 승인된 실행의 서명 기록 해시, 모델과 질문의 해시, 작업자 PID와 생성 시각, 허용된 세 토큰의 번호와 점수를 한 응답에 묶는다. 브로커는 자신이 보유한 프로세스 핸들로 확인한 실행 정보와 대조한다.

재생 시에는 작업자의 생존 구간이 브로커 생존 구간 안에 있는지 확인하고 후보 점수로 선택을 다시 계산한다. 시험 응답이나 기록이 누락된 실행에는 CPU 추론 점수를 주지 않는다. 독립 정답과 일치하면서 원본 검증까지 통과한 응답은 별도 집계한다. 이 검증은 승인한 실행 파일과 호스트를 신뢰한다. 전체 신경망 계산의 독립 재현이나 하드웨어 증명은 포함하지 않는다. [실측과 검증 한계](VALIDATION.md#recorded-worker-decisions)

두 모델을 비교할 때는 [질문별 역순 반복](BENCHMARK_CORPUS.md#compare-two-models-in-both-orders)을 등록할 수 있다. 같은 브로커와 작업자에 서로 다른 모델 두 개를 고정하고 한 질문에서 두 구성의 실행 순서를 바꿔 한 번씩 더 측정한다. 승인할 때마다 회차와 전체 순서, 앞선 시도의 해시를 대조한다. 네 번 실행해도 등록 질문 수와 고유 원본 수는 늘지 않는다.

같은 선택을 두 번 한 비율과 두 답이 모두 독립 정답에 맞고 원본 검증까지 통과한 비율을 구분한다. 같은 기권이 반복되면 선택은 일치하지만 정답으로 세지 않는다. 네 건 모두 같은 프롬프트로 실행하고 비용을 확인한 질문에 한해 회차별 두 구성의 차이를 평균한다. 응답 유실이나 계측 실패가 있으면 전체 분모와 각 회차에서 확인한 비용은 유지한다. [실측 결과와 한계](VALIDATION.md#repeated-model-comparisons)

[실행 비용 측정](BENCHMARK_CORPUS.md#measure-dispatch-costs)을 선택하면 작업자 역할과 시작 구성, 부팅 식별자의 검증용 해시와 실행 환경을 등록한다. 같은 질문에 두 구성을 적용할 때는 질문마다 먼저 실행할 구성을 바꾼다. 승인 대상에는 순서와 앞선 시도의 기록 해시, 건너뛴 수와 응답을 잃은 수가 포함된다. 뒤의 시도를 승인하면 앞선 빈자리를 다시 채울 수 없다.

브로커 실행 전후로 기록기와 하위 프로세스가 속한 Windows 작업 개체의 CPU 시간과 입출력 누적값을 읽어 차이를 계산한다. 메모리는 기록기를 포함한 작업 개체의 최대 커밋량을 쓴다. 실행 실패나 시간 초과도 관측한 비용을 합산한다. 응답이 유실되거나 측정하지 못한 항목은 전체 등록 건수에 남기고 비용을 미상으로 표시한다. 두 구성의 차이는 같은 질문과 프롬프트, 같은 작업자 역할에서 양쪽 실행 기록과 비용을 모두 확인한 경우에만 계산한다. 정답 여부로 표본을 거르지 않는다. [검증 범위와 측정 한계](VALIDATION.md#signed-dispatch-costs)

실험용 대기의 경우 [부모 프로세스의 독립 관측](BENCHMARK_CORPUS.md#check-wait-answers-against-parent-probes)으로 등록 정답과 자식의 판정, 서명된 답변을 각각 대조한다. 부모가 새로 만든 이름 없는 객체를 자식 한 곳에만 제공하고, 자식이 끝난 뒤 부모가 직접 확인한 신호나 허가 수가 승인된 대기 한 번의 효과와 일치해야 한다. 자동 리셋 이벤트나 세마포어에서 실제 감소가 있어야 대기 성공과 선택 슬롯, 소비 여부를 판정한다.

수동 리셋 이벤트만으로 대기가 성공해도 신호가 그대로일 수 있다. 변화가 없으면 시간 초과나 호출 누락과 구분할 수 없으므로 정답은 미상으로 둔다. 제출한 정답과 원본 저널의 판정이 함께 틀린 경우에도 부모 관측과의 충돌을 각각 남긴다. 실험을 수행한 부모 프로세스를 신뢰하고 요청과 최종 체크포인트의 해시를 별도로 보관해야 한다. [실측과 검증 한계](VALIDATION.md#owner-probes-and-model-answers)

두 디렉터리의 변경을 감시한 경우 [최종 I/O 완료 기록](BENCHMARK_CORPUS.md#check-directory-completions)도 대조한다. 발행 스레드가 읽은 원본 상태값과 다른 스레드가 전용 포트에서 받은 완료 패킷을 요청별로 연결한다. 둘이 일치하면 성공과 취소를 판정하고, Win32 반환값과 제출 정답, 서명된 답변을 각각 비교한다. 한 요청에 여러 질문이 있어도 관측 건수를 늘리지 않는다.

이벤트만 관측했거나 패킷을 어느 요청에 연결할지 분명하지 않으면 정답은 미상이다. 두 관측은 같은 수집기에서 나온다. 수집기가 성공이나 취소를 보고한 뒤에만 상태값을 읽으므로 임의의 오류나 취소 원인까지 입증할 수 없다. [검증 범위와 결과](VALIDATION.md#directory-completion-references)

두 실험 프로세스가 기록한 뮤텍스 소유 구간과 대기 호출 구간을 [원본 대기 체인과 대조](BENCHMARK_CORPUS.md#check-wait-paths-against-participant-journals)한다. 보관한 두 객체의 이름과 실행 세대, 부팅과 시계가 일치해야 한다. 두 방향의 조회가 겹쳤는지와 같은 대기 호출 쌍이 연속 회차에 나타났는지를 구분한다. 시간 초과 뒤 새로 시작한 호출을 이전 호출과 이어 붙이지 않는다.

반대쪽 참여자가 대기 호출을 전혀 하지 않았고 모든 회차에서 그 스레드 하나만 정상 조회됐다면 해당 방향의 경로가 관측됐다는 주장을 반박할 수 있다. 중단이나 조회 누락으로 기록이 비면 미상으로 둔다. 참여자 기록과 맞는 답변 수와 기존 증거 검증까지 통과한 답변 수를 따로 집계한다. [실측과 검증 한계](VALIDATION.md#participant-references-for-wait-paths)

세 종류의 근거를 [하나의 평가 계획에 등록](BENCHMARK_CORPUS.md#freeze-references-for-a-mixed-cohort)할 때는 답변을 받기 전에 검증자가 원본과 독립 판정을 고정한다. 검증자가 발급한 난수와 계획, 제어기 공개 키 해시, 관측 기록을 보관하고, 보관본과 판정 목록의 해시를 묶어 서명 등록에 쓸 챌린지를 만든다. 검증자는 승인한 챌린지와 등록 해시를 별도로 보관한다. 서명된 실행과 대조할 때는 보관한 관측 기록으로 독립 판정을 다시 계산한다.

전체 점수에는 등록한 질문을 한 번씩만 넣는다. 분야별 점수는 같은 질문을 나눠 집계한다. 원본별 점수는 해당 원본에 등록한 모든 답변이 독립 판정과 일치하고 근거 검증도 통과해야 한 건을 인정한다. 등록 때 원본이 빠져도 미리 확인한 양성은 전체 재현율의 분모에 남긴다. 뒤늦게 제출한 원본으로 미상 판정을 바꾸지 않는다. [개발 검증 결과](VALIDATION.md#mixed-reference-comparisons)는 같은 호스트의 통제된 관측에 한정된다. 획득 환경의 무결성, 난수 발급 시각과 일회성, 모델 작업 프로세스 실행 여부는 별도 검증이 필요하다.

`evaluate-corpus.py --corpus`는 제출된 사례와 결과에서 평가 범위, 개발·평가 집합 사이의 표본 중복, 지표의 분모를 검사한다. 이 모드에서 원본 해시와 정답은 제출자의 선언이다. `--archive-corpus`는 보관한 원본 바이트를 검사하고, `--owned-module-run`은 수집 당시의 관측 기록과 대상 프로세스의 수명 기록을 다시 대조한다. [R21] [보관 원본 검증](BENCHMARK_CORPUS.md#retain-and-recover-imported-originals) · [자체 Windows 작업 재생](BENCHMARK_CORPUS.md#replay-an-owned-windows-acquisition)

저장 ETL은 Windows에서 `capture-etl-comparison.py`로 판독기를 실행한 뒤, `evaluate-corpus.py --saved-etl-comparison`으로 원본과 각 판독기의 출력을 재생한다. 두 제품 빌드를 비교할 때는 같은 파일의 등록된 이벤트 건수를 Windows 판독기와 대조한다. 허가된 실표본에서의 탐지 성능에는 별도의 정답과 평가 자료가 필요하다. [두 빌드의 측정과 재생](BENCHMARK_CORPUS.md#compare-two-knlivedbg-builds-on-the-same-etl)

Windows 이벤트를 평가하는 v3 코퍼스는 EVTX 파일 해시와 원본 `EventRecordID`를 사례별로 등록한다. 재생 시 보관본의 모든 할당 레코드에서 컴퓨터·채널·원래 기록 번호·100ns 단위 시각을 읽어 개발 집합과 평가 집합을 대조한다. 선택하지 않은 이벤트도 양쪽에 있으면 중복 수와 원본 위치를 보고하고 점수 산출을 보류한다. 같은 파티션에서 한 원본을 여러 독립 그룹으로 계산하거나 원본 판독이 불완전한 경우에도 점수를 보류한다. 정답의 진위와 다른 호스트에서 실행한 작업의 계보는 별도 검증 대상이다. [Windows 이벤트의 집합 간 중복 검사](BENCHMARK_CORPUS.md#check-windows-events-across-partitions)

Windows 11·Windows Server 2025·Ubuntu 24.04.5에서 공개 EVTX 두 건의 원본 8개와 1개를 같은 결과로 구분했다. Windows 11에서 Security 기록 30,596건과 그중 다시 내보낸 128건을 서로 다른 파티션에 두자, 등록한 두 이벤트가 달라도 중복 128건을 모두 찾아 점수를 보류했다. 두 채널의 1번 레코드를 한 EVTX로 내보낸 사례에서는 두 원본을 세고 선택 결과를 모호함으로 남겼다. Windows 확장 경로에서 입력을 읽고 보고서를 별도 파일에 쓸 때도 v1·v2 출력이 이전 버전과 바이트 단위로 일치하도록 수정했다. [원본 중복 검증 결과](VALIDATION.md#event-overlap-between-corpus-partitions)

v4에서는 작업별 공급자 GUID와 이벤트 ID를 평가 전에 고정한다. 정답은 보관한 EVTX에서 읽고, 관측 결과는 같은 원본에 연결된 판독기 XML에서 다시 구한다. 제출한 정답이나 판정을 뒤집으면 보고서에 불일치가 남는다. 판독기 자체가 이벤트 종류를 잘못 읽은 경우에는 오탐과 미탐을 점수에 반영한다. Windows 11에서 두 Security 보관본의 이벤트 256건을 네이티브 판독 결과와 대조해 조건 일치 9건과 불일치 247건을 확인했다. 이 수치는 등록한 이벤트 종류에 대한 비교다. [평가 방법](BENCHMARK_CORPUS.md#adjudicate-a-recorded-windows-event-type) · [원본 대조 실측](VALIDATION.md#event-type-verdicts-from-retained-reader-output)

P16의 `--native-event-capture`는 시스템 `wevtutil.exe`를 실행해 등록한 EVTX와 기록 번호를 조회한다. 수집기는 실행 파일과 인자, 프로세스의 생성·종료 시각, 종료 코드, 표준 출력과 오류를 서명해 보관한다. `--native-event-run`은 검증자가 미리 고정한 공개키와 챌린지로 이 기록을 확인한다. 제출된 판정에는 실행 파일·설정·XML 바이트가 모두 일치한 경우만 반영하고, 새 판독기의 성적은 제출 누락을 포함한 등록 사례 전체에서 계산한다. Windows 11에서 Security 원본 256건을 읽은 프로세스 256개의 수명을 확인했다. 과거 제출 당시의 실행 주체와 호스트 계보는 별도 증거가 필요하다. [판독기 실행과 재생](BENCHMARK_CORPUS.md#capture-and-verify-a-windows-event-reader-run) · [실행 파일을 바꾼 대조 실험](VALIDATION.md#signed-windows-event-reader-executions)

등록한 기록 번호가 UInt64 최댓값이면 Windows의 숫자 등호 조회가 실패하고 문자열 등호 조회도 실제 기록을 놓칠 수 있다. 이 번호에만 바로 앞 정수보다 크다는 조건을 적용하고, 적용한 설정과 인자를 서명에 포함한다. Windows 11에서 실제 판독기로 대조용 보관본의 최댓값 기록과 이웃 번호의 부재를 구별했다.

KnLiveDbg 본체도 보관 EVTX의 원래 기록 번호를 양의 64비트 부호 없는 정수로 다룬다. 재부팅 시계 이력과 WER 구간의 끝이 최댓값이면 시작 번호의 바로 앞 정수보다 큰 기록을 열거한다. 개별 기록이 중복되면 선택을 보류하고, 중간 번호가 빠지면 읽은 기록과 불완전한 구간을 함께 보고한다. Windows 11에서 Sysmon 단일 조회, 재부팅 이력, System·Application WER 비교를 제품 명령으로 검증했다. [최댓값 조회와 구간 완전성 검증](VALIDATION.md#maximum-record-numbers-in-saved-windows-logs)

P16은 수집 호스트와 나중에 판독한 호스트의 증거를 따로 등록한다. 수집자는 등록된 Windows 로컬 채널에서 지정한 번호 구간을 내보내고 원본 EVTX와 서명된 결과를 함께 보관한다. 양쪽은 Windows가 보고한 SMBIOS 시스템 UUID의 해시를 별도 키로 서명한다. 수집자의 DNS 이름은 이벤트 본문의 컴퓨터 이름과 대조하는 데 쓴다. 재생 시 원본 바이트와 각 조회의 기록 식별자가 일치해야 두 호스트의 관계를 보고한다. 이름만 등록했거나 수집 증거가 없거나 같은 바이트의 수집 결과가 둘이면 점수를 보류한다. 이 수집 이전의 보관 이력과 이벤트의 실제 발신자 인증에는 별도 증거가 필요하다. [수집·판독 호스트 검증 절차](BENCHMARK_CORPUS.md#trace-a-channel-export-to-its-collector-and-reader)

Windows Server 2025에서 내보낸 시험 이벤트 두 건을 다른 Windows Server와 Windows 11에서 각각 다시 읽어 두 기록의 출처가 모두 일치했다. 두 이벤트에 공급자 GUID가 없어 유형 판정은 미확인으로 남았다. [다중 호스트 검증 결과](VALIDATION.md#signed-windows-event-collection-and-reader-hosts)

P16의 원 제출 모드는 판정이 비어 있는 v4 보관본을 먼저 등록한다. Windows 판독기의 실제 출력에 등록 규칙을 적용해 사례별 판정과 소요 시간을 만들고, 제출자는 결과 문서와 프로세스 기록을 함께 서명한다. 검증자는 해당 실행의 출력에서 판정을 다시 구해 별도로 보관한 제출 파일과 바이트 단위로 대조한다. 파일이 달라지면 제출 점수를 보류한다. Windows 11에서 Security 기록 256건의 새 제출을 검증해 등록 유형에 일치한 9건과 나머지 247건을 독립 판독과 대조했다. 서명 발급 이전의 제출이나 외부 접수 시각을 귀속하려면 별도 기록이 필요하다. [원 제출의 생성과 검증](BENCHMARK_CORPUS.md#issue-and-verify-the-original-event-submission)

같은 DNS 이름을 쓰고 시스템 UUID가 다른 두 Windows Server에서 수집자와 원 제출 판독자를 구분했다. 두 프로세스의 실행을 확인했고, 공급자 GUID가 없는 두 기록의 유형 판정은 미확인으로 남겼다. 등록 사례 4,096개가 원본 두 건을 공유한 별도 시험에서는 각 사례를 실제 판독 프로세스 두 개 중 하나에 연결했다. [원 제출과 재판독의 실측 결과](VALIDATION.md#original-windows-event-submissions)

`synthetic`, `owned_fixture`, `authorized_sample`, `independent_comparison`을 하나의 탐지율로 합치지 않는다. 같은 계열의 변형·재실행은 independence group으로 묶고, family·group·artifact가 development와 heldout에 걸쳐 누출되지 않게 한다.

### 23.2. 측정 단위

탐지 단위를 case, process, mapping, page, event, claim 중 무엇으로 정했는지 명시한다. 한 sample에서 100개의 modified page를 찾았다고 sample 100개 탐지로 세지 않는다. “변형 바이트 찾기”와 “악성코드 판단”도 다른 task다.

[그룹별 문항 검증](BENCHMARK_CORPUS.md#score-whole-claim-groups)은 독립성 그룹과 표본 계열을 각각 집계한다. 한 그룹의 모든 문항이 모든 실행 순서에서 선택한 정답과 일치하고 근거 검증을 통과해야 그 그룹에 한 번만 점수를 준다. 정답 미상·응답 누락·기권도 전체 분모에 남긴다. 모든 정답을 아는 그룹만의 비율과 CPU 실행 증빙까지 확인한 비율을 별도로 표시한다. [검증 범위](VALIDATION.md#whole-claim-groups-on-2026-12-21)

[검토 시간 기록과 재생](BENCHMARK_CORPUS.md#time-a-private-claim-review)은 서명된 실행과 독립 정답을 다시 대조한 뒤 원본에서 문항과 근거를 재구성한다. 검토자는 근거만 보거나 한 모델의 답변도 함께 보고 판정과 후속 조사 방향을 선택한다. 문항을 표시하고 응답을 받을 때까지 걸린 시간과 기권·건너뜀·중단을 별도 키로 서명한다. 보관 시점에 끝나지 않은 문항의 시간은 미확정으로 남긴다. [자동 검증 결과](VALIDATION.md#timed-claim-reviews-on-2026-12-21)와 별도로 전문가의 실제 검토 시간과 다음 조사의 유용성을 평가해야 한다.

[두 검토자의 문항별 비교](BENCHMARK_CORPUS.md#compare-two-assigned-claim-reviews)는 검토 전에 근거만 볼 사람과 모델의 응답도 볼 사람을 나누고 두 검토자의 키·세션과 화면 구성을 파일 하나에 고정한다. 배정 파일의 해시를 따로 보관하고 각 서명에서 다시 확인한다. 판정이 양쪽에 있는 문항과 독립 정답에 양쪽 모두 일치한 문항의 시간 차이를 따로 집계한다. 한쪽 기록이 없어도 등록한 문항을 분모에 남긴다. [자동 입력 검증](VALIDATION.md#assigned-claim-review-comparisons-on-2026-12-21)은 사람 간 차이나 사전 열람의 영향을 통제하지 않는다.

[후속 조사 선택 평가](BENCHMARK_CORPUS.md#grade-follow-up-choices)에서는 독립 평가자가 검토 전에 문항별로 허용할 선택을 하나 이상 지정하거나 판단을 보류한다. 배정 파일에 평가 기준의 해시를 고정하고 검토가 끝나면 두 서명과 원래 기준을 대조한다. 판정 기권과 후속 조사가 필요 없다는 선택을 구분한다. 양쪽의 선택이 모두 허용된 문항에서 검토 시간을 비교한다. [자동 입력 시험](VALIDATION.md#graded-follow-up-choices-on-2026-12-23)은 기준과의 일치 여부를 검증했다. 실제 조사에서 얻는 증거와 소요 시간은 별도로 측정해야 한다.

[후속 조사 기준 서명](BENCHMARK_CORPUS.md#sign-follow-up-decisions-before-assignment)을 사용하면 평가자가 원본과 독립 판정을 다시 확인한 뒤 결정 시각과 문항별 근거를 기록한다. 판단을 보류한 문항에도 사유가 필요하다. 배정과 비교에서 평가자의 서명, 원래 기준, 실행 제어자와 두 검토자의 키가 평가자 키와 다른지 확인한다. [검증 범위](VALIDATION.md#signed-follow-up-decisions-on-2026-12-23)는 서명한 내용과 시각의 순서까지다. 평가자의 신원과 독립성, 실제 결정 시각은 별도의 연구 기록으로 확인해야 한다.

[검토자별 문항 분리](BENCHMARK_CORPUS.md#isolate-the-review-hosts)를 사용하면 평가자가 원본과 독립 정답, 배정표를 보관하고 검토자는 자신에게 배정된 화면만 받아 응답에 서명한다. 평가자는 원본에서 화면을 다시 구성해 서명된 문항 파일 해시와 대조한 뒤 채점한다. [분리 검토 시험](VALIDATION.md#isolated-review-packets-on-2026-12-23)은 한 호스트의 별도 작업 경로에서 실행했다. 실제 참여자의 사전 열람, 호스트 간 전달 및 시간 측정의 신뢰성은 별도로 확인해야 한다.

[콘솔 표시 확인](BENCHMARK_CORPUS.md#verify-the-console-before-timing-a-response)은 문항을 쓰기 시작한 시각, 콘솔 버퍼와 대기 입력을 확인한 시각, 응답을 읽은 시각을 각 문항의 서명에 포함한다. 같은 문항에서 표시·확인 시간과 그 뒤의 응답 시간을 분리해 비교한다. 문항이 표시 영역에 들어오지 않거나 내용이 다르거나 미리 입력한 키가 대기 중이면 해당 문항의 응답을 기록하지 않는다. [Windows 콘솔 시험](VALIDATION.md#console-review-timing-on-2026-12-23)은 버퍼의 내용을 확인했다. 모니터에 표시된 시점과 사람이 실제로 읽은 시점은 확인하지 않았다.

[후속 조사 결과 기록](BENCHMARK_CORPUS.md#record-the-results-of-follow-up-work)은 첫 검토에 서명한 사람이 요청한 조사를 수행한 뒤 관찰 근거와 새 판정 또는 실패 사유를 서명하는 절차다. 평가자는 첫 검토 기록과 문항 파일을 다시 확인하고, 독립 정답이 있는 문항에서 판정이 개선된 경우와 악화된 경우를 따로 집계한다. 어느 한쪽만 추가 조사를 수행해도 양쪽의 최종 응답이 있으면 같은 문항의 검토 시간과 추가 조사 시간을 합산해 비교한다. 기록 누락과 실패는 전체 등록 분모에 남긴다. [합성 검증](VALIDATION.md#follow-up-work-and-reassessment-on-2026-12-23)과 별도로 실제 조사 원본과 검토자의 관찰 근거를 대조해야 한다.

[후속 조사 관찰값 확인](BENCHMARK_CORPUS.md#check-readings-against-retained-observations)을 선택하면 첫 응답을 서명한 뒤 해당 검토자가 추가 조사를 요청한 문항의 측정값만 공개한다. 평가자는 보관 원본에서 대기 객체별 프로브 결과, 디렉터리 요청 세대별 상태 블록과 완료 패킷, 대기 체인 참여자별 직접 경로 관찰을 다시 구성한다. 검토자가 기록한 값과 원본의 일치 여부, 독립 판정과의 일치 여부를 따로 집계한다. 원본을 확인할 수 없는 문항과 응답이 누락된 문항도 요청 건수에 남긴다. [관찰값 대조 시험](VALIDATION.md#follow-up-observation-checks-on-2026-12-23)의 범위는 정해진 항목에 한정한다. 추가 자료를 공개한 시험과 기존 화면만 사용한 시험은 나눠 평가해야 한다.

[추가 관찰 자료를 제공하는 집단과 제공하지 않는 집단](BENCHMARK_CORPUS.md#compare-review-groups-with-and-without-measurements)을 함께 비교할 때는 검토자 네 명을 첫 응답 전에 한 배정표에 등록한다. 두 집단에 같은 문항을 제시하고 각 집단에서 한 명에게만 기록된 조언을 보여 준다. 같은 역할끼리 첫 검토, 후속 조사 시도, 최종 응답 시간을 대조한다. 집단별 조언 유무에 따른 시간 차이를 다시 비교할 때는 네 명의 최종 응답이 모두 있는 문항만 사용한다. [검증 결과](VALIDATION.md#review-material-contrast-on-2026-12-23)는 배정표와 응답의 연결 및 시간 계산을 확인한다. 실제 검토자 선정과 집단 간 정보 교환, 자료 공개 시점은 별도로 확인해야 한다.

[네 명의 첫 검토를 확인한 뒤 관찰값을 발급하는 절차](BENCHMARK_CORPUS.md#verify-four-first-passes-before-releasing-measurements)는 배정 시 선택한다. 평가자는 모든 등록 문항에 네 명의 서명된 응답이 있어야 두 관찰값 파일을 만든다. 다음 단계까지 선택한 기권은 응답으로 인정한다. 두 파일에는 배정표와 네 응답 파일을 함께 식별하는 해시를 담는다. 각 검토자가 받은 파일의 해시가 후속 응답 서명에 포함된다. [다른 검토자의 응답을 교체한 시험](VALIDATION.md#joint-observation-release-on-2026-12-23)처럼 첫 검토 파일이 바뀌면 평가자가 보관한 자료로 기존 후속 응답을 검증할 수 없다. 발급 가능 여부와 서명이 확인된 후속 응답, 실제 자료 전달 여부는 구분한다.

권장 지표는 다음과 같다.

| 지표 | 정의·주의점 |
|---|---|
| End-to-end recall | 전체 positive truth 중 성공. unavailable/error/missing도 분모에 남김 |
| Observable-scope recall | 실제 분석한 positive scope의 성공. 제외된 수집 실패를 별도 공개 |
| Known-truth precision | 알려진 truth를 가진 positive prediction 기준. unknown truth를 정답으로 처리하지 않음 |
| 정상 부하의 조사 알림 부담 | 고유 사건/host-hour 또는 process-hour; 중복 page 알림과 분리 |
| 최초 유효 관측·캡처 지연 | 실패 attempt·time-out·미관측 사례와 같이 보고 |
| Evidence survivability | target 소멸·restart 뒤 필요한 원본을 보존·재생한 비율 |
| Scope completeness | unique address, time windows, semantics, retention을 각각 제시 |
| Diagnosis utility | 전문가가 원인·반증·다음 조사를 검증하는 데 필요한 작업량 |
| Safety·overhead | crash·hang·정리 실패·CPU/RAM/I/O·게임 지연과 수집 부작용 |

모든 비율에는 분자·분모를 남기고 0분모는 null이다. 신뢰구간은 실제 표본 독립성과 sampling scheme을 확보한 뒤 계산한다. 서로 상관된 변형의 수를 독립 N으로 사용해 과도하게 좁은 구간을 만들지 않는다.

P16의 v4 Windows 이벤트 평가는 `--unique-events`로 계층·분할·작업별 고유 이벤트 수를 계산한다. 컴퓨터, 채널, 원래 레코드 번호와 생성 FILETIME이 같은 재수출 기록은 한 건으로 센다. 음성 원본에 양성 판독이 한 번이라도 있으면 오탐 경보 한 건을 기록한다. 같은 원본의 판독이 엇갈리면 경보 수를 보존하고 합의 판정에 충돌을 표시한다. Windows 11의 Security 원본 256건에서 독립 판독과 결과를 대조했다. [집계 기준과 재현 명령](BENCHMARK_CORPUS.md#count-distinct-windows-events)

정상 부하의 채널 경보율은 관측 전에 호스트·채널·공급자·이벤트 ID와 사건 연결 기준을 등록한다. Windows 구독이 실제로 받은 이벤트를 구간 전체의 EVTX와 대조하고, 같은 공급자 활동 ID에 속하는 경보를 조사 사건 한 건으로 센다. 구독 중 측정한 절전 제외 시계의 안쪽·바깥쪽 경계로 관측 호스트 시간과 시간당 사건 수의 범위를 구한다. 원본 누락이나 구독 실패가 있으면 경보율을 보류한다. 연결 키가 없는 경보가 있으면 관측 시간과 미연결 건수를 남긴다. [정상 부하의 조사 경보율 측정](BENCHMARK_CORPUS.md#measure-alert-incidents-per-observed-host-hour)

KnLiveDbg 자체 경보는 조사 대상의 PID와 생성 FILETIME을 먼저 등록한다. 같은 부팅에서 같은 프로세스 세대와 탐지 분류에 속하는 원본 행은 한 사건으로 세고, 동시에 실행된 다른 세대나 다른 분류는 별도 사건으로 센다. 각 프로세스의 핸들로 시작과 끝의 생존을 확인한 뒤 절전을 제외한 관측 시간을 합산해 분모를 구한다. 중도 종료, 세대 불일치, 수집 누락이 있으면 원본 행과 확인된 최소 시간을 남기고 코호트 경보율을 보류한다. [측정과 원본 재생](BENCHMARK_CORPUS.md#measure-hunt-investigations-per-observed-process-hour)

Windows 11에서 SHA-256 계산과 .NET 압축을 동시에 수행한 두 프로세스의 이미지 경로를 7회씩 확인했다. 합산 관측 시간은 120.1266636초였고 조사 사건은 0건이었다. 별도 경로 대조군에서는 임시 위치의 두 프로세스에서 발생한 경보 12행이 조사 2건으로 집계됐다. 드라이버를 사용하는 전체 `!hunt /burden`의 실기 검증과 장시간 정상 부하 평가는 남아 있다. [검증 환경과 범위](VALIDATION.md#hunt-investigations-per-observed-process-hour)

최초 유효 경보는 등록한 프로세스 세대와 연결되는 원본 행이 처음 보존된 회차로 결정한다. 프로세스 생성부터의 지연은 Windows가 기록한 생성 틱과 같은 시계로 구하고, 등록 뒤 관측 구간과 원본 파일의 게시 구간은 고정밀 절전 제외 시계로도 측정한다. 등록한 시도마다 시간 제한, 확인된 회차, 프로세스 종료 결과와 다시 연 파일을 보관한다. 원본 없이 회차 통지만 남은 시도와 경보가 없던 유효 관측은 각각 기록한다. [최초 경보와 캡처 지연 측정](BENCHMARK_CORPUS.md#measure-time-to-the-first-hunt-finding-and-its-capture)

Windows 11에서 시간 제한이 서로 다른 세 번의 시도 중 두 번째가 원본을 게시했다. 이 시도의 첫 경보를 담은 관측 구간 양끝은 생성 후 1.9094880초를 가리키는 같은 시스템 틱에 속했다. 수집기 등록 후 고정밀 시계로는 0.0003–0.2673밀리초였다. 첫 번째와 세 번째 시도는 시간 초과로 남았다. [지연의 기준 시점과 측정 결과](VALIDATION.md#first-hunt-finding-and-capture-latency)

원본 생존성은 중단 전에 별도로 확보한 계획 해시와 체크포인트 해시를 기준으로 확인한다. 이미지 경로 수집기는 각 시도의 등록 승인, 실제 판독기 시작, 종료 결과를 차례로 게시한다. 복구 시 원본을 남긴 완료 시도 수를 분모로, 원본과 게시 영수증을 함께 검증한 수를 분자로 기록한다. 전체 등록 시도 수와 결과가 확인된 시도 수도 함께 남긴다. [헌트 수집 중단 후 복구](BENCHMARK_CORPUS.md#recover-a-hunt-study-after-interruption)

Windows 11 실측에서 세 시도 중 첫 번째가 완료됐고, 그 원본 한 개와 영수증 한 개를 대상 종료 후 다시 검증했다. 두 번째는 판독기 시작까지만 확인됐고 세 번째는 중단 전 마지막 체크포인트에 승인 기록이 없었다. [중단 전후 대조 결과](VALIDATION.md#hunt-evidence-after-collector-and-target-exit)

판독기가 먼저 끝나고 수집기의 종료 기록이 남지 않은 경우에는 별도 보관한 네이티브 게시 해시를 사용할 수 있다. 판독기가 직접 남긴 기록에서 시도 승인 해시, 판독기 PID·생성 FILETIME, 원래 영수증 바이트와 원본 해시의 연결을 검증한다. 이 자료로 회차별 경보와 게시 시간을 재생해도 수집기가 확인한 완료 수와 미확정 종료 상태는 그대로 유지한다. [완료 체크포인트 전 원본과 영수증 복구](BENCHMARK_CORPUS.md#recover-a-native-hunt-publication-before-collector-completion)

### 23.3. 동일 조건의 비교 실험

P09·P16의 정상 부하 비교에는 판독기 자체의 CPU·I/O·최대 작업 집합도 포함한다. 관측 실행마다 판독기 슬롯 하나를 배정하고, 종료 카운터가 남은 전체 판독기와 구간 조건을 충족한 판독기를 나누어 집계한다. 원본의 검사 시작부터 종료 확인 직전까지와 다음 검사까지의 간격을 따로 측정한다. 최장 간격은 양쪽 검사에서 같은 대상 세대를 확인했을 때만 산출하며 시각이 빠진 회차를 건너뛰지 않는다. [비용과 간격 재생](BENCHMARK_CORPUS.md#measure-reader-costs-and-scan-spacing) · [2026-12-21 검산](VALIDATION.md#reader-costs-and-scan-gaps-on-2026-12-21)

[CLR v2 시험](VALIDATION.md#clr-reader-accounting-on-2026-12-21)은 판독기 실행 시 확인한 프로세스 ID와 생성 시각을 동일한 핸들에서 얻은 종료 기록과 대조한다. 산술 작업과 판독기의 프로세스 ID는 서로 달라야 한다. 판독기 한 번의 비용은 요청 수와 관계없이 한 번만 집계한다. 이벤트를 수집하지 않은 대조군에서도 판독기 비용은 보존하고 CLR 검증은 미완료로 둔다. 이전 v1 시험은 측정하지 않은 비용을 비워 둔다.

[P09·P16의 CLR 요청 지연 비교](BENCHMARK_CORPUS.md#compare-clr-requests-with-and-without-the-reader)에서는 동일한 산술 프로그램과 이벤트 수집 조건을 유지하고 판독기 실행 여부만 바꾼다. 매 쌍에서 실행 순서를 뒤집는다. 양쪽의 JIT 시작·메서드 로드 기록과 요청 시각을 대조하고, 관측 실행에서는 실제 검사 사이에 요청이 들어갔는지도 확인한다. 조건을 충족한 쌍에서 같은 순번의 요청 왕복 시간과 선언 이벤트 사이의 시간을 각각 비교한다. 누락된 요청이나 시간 구간을 벗어난 요청이 있으면 해당 쌍의 차이를 비워 두고 [등록 건수와 제외 사유](VALIDATION.md#paired-clr-requests-on-2026-12-21)를 함께 남긴다.

[요청 대기 시간 분석](BENCHMARK_CORPUS.md#inspect-overlapping-clr-waits)은 매 요청의 예정 시각부터 실제 시작까지를 앞선 모든 요청의 왕복 구간과 대조한다. 한 요청이 여러 후속 요청과 겹치므로 개별 대기의 합과 겹치는 시간을 한 번만 센 경과 시간을 구분한다. 마감이 요청의 시작이나 종료와 같으면 해당 경계의 요청 번호를 보존한다. 선언 시각과 한 틱 이내면 선후 관계를 유보한다. [마감 시점의 상태](VALIDATION.md#overlapping-clr-waits-on-2026-12-21)로 스레드가 늦게 실행된 원인이나 판독기의 영향을 단정하지 않는다.

[작업자 시각을 기록하는 대조 시험](BENCHMARK_CORPUS.md#measure-clr-worker-intervals)에서는 양쪽 실행 모두 작업자가 명령을 읽은 직후와 누적 합을 갱신한 직후에 QPC를 읽는다. 컨트롤러의 요청 구간 안에 두 시각이 있어야 한다. 같은 순번의 JIT 시작과 메서드 로드가 그 사이에 있는지 원본 ETL로 확인한다. 경계가 한 틱 이내여서 순서가 불확실하면 앞뒤 대조 요청을 포함해 해당 쌍의 차이를 비워 둔다. [결과 준비부터 응답 확인까지의 시간](VALIDATION.md#clr-worker-intervals-on-2026-12-21)에는 출력 형식 변환과 파이프 입출력, 컨트롤러가 시각을 기록하기까지의 대기가 포함된다. 이 값만으로 전송 비용을 추정하지 않는다.

게임 데모의 이전 로그 형식도 등록된 파일명으로 원본과 해시를 확인한 다음 각 출력의 역할을 연결한다. 한 시험 안에서 두 형식을 섞을 수 없다. 수집 중에는 원본을 읽어 해시를 계산할 수 있지만, 재생할 때 등록한 해시가 `null`이면 검증을 거절한다. [2026-12-21 이전 형식 재검증](VALIDATION.md#timedemo-log-compatibility-on-2026-12-21)

T30에서 정상 게임·CLR JIT·보안 제품 부하를 다시 평가할 때는 작업 종류와 등록 시점의 시험 해시를 순서대로 지정한다. 판독기는 원본에서 각 시험의 결과를 다시 만들고 같은 실행이나 네이티브 관측을 중복 사용한 목록을 거절한다. 원본을 찾을 수 없는 시험도 분모에 남긴다. 게시된 관측, 구간 조건을 충족한 관측, 비용을 비교할 수 있는 쌍을 구분한다. CLR 요청 수와 프로세스 관측 시간, 보안 제품의 검사 요청 클라이언트 관측 시간을 따로 표시한다. [일괄 재생 방법](BENCHMARK_CORPUS.md#recheck-game-clr-and-defender-studies) · [2026-12-21 재검증](VALIDATION.md#workload-coverage-on-2026-12-21)

[CLR 대조 시험의 일괄 재생](BENCHMARK_CORPUS.md#recheck-paired-clr-studies-in-a-workload-list)은 개별 시험과 같은 판독기로 원본을 다시 검증한다. 쌍마다 판독기 실행은 한 번이다. 기준 실행에서 마감을 넘기면 쌍별 차이는 비워 두되 관측 실행이 충족한 조건과 관측 시간은 보존한다. 요청 건수는 양쪽에서 따로 세고 같은 순번의 비교 건수는 쌍마다 한 번 센다. 개별 시험과 대조 시험 사이에 같은 세션이나 원본이 중복되면 목록 전체를 거부한다. [검산 결과](VALIDATION.md#paired-clr-workload-coverage-on-2026-12-21)는 의도적으로 지연한 시험과 용량 시험을 포함하므로 일반적인 마감 준수율로 사용하지 않는다.

[CLR 대조 시험의 체크포인트](BENCHMARK_CORPUS.md#replay-a-clr-checkpoint-after-interruption)는 첫 작업자를 시작하기 전에 계획을 고정한다. 이후 작업자의 준비 응답과 실행 파일·프로세스 세대를 확인한 시점, 각 실행 결과를 저장한 시점마다 새 파일을 게시해 순번과 해시를 별도 로그에 기록한다. 재생 시 선택한 순번까지 저장이 끝난 실행만 원본과 대조한다. 준비 확인과 미시작은 해당 시점의 상태이며, 그 이후 중단되기까지의 동작은 추정하지 않는다. 마지막 체크포인트까지 남아 있어도 최종 게시 여부는 별도로 검증한다. [중단 대조 결과](VALIDATION.md#clr-checkpoint-replay-on-2026-12-21)

T30의 [CLR 관측 복구](BENCHMARK_CORPUS.md#recover-a-native-clr-publication)는 관측 실행의 작업자 준비 체크포인트 해시를 판독기에 전달한다. 판독기는 원본과 영수증을 저장하고 별도 위치에 해시를 남긴 뒤 수집기에 응답한다. 수집기가 그 사이 종료되면 해당 해시로 게시된 관측을 검증할 수 있다. 수집기가 따로 보관한 시작 기록을 대조한 경우에만 판독기 프로세스 세대를 확인한 것으로 표시한다. 실행 종료와 요청별 결과는 여전히 미확정이며, 해당 관측은 일괄 재생 비용과 대조 쌍 수에 포함하지 않는다. [게시 후 중단 검증](VALIDATION.md#native-clr-publication-recovery-on-2026-12-21)

[CLR 요청별 진행 기록](BENCHMARK_CORPUS.md#recover-clr-replies-and-reader-exit-costs)을 계획에 등록하면 수집기는 각 응답의 누적 합과 요청 시각을 검증한 뒤 해당 실행에 누적한 기록의 줄 수와 해시를 외부 로그에 남긴다. 관측 실행에서는 판독기 종료를 확인한 핸들로 CPU·입출력·최대 작업 집합을 읽고, 표준 출력을 처리하기 전에 종료 기록을 남긴다. 재생 시 응답과 종료 기록을 구분해 계산한다. 판독기가 게시한 관측도 함께 지정하면 첫 검사와 요청 순서, 프로세스 세대, 종료 상태와 시각의 일치 여부를 확인한다. 기록을 저장하는 시간도 부하에 영향을 줄 수 있으므로 측정 조건을 구분한다. 진행 기록만으로 JIT 이벤트나 대조 쌍의 적격성을 확정할 수 없다. [응답과 종료 시점별 검증](VALIDATION.md#clr-replies-and-reader-exits-on-2026-12-21)

[진행 기록 비용 비교](BENCHMARK_CORPUS.md#measure-clr-progress-recording-costs)는 네 쌍마다 두 번째와 세 번째 쌍에만 기록을 배정한다. 같은 산술 실행 파일과 판독기 실행 순서를 유지한 채 같은 순번의 요청을 대조한다. 양쪽 모두 판독기 종료를 기다린 다음 표준 출력을 읽는다. 수집기가 응답 및 종료 기록을 처리한 시간, 예정 시각부터 요청을 보내기까지의 지연, 요청부터 응답까지의 시간과 판독기 비용을 따로 집계한다. 양쪽 원본이 확인된 위치와 양쪽 모두 적격인 위치를 구분해 마감 초과가 통계에서 빠지지 않도록 한다. [한 호스트에서 두 요청 간격을 비교한 결과](VALIDATION.md#clr-progress-recording-costs-on-2026-12-21)

T30의 정상 보안 제품 비교는 Microsoft Defender Antivirus에 같은 CSV 묶음의 사용자 지정 검사를 요청한다. 시작·완료 이벤트의 검사 ID와 대상 폴더를 원본 EVTX에서 확인하고, 그 구간에 검사 요청 클라이언트를 관측한 실행을 기준 실행과 짝짓는다. 서비스 엔진의 CPU·I/O·작업 집합은 Windows 성능 카운터에서, 클라이언트와 관측기의 비용은 각 프로세스에서 측정한다. 관측 시간 초과·서비스 중단·정의 버전 변경·원본 누락은 등록한 분모에 남기고 지표별로 비교할 수 있었던 쌍 수를 표시한다. [측정 방법](BENCHMARK_CORPUS.md#measure-image-path-hunt-cost-during-a-defender-custom-scan) · [검증 결과](VALIDATION.md#paired-microsoft-defender-custom-scans)

각 실행은 자체 생성한 폴더가 Defender 검사 제외 대상인지 기록한다. 제외가 확인되면 완료 이벤트가 있어도 비용 비교와 사건률 계산에서 뺀다. v2 계획은 ZIP과 같은 문서의 개별 CSV 파일을 함께 등록해 두 형태의 원본을 재생할 수 있다.

v3 계획에서는 검사 클라이언트가 열린 뒤 같은 Defender 서비스 세대의 누적 읽기 바이트가 증가하면 시작 이벤트가 전달되기 전에도 관측을 시작할 수 있다. 서비스의 다른 작업도 이 카운터를 바꿀 수 있으므로, 비용과 사건률에는 원본 EVTX의 검사 구간 안에서 끝난 관측만 포함한다.

T30의 정상 게임 비교는 Freedoom Phase 2의 같은 두 플레이어 데모를 소프트웨어 렌더러로 반복 재생한다. 기준 실행과 이미지 경로 헌트를 켠 실행의 순서를 번갈아 배치한다. 각 실행에서 원본의 5,444틱을 완주했는지 확인하고, 헌트가 렌더링 시작 뒤 게임 종료 전에 끝났음을 확인한 쌍에서 게임의 소요 시간·CPU·작업 집합·I/O 차이를 구한다. 판독기의 비용과 실제 관측 시간도 따로 기록한다. 장시간 대화형 플레이와 화면 갱신 지연은 후속 측정 범위다. [실행 방법](BENCHMARK_CORPUS.md#measure-image-path-hunt-cost-during-a-freedoom-timedemo) · [검증 결과](VALIDATION.md#paired-freedoom-timedemo-cost)

정상 속도 재생에서는 게임이 렌더링을 보고한 뒤에도 해당 프로세스가 살아 있는 구간을 정한다. 프레임 제출은 프로세스 ID·스왑 체인·원시 QPC로 Windows 원본 이벤트와 대조하고, 같은 스왑 체인에서 양쪽 제출이 모두 구간 안에 있는 간격을 집계한다. Windows Server의 예비 재생에서는 10초 동안 제출 간격 349개를 확인했다. 같은 데모의 SDL 더미 렌더러에서는 DXGI·D3D9 제출 이벤트가 관측되지 않아 간격을 산출할 수 없었다. [프레임 제출 원본과 대조군](VALIDATION.md#frame-submissions-during-paced-freedoom-playback)

T30의 짝비교는 같은 데모에서 헌트를 켠 실행과 끈 실행의 순서를 번갈아 배치한다. SDL이 실제 선택한 렌더러를 게임 로그에서 확인하고, ETL의 시작·종료 표식 사이에 고정한 구간에서 프레임을 대조한다. 관측 실행은 같은 게임 세대에 대한 네이티브 판독기가 구간 안에서 끝나야 한다. 표시 지연은 PresentMon이 해당 프레임에 연결한 시각이 Windows 원본 VSync·HSync 이벤트 한 건과 일치할 때 집계한다. 두 지표의 유효 쌍 수를 따로 기록하고 표본이 없으면 값을 비운다. [수집과 재생 방법](BENCHMARK_CORPUS.md#compare-paced-freedoom-frames-with-and-without-an-image-path-hunt) · [관측 결과](VALIDATION.md#paired-image-path-hunts-during-paced-freedoom)

2026-12-07 Windows Server 2025의 Direct3D 11 비교에서는 등록한 2쌍 모두에서 제출 간격을 얻었다. 네 실행의 15초 구간에서 총 2,096개 간격을 대조했고, 헌트를 켠 경우와 끈 경우의 중앙값 차이는 두 쌍의 중앙값으로 +0.043475ms였다. 표시 시각이 확인된 쌍은 0/2였다. 실제 모니터에서의 표시 지연과 장시간 대화형 플레이는 후속 측정 범위다.

여러 맵을 비교할 때는 게임 프로세스 하나에서 원본 데모 네 개를 이어 재생한다. 각 맵의 진입 로그를 처음 읽은 시점과 직전 읽기 시점으로 진입 시각의 범위를 정한다. 같은 게임 세대에서 진입 때마다 CPU·I/O·작업 집합을 읽고 종료 핸들과 대조한다. 각 맵 사이에 네이티브 검사가 한 번 이상 온전히 들어간 쌍에서 시간과 비용을 비교한다. 맵별 프레임 비교에는 해당 관측 구간 안의 검사도 필요하다. 중단된 실행은 수집 중 출력한 체크포인트 해시로 복원한다. [수집·재생 절차](BENCHMARK_CORPUS.md#compare-an-image-path-hunt-across-successive-freedoom-maps)

2026-12-07 Windows Server 2025 최종 실측에서 두 쌍 모두 MAP03으로 돌아왔다. 맵별 12초 구간 8쌍에서 제출 간격 6,723개를 확인했다. 관측 실행의 네이티브 검사 90회에서 검증된 관측 시간은 880.0728871 프로세스초였고 연결된 조사는 0건이었다. 표시 동기를 확인한 맵 구간은 0/8이었다. 별도의 Windows 11 시험에서는 그래픽 세션 네 건이 거부된 뒤에도 게임 두 개가 예정된 맵까지 진행해 프로세스 비용 한 쌍을 비교할 수 있었다. [다중 맵 실측과 중단 검증](VALIDATION.md#image-path-hunts-across-successive-freedoom-maps)

2026-12-07 Windows 11에서 기준 게임과 이미지 경로 헌트를 켠 게임이 맵 네 개를 반복 재생해 각각 맵 진입 31회를 기록했다. 첫 진입부터 마지막 진입까지 경과 시간 하한은 각각 3,782.404초와 3,807.830초였다. 판독기는 64회 검사했고 검증된 관측 시간은 3,594.7669934 프로세스초, 연결된 조사는 0건이었다. 30개 구간 중 마지막 MAP10→MAP22에는 검사가 없어 사전 등록 조건을 충족한 쌍은 0/1이었다. 이 표본에서는 헌트가 게임의 성능에 미친 차이를 산출할 수 없다. [장시간 순회 실측](VALIDATION.md#one-hour-software-rendered-rotation-on-windows-11)

같은 날 별도로 등록한 시험에서는 검사 사이에 59초씩 기다렸고 관측 게임을 먼저 실행했다. 각 게임은 맵에 31번 진입했고 첫 진입부터 마지막 진입까지 한 시간 넘게 걸렸다. 관측 게임의 30개 구간 모두에 검사가 들어갔고, 총 64회에 걸쳐 검증한 3,721.1180117 프로세스초 동안 연결된 조사는 0건이었다. 관측 게임은 기준 게임보다 23.805~23.937초 더 걸렸다. 공유 호스트에서 소프트웨어 렌더러로 재생한 한 쌍의 측정값이다. [시간·CPU 차이와 원본 재검증](VALIDATION.md#one-hour-confirmation-with-59-second-sampling)

dump 분석은 같은 dump와 같은 hole map, 동일 symbol/reference 조건으로 비교한다. live 도구는 완전히 같은 순간을 읽을 수 없으므로 재현 가능한 소유 workload나 고정 VM checkpoint·시나리오를 반복하고 그 비동시성 한계를 기록한다.

저장 ETL 판독 비용은 두 제품 빌드에 같은 원본과 명령을 주고 실행 순서를 교대해 측정한다. 원본을 읽는 동안 두 실행 파일과 ETL을 고정하고, Windows 판독기의 전체 레코드·버퍼 수와 등록한 이벤트 종류별 건수를 대조한다. 두 빌드가 모두 일치한 쌍에서 전체 경과 시간과 프로세스의 사용자·커널 CPU 시간 차이를 계산한다. 실행 실패, 시간 초과, 지원하지 않는 이벤트 종류도 원래 분모에 남긴다. [두 제품 빌드의 ETL 비교](BENCHMARK_CORPUS.md#compare-two-knlivedbg-builds-on-the-same-etl)

2026-12-03(KST) Windows 11 x64에서 `a4bc8da`와 `72a287a`의 Release 빌드를 비교했다. 두 차례 시험에서 각각 원본 3건의 10쌍을 측정했고, 실패·지원 범위 대조군 8쌍은 시간 차이 없이 남겼다. 스케줄러 ETL의 877,318개 레코드는 두 빌드와 Windows 판독기에서 일치했다. 이 파일에서 후보의 경과 시간 중앙값 차이는 첫 시험의 +7.58855 ms에서 재시험의 −187.8331 ms로 방향이 바뀌었다. 같은 파일에서 확인한 판독 정확도와 실행 시간의 변동을 각각 기록한다. [빌드별 판독 시간과 대조군](VALIDATION.md#two-product-builds-reading-the-same-etl-on-2026-12-03)

두 빌드의 비교를 사전 등록하면 원본·판독기 해시와 실행 순서, 파일별 반복 횟수가 첫 실행 전에 정해진다. 같은 날 10개 슬롯에 등록한 20쌍 중 완전한 ETL 두 건의 4쌍에서 시간 차이를 구했다. 첫 판독 직후와 보관 파일 작성 직후에 수집기를 각각 종료했을 때 두 슬롯 모두 시작 영수증을 유지했다. 실행하지 않은 슬롯과 잘린 ETL도 전체 분모에 남았다. 재생 시 파일별 측정값을 제공하고, 개발용·보류 표본을 등록하면 두 집단의 측정 가능 비율을 각각 집계한다. [사전 등록과 중단 시험](VALIDATION.md#interrupted-registered-build-comparisons-on-2026-12-03)

2026-12-03(KST) Windows Server 2025에서 §17.3의 NTFS 디렉터리 작업을 검증했다. 첫 시험은 세 번째 캡처에서 중단됐고, 이후 두 시험은 각각 16개 조건의 기준·후보 17쌍을 원본 34건으로 비교했다. 최종 시험에서 기본 알림 API·이벤트 완료·슬롯 1·스택 수집 끔 조건을 두 번 반복했을 때, 후보의 차단 시간은 중앙값 6.4127 ms 줄고 CPU 배정 대기는 3.0 µs 늘었다. 직전 시험의 같은 조건에서는 CPU 배정 대기가 3.1 µs 줄었다. 이 표본으로 제품 빌드 간 회귀 여부는 판정할 수 없다. [시험별 측정값과 누락 처리](VALIDATION.md#paired-comparisons-of-retained-directory-waits)

같은 날 Windows Server 2025에서 `be94ac9`와 `166919c`의 Release 빌드가 각각 같은 NTFS 작업을 발행했다. 원본 36건 중 한 건에서 ETW 이벤트 2건이 손실됐다. 그 쌍은 시간 차이를 비워 두고 같은 조건을 다시 수집해 전체 18쌍 중 17쌍, 16개 조건에서 비교값을 얻었다. 기본 알림·이벤트 완료·슬롯 1·스택 수집 끔 조건의 두 쌍에서 후보의 차단 시간은 한 번 늘고 한 번 줄었다. 차이의 중앙값은 −7.24595 ms였다. CPU 배정 대기는 두 번 모두 늘었고 차이의 중앙값은 +2.25 µs였다. 후보에서 보정한 결과 시각은 이 대기가 끝난 뒤에 기록된다. [두 빌드의 원본과 검증 기록](VALIDATION.md#comparing-two-live-directory-issuers)

라이브 NTFS 비교를 사전 등록할 때는 두 빌드와 공통 판독기·어댑터의 해시, 쌍별 작업 조건과 실행 순서를 첫 수집 전에 고정한다. 각 역할의 시작 영수증에는 해당 실행의 ETW 세션 ID가 들어간다. 첫 역할의 완료 영수증을 저장한 뒤 다음 역할을 시작한다. 스냅샷은 시작되지 않은 역할과 완료 영수증을 받기 전에 중단된 역할을 각각 보존한다. 이전 스냅샷을 재생하면 당시 확보한 원본에서만 시간 차이를 구한다. [라이브 비교 사전 등록과 재생](COMMAND_REFERENCE.md#register-live-ntfs-wait-pairs-before-capture)

2026-12-03(KST) Windows Server 2025에서 등록한 7쌍 중 3쌍의 대기 시간을 비교했다. 첫 쌍의 차단 시간과 준비 큐 시간 차이는 네이티브 저널과 Microsoft TraceProcessor의 CPU 레코드에서 각각 다시 계산해 일치를 확인했다. 수집기 종료 후에도 실행 중이던 ETW 세션은 소유 정보를 대조해 정리했다. 커널 추적 권한이 없던 Windows 11에서는 7쌍 모두 측정 불가로 남았다. [수집 중단과 재생 검증](VALIDATION.md#registered-live-ntfs-wait-pairs)

각 도구의 기본 모드와 튜닝 모드를 따로 기록한다. KnLiveDbg만 exact game manifest를 가진 경우 비교 조건에 명시하고, generic mode와 game-assisted mode를 나누어 평가한다. 외부 도구가 다른 정의의 경고를 출력하면 그대로 FP/FN으로 변환하지 말고 task별 adjudication을 수행한다.

### 23.4. 최고 수준을 주장하기 전 필요한 증거

“모든 kernel object를 지원”은 타입 조회 명령이 있다는 말로 달성되지 않는다. D01–D22의 각 영역에 대해 backend·build·security state별 지원 단계와 실제 회귀 증거가 있어야 한다.

“은닉 코드 탐지가 더 낫다”는 주장에는 헤더 없는 영역, 정상 이미지 변경, callback 제거, data-only, 짧은 실행, 보호된 target, 모든 view가 함께 조작되는 사례에서의 성공·실패가 포함되어야 한다. 관측하지 못한 종류를 평가에서 삭제해 순위를 만들지 않는다.

가장 현실적인 첫 우위는 특정 task에서 입증한다. 예를 들어 **선택된 Windows/게임 환경에서 라이브 이미지 변형과 kernel↔user 참조를 발견하고, target 종료 뒤에도 원래 증거·정책으로 재현하는 조사 성공률**이다. 이 성과를 확보한 뒤 영역을 확장한다.

<a id="s24"></a>
## 24. 우선 실행 순서와 완료 조건

### Gate 0 — 정확한 분모와 안전한 반복 관측

P01, P04, P14의 기본 경계, P16 측정 기반을 먼저 적용한다. 기존 capability·주소 descriptor·write-off를 유지하면서 hiddenproc 후보 재방문, 문서 drift, target/source identity와 미검증 분모를 고친다.

**종료 조건:** 257·1,025 후보의 고정·변동 집합에서 starvation이 없고, 실제 source·정책 거부·실패가 모두 설명되며, 문서·capability가 같은 계약을 가리킨다.

### Gate 1 — 하나의 라이브 보안 판정을 완전히 재생

VS1을 기준으로 P02→P03→P06의 최소 경로를 연결한다. 읽기부터 reference·normalization·claim까지 보존한다. 모든 scanner를 한 번에 이관하지 말고 이미지 변경 한 종류를 실제 end-to-end로 끝낸다.

**종료 조건:** 승인된 자체 프로세스 또는 드라이버의 변경을 live로 수집한 뒤 원본을 종료·제거해도 offline replay가 원래 scoped claim을 재현한다. 실패·중단 사례는 partial로 재현되고, 정상 ASLR/loader 변화가 변형으로 오판되지 않는다.

### Gate 2 — 커널·사용자·객체 관계와 I/O 진단

VS2·VS3에 P05·P07·P08·P10·P13을 연결한다. 익명 실행 영역, 실제 typed 참조, driver/device/process 관계, pending I/O와 wait 상태를 동일 target/time 계약으로 묶는다.

**종료 조건:** 모든 중요한 graph edge에 원본과 수명 제약이 있고, 주소 재사용·다른 VM·다른 시점의 거짓 연결을 거부한다. 코드 참조를 실행으로 표시하지 않으며, I/O 완료 미관측과 실제 완료가 구분된다.

### Gate 3 — 필요한 사건만 실제 실행으로 보강

VS4와 정적 분석이 부족한 사건에서 P11·P12를 적용한다. raw decoder·producer의 실제 환경 검증과 code version 대응을 먼저 확보한다.

**종료 조건:** imported trace claim과 검증된 live execution이 구분되고, loss·code remap·시계 충돌에서 과도한 실행·writer 주장을 하지 않는다. unsupported VBS/CPU 조합을 정상 성공으로 숨기지 않는다.

### Gate 4 — 독립 평가와 운영 준비

P09·P15·P16을 통합해 정상 게임·JIT·보안 제품 부하와 heldout 실표본에서 성능과 조사 품질을 측정한다. TLS·principal·durable operation·evidence retention과 안전한 업그레이드까지 검증한다.

2026-12-21 KST 기준 P14·P16의 [MCP 비공개 작업 기록 업그레이드 시험](VALIDATION.md#private-mcp-journal-upgrades-on-2026-12-21)은 같은 호스트에서 두 이전 버전이 저장한 기록을 현행 원장과 저장소로 검증한다. 실행 승인 전 중단과 승인 이후 반환 미확인을 구분하고, 기록의 소유 범위·승인 권한·비용을 비교한다. 새 기록 저장이 실패한 뒤에도 이전 기록을 다시 열 수 있어야 한다.

T28의 [MCP 패키지 교체 시험](VALIDATION.md#mcp-package-replacement-on-2026-12-21)은 두 개발판의 컨트롤러와 MCP 도구를 시험용 ZIP으로 묶어 [설치 폴더를 교체](MCP_SERVER_DESIGN.ko.md#컨트롤러-폴더-교체)한다. 저널은 설치 폴더 밖의 원래 위치에 유지한다. 폴더 전환에 실패하면 이전 판독기로 복구하고, 정상 전환 후 새 작업을 기록한 뒤에도 두 판독기로 소유 권한과 영수증을 다시 확인한다. 정식 배포 ZIP 두 개의 교체와 저장 중 전원 차단, 호스트 간 HTTPS 복구는 별도 검증 대상으로 남는다.

T28의 [저장 중단 시험](VALIDATION.md#mcp-journal-publication-on-2026-12-21)은 접수, 실행 승인, 취소, 세 종류의 엔진 반환을 저장할 때 프로세스를 종료한다. 임시 파일을 일부만 쓴 시점과 전체를 플러시한 시점에는 기존 파일이 기준이다. 교체에 성공한 뒤에는 원장에 성공을 알리기 전이라도 새 파일의 내용을 복구한다. [복구 절차](MCP_SERVER_DESIGN.ko.md#저장-도중-프로세스가-종료된-경우)에서는 실행 승인만 남은 작업과 엔진이 결과 미확정을 반환한 작업을 구분한다. 이 시험은 Windows 한 호스트에서 프로세스가 종료된 경우만 다룬다.

T28의 [첫 응답 유실 시험](VALIDATION.md#mcp-query-reservations-on-2026-12-21)은 현재 `main`의 저널 기반 조회를 다룬다. 증거와 작업 기록을 모두 읽을 수 있는 주체는 [작업 ID를 미리 예약](MCP_SERVER_DESIGN.ko.md#조회-전에-작업-id-예약하기)하고 `timeline.query`에 한 번 사용할 수 있다. 접수 뒤 연결이 끊기면 저장한 ID로 `operations.get`을 호출한다. 실행 승인만 남은 경우 결과를 미확정으로 유지한다. 동일 ID의 중복 요청은 재실행하지 않으며, 조회 기록이 없다는 사실로 미실행을 단정하지 않는다.

**종료 조건:** 기능 데모가 아니라 원본 artifact·binary/config hash·오류/비관측·알림 부담·독립 truth를 가진 평가 자료가 존재한다. 사용자에게는 해당 범위의 강점과 미지원 영역을 함께 공개한다.

### 이번 다음 변경 묶음의 권고

바로 다음 구현 묶음은 **후보 확인 공정성 → read receipt recorder → 라이브 image recipe → 원본 소멸 후 replay 검증**으로 정하는 것이 좋다. 이 네 가지가 완료되면 기반 클래스가 추가됐다는 수준을 넘어, 실제 은닉 코드 조사 결과를 믿고 재검증할 수 있는 제품 경로가 생긴다.

<a id="s25"></a>
## 25. 최종 권고

최신 main은 이전 설계의 방향을 상당 부분 반영했다. 특히 정확한 범위·정체성·저장된 원본·정책별 재생·기본 write-off를 분리한 것은 계속 발전시켜야 할 강점이다. 이제 부족한 부분을 단순히 “source abstraction 추가”, “graph 추가”, “replay 추가”로 다시 쓰는 것은 프로젝트 진전에 도움이 되지 않는다. [R03] [R05]

앞으로의 핵심은 다음 세 문장을 실제 기능으로 만드는 것이다.

**무엇이 존재하는가:** 코드·객체·매핑·등록·요청을 올바른 대상과 수명으로 발견한다.

**무엇이 일어났는가:** 실제 관측한 변화·실행·I/O와 단순 참조·가설을 구분하고, 보지 못한 구간을 보존한다.

**왜 그렇게 판단하는가:** 모든 중요한 결론을 원본 바이트·타입·시간·참조 파일·정책으로 다시 검증할 수 있게 한다.

이 방향에서 “세계 최고”는 기능 이름이나 자체 테스트 수가 아니라, **어려운 은닉·장애 사례에서 올바른 증거를 남기고 원인을 좁히며, 정상 동작을 오판하지 않고, 다른 분석가가 같은 결론을 재현하는 능력**으로 평가해야 한다.

넓은 커널 분석 범위와 깊은 보안 탐지는 서로 경쟁하는 목표가 아니다. 객체 수명·메모리·I/O·스케줄링을 정확히 이해할수록 악성 변경과 정상 현상을 더 잘 구별할 수 있다. 현재의 기반을 네 가지 완결 조사 경로로 묶는 것이 다음 단계의 가장 높은 우선순위다.

---

<a id="appendix-a"></a>
## 부록 A. 이번 독립 테스트의 방법과 결과

### A.1. 수행 범위

이번 작업에서 Windows 드라이버를 실행하지는 않았다. 다음 두 검사는 Linux 컨테이너에서 수행한 제한된 독립 검사다. 저장소의 기존 self-test 결과와 합산하지 않는다.

| 검사 | 사용한 대상 | 결과 | 입증하지 않는 것 |
|---|---|---|---|
| 주소 판정 경계 | 현 HEAD의 정확한 `AddressSpaceDescriptor.h` | **41 passed / 0 failed** | 실제 Windows LA57, mapping validity, kernel security state |
| 후보 선택 모델 | 현 `HiddenProcessScanner::Scan`에서 도출한 PID 정렬·128개 제한 | **257개 중 128개 선택, 129개 미선택**, 10회 반복 | 실제 Windows 후보 생성, scanner 전체 runtime 결과 |

주소 헤더는 Git blob hash를 계산해 연결된 저장소의 blob과 일치함을 확인했다.

```text
Git blob SHA-1:
aa45996a7ce20dbffe1772f7e72e0948104044d8

Repository revision:
16c34da0e8e66a0d5f1d39ed54b1cd69d89765c3

Path:
user/AddressSpaceDescriptor.h
```

### A.2. 주소 경계 테스트 재현

해당 리비전의 헤더와 아래 코드를 같은 디렉터리에 놓고 테스트할 수 있다. 현재 portable 계약에서 pointer width 4는 지원하지 않으므로 그 입력이 거절되는 것을 확인한다. 이것을 WOW64 프로세스 전체의 미지원 선언으로 확대하지 않는다.

```bash
g++ -std=c++17 -Wall -Wextra -Werror address_test.cpp -o address_test
./address_test
```

실제 출력:

```json
{"scope":"exact_portable_header_boundary_tests","passed":41,"failed":0,"windows_runtime_tested":false}
```

독립 테스트 코드:

```cpp
#include "AddressSpaceDescriptor.h"
#include <iostream>
#include <string>

int main()
{
    int passed = 0;
    int failed = 0;
    auto check = [&](bool ok, const std::string& name)
    {
        if (ok)
        {
            ++passed;
        }
        else
        {
            ++failed;
            std::cerr << "FAIL " << name << '\n';
        }
    };
    for (uint32_t levels : {4u, 5u})
    {
        auto s = AddressSpaceDescriptor::FromPagingLevels(levels);
        const auto sign = uint64_t{1} << (s.VirtualAddressBits - 1);
        const auto high = ~(sign - 1);
        const auto label = std::to_string(levels);
        check(s.Valid(), label + " valid");
        check(!s.LegacyAssumed, label + " declared");
        check(s.Canonical(0), label + " zero");
        check(s.Canonical(sign - 1), label + " last user");
        check(!s.Canonical(sign), label + " lower hole");
        check(!s.Canonical(high - 1), label + " upper hole");
        check(s.Canonical(high), label + " first kernel");
        check(s.UserRange(sign - 4096, 4096), label + " user last page");
        check(!s.UserRange(sign - 4095, 4096), label + " user crosses hole");
        check(s.KernelRange(high, 4096), label + " kernel first page");
        check(!s.KernelRange(high - 1, 2), label + " kernel crosses hole");
        check(!s.KernelRange(UINT64_MAX, 2), label + " overflow");
        check(s.KernelRange(UINT64_MAX, 1), label + " final byte");
        check(!s.UserRange(0x10000, 0), label + " empty");
        s.UserMaximum = 0x7ffff;
        check(s.UserRange(0x7f000, 0x1000), label + " policy user accept");
        check(!s.UserRange(0x80000, 1), label + " policy user reject");
        s.KernelMinimum = high + 4096;
        check(!s.KernelRange(high, 1), label + " policy kernel reject");
        check(s.KernelRange(high + 4096, 1), label + " policy kernel accept");
    }
    check(!AddressSpaceDescriptor::FromPagingLevels(0).Valid(), "unknown paging");
    auto legacy = AddressSpaceDescriptor{};
    check(legacy.Valid() && legacy.LegacyAssumed, "explicit legacy");
    legacy.VirtualAddressBits = 57;
    check(!legacy.Valid(), "legacy LA57 rejection");
    auto invalid = AddressSpaceDescriptor::FromPagingLevels(4);
    invalid.PointerBytes = 4;
    check(!invalid.Valid(), "unsupported pointer width");
    invalid.PointerBytes = 8;
    invalid.PhysicalAddressBits = 53;
    check(!invalid.Valid(), "invalid physical width");
    std::cout << "{\"scope\":\"exact_portable_header_boundary_tests\",\"passed\":" << passed
              << ",\"failed\":" << failed << ",\"windows_runtime_tested\":false}" << '\n';
    return failed == 0 ? 0 : 1;
}
```

### A.3. 고정 후보 선택 모델

다음 코드는 확인된 정책의 선택 부분만 모델링한다. kernel read·fresh inventory·deadline·process 종료는 모사하지 않는다. 따라서 실제 결함의 host 재현이 아니라, **고정 접두부 선택에 재개 상태가 없을 때 진행되지 않는 후보가 생김**을 보여 준다.

```python
candidates = list(range(257))
ever_selected = set()

for _ in range(10):
    for index, candidate in enumerate(candidates):
        if index >= 128:
            continue
        ever_selected.add(candidate)

assert len(ever_selected) == 128
assert len(set(candidates) - ever_selected) == 129
```

실제 저장한 결과:

```json
{
  "scope": "source_derived_stable_candidate_selection_model",
  "candidate_count": 257,
  "passes": 10,
  "per_pass_limit": 128,
  "ever_qualified": 128,
  "never_qualified": 129,
  "deadline_simulated": false,
  "windows_runtime_tested": false
}
```

후속 PR에서는 이 모델만으로 수정을 검증하지 말고 실제 selection helper를 분리해 동일한 테스트와 process generation·비교-window 예산 테스트를 적용해야 한다.

<a id="appendix-b"></a>
## 부록 B. 검토 범위와 근거 관리

### B.1. 이번 검토에서 집중한 범위

최신 main의 architecture·roadmap·validation·coverage·MCP·AI·corpus 문서와 관측 소스·주소 판정·숨은 프로세스 확인·hunting admission·이미지 recipe·증거 graph·capability 구현을 읽었다. 이전 커밋과의 비교는 변경 방향을 파악하는 데 사용했으며, 후속 설계는 최근 diff뿐 아니라 기존 전체 collector 구조와 현재 end-to-end 제약을 대상으로 했다.

소스는 연결된 GitHub를 통해 고정 리비전으로 읽었다. 전체 저장소를 clone하여 모든 translation unit을 컴파일하거나 모든 코드를 행 단위로 감사한 작업은 아니다. 일부 큰 파일은 관련 함수와 인터페이스 범위를 읽었다. 따라서 이 문서는 전체 소스의 무결점 보증이나 종합 취약점 감사 보고서가 아니다.

### B.2. 사실·기록·추론·제안의 구분

| 표기·맥락 | 의미 |
|---|---|
| 확인한 구현 | 이번에 읽은 소스 또는 공개 계약에서 확인한 기능과 조건 |
| 저장소의 실측 기록 | 특정 날짜·EXE/SYS·환경의 작성자 기록. 이번에 재실행한 결과 아님 |
| 이번 독립 검사 | 부록 A의 제한된 코드·모델 실행 |
| 코드에서 도출한 위험 | 특정 입력·상태 조건에서 소스상 발생할 수 있는 문제. 실환경 재현과 구분 |
| 신규 설계·제안 계약 | 앞으로 추가하거나 통합할 내용. 현재 공개 CLI/API라고 주장하지 않음 |
| 미확인·unsupported | 근거 또는 권한·backend가 부족한 영역. 정상 또는 안전으로 간주하지 않음 |

### B.3. 증거 원장에 추가할 메타데이터

각 연구·외부 도구·비교 결과에는 publisher, URL, 게시일, 확인일, artifact/version/hash, 원래 주장 범위, 재현 여부, 영향을 주는 package·rule, support contract와의 관계를 기록하도록 권한다.

문서 refresh가 runtime validation을 갱신하지 않게 한다. 기존 release와 development의 테스트 hash·scope 구분은 유지한다. 특히 2026-10-30 process source checkpoint는 실제 Win32 source 대조를 포함하지만 driver load나 protected target·live native fallback을 검증한 기록은 아니다. [R04]

<a id="appendix-c"></a>
## 부록 C. 신규 계약 예시

아래는 **설계 예시**이며 현재 KnLiveDbg가 받아들이는 schema나 실행 명령이 아니다. 이름과 필드는 실제 ABI 검토 후 확정한다.

### C.1. 관측 receipt

```json
{
  "schema": "proposal.observation_receipt.v2",
  "operation_id": "op-example",
  "target_id": "target-example",
  "source_connection_id": "source-example",
  "address_space_id": "as-example",
  "address_shape": {
    "virtual_address_bits": 48,
    "subject_pointer_bytes": 8,
    "physical_address_bits": null
  },
  "range": {"address": "65536", "length": "4096"},
  "capture_interval": {
    "clock_domain": "collector-boot-example-monotonic",
    "begin": "120000",
    "end": "120003"
  },
  "status": {"domain": "win32", "raw": "0", "state": "complete"},
  "consistency": "handle_bound_single_read",
  "identity_revalidated": true,
  "mapping_lifetime_bound": false,
  "side_effects_possible": true,
  "spans": [
    {"offset": "0", "length": "4096", "state": "valid", "artifact_ref": "example-only"}
  ],
  "fallback_from": null,
  "execution_observed": false
}
```

identity 재확인이 true여도 mapping lifetime은 false일 수 있다. 이 예시는 hash·artifact의 실제 값이 없으므로 증거 파일로 import할 수 있는 유효 publication이 아니다.

### C.2. 주장 계약

```yaml
schema: proposal.claim_policy.v1
claim: observed_callback_references_modified_code
scope:
  target: required
  process_or_kernel_generation: required
  observation_interval: required
requires:
  - qualified_callback_slot_role
  - matching_layout_identity
  - recorded_slot_bytes
  - supported_static_transfer_read_set
  - stable_reference_checks
  - supported_scoped_image_difference
emits:
  - supports
  - contradicts
  - unfulfilled_requirements
  - next_best_observation
never_implies:
  - execution_observed
  - writer_attributed
  - maliciousness_established
  - whole_host_clean
```

### C.3. runtime capability 기록

```yaml
schema: proposal.runtime_capability.v1
operation: typed_kernel_object_read
implementation: compiled
availability: partial
validation: not_performed_for_this_target
requirements:
  driver_contract: satisfied
  address_space: qualified
  symbol_identity: satisfied
  runtime_layout_invariants: unavailable
limits:
  - live_non_atomic
  - object_lifetime_not_bound
  - vtl0_only
```

**이런 상태에서 할 수 있는 일과 할 수 없는 일을 함께 반환**해야 한다. 예를 들어 raw candidate bytes를 저장하고 offline 분석하는 것은 가능할 수 있지만, object membership을 확정하는 claim은 보류해야 한다.

<a id="appendix-d"></a>
## 부록 D. 저장소·외부 출처

### D.1. 저장소 근거

아래 소스 링크는 모두 검토한 커밋에 고정했다. 항목별 파일 안에서 본문에 명시한 함수·계약·절을 확인할 수 있다. GitHub의 최신 `main`이나 과거 문서의 링크가 나중에 변하더라도 본 보고서의 기준은 바뀌지 않는다.

| ID | 근거 | 사용한 범위 |
|---|---|---|
| R01 | [검토 커밋][R01] | HEAD identity·커밋 시각·최신 통합 변경 |
| R02 | [직전 검토와의 비교][R02] | 21개 커밋의 개선 범위 식별 |
| R03 | [ARCHITECTURE.md][R03] | 관측·심벌·증거·이미지 proof·scheduler·운영 계약 |
| R04 | [VALIDATION.md][R04] | 날짜·binary별 기록과 driver-free/live 구분 |
| R05 | [FEATURE_PLAN.md][R05] | W01–W15의 구현과 남은 통합 범위 |
| R06 | [SourceCapabilities.h][R06] | compiled contract·runtime 미탐색·명시적 unsupported |
| R07 | [AddressSpaceDescriptor.h][R07] | 주소 폭·범위 계약, 정확한 portable header 테스트 |
| R08 | [ObservationSource.h][R08] | 공통 read admission, sparse status, bool 호환 함수 |
| R09 | [ProcessObservationSource.h][R09] | 소유 handle·PID/creation 확인·Win32 status |
| R10 | [HiddenProcessScanner.cpp][R10] | PID 순서·128 후보 확인·5초 예산·직접 read |
| R11 | [HiddenProcessScanner.h][R11] | scanner의 상태와 재개 cursor 부재 |
| R12 | [NativeObservationSource.h][R12] | device epoch·descriptor·prefix/실패 처리 |
| R13 | [ImageVerificationRecipe.h][R13] | recipe 범위·read budget·version 계약 |
| R14 | [ImageVerificationRecipe.cpp][R14] | 원본 정규화·qualification·원정책/current 재분석 |
| R15 | [EvidenceGraph.h][R15] | 단일 bundle graph·query interface |
| R16 | [KMON_DETECTION_COVERAGE.md][R16] | 실제 탐지 계열과 제한·주소 문서 drift |
| R17 | [KmonHunting.h][R17] | descriptor admission·receipt·전역 freshness 정책 |
| R18 | [EvidenceGraph.cpp][R18] | 원본 digest·정적 참조·256/512 materialization 범위 |
| R19 | [MCP_SERVER_DESIGN.md][R19] | operation ledger·timeout·권한·no-TLS·protocol 버전 |
| R20 | [AI_ASSISTED_WORKFLOWS.md][R20] | AI 계획·승인·private/local-only의 실제 의미 |
| R21 | [BENCHMARK_CORPUS.md][R21] | 평가 분모·scope·synthetic 및 실제 검증의 경계 |

### D.2. 외부 일차 자료

| ID | 자료 | 설계에 사용한 범위 |
|---|---|---|
| E01 | [Microsoft — Introducing WinDbg MCP][E01] | 2026-10-06 발표, evidence-based 진단과 안전 경계 |
| E02 | [Microsoft — Introducing the ETW MCP][E02] | 2026-07-21 headless ETL 분석 preview |
| E03 | [Microsoft — Introducing WPA MCP][E03] | 2026-07-30 trace 분석 preview |
| E04 | [Elastic — Windows Endpoint Security Platform 분석][E04] | 2026-10-26 preview 바이너리 분석, 공개 계약의 한계 |
| E05 | [Microsoft — The Windows Driver Policy][E05] | 2026년 driver trust와 audit/enforcement 조건 |
| E06 | [MCP — The 2026-07-28 Specification][E06] | protocol 변경과 application state의 분리 |
| E07 | [VirusTotal — YARA-X v1.23.0][E07] | 2026-11-05 공식 release·고정 버전 연계 |
| E08 | [Volatility Foundation — Volatility 3 v2.28.2][E08] | dump 분석·translation 비교의 독립 구현 참고 |
| E09 | [HyperDbg — v0.24][E09] | hardware-assisted lab 분석 참고; 환경 지원 별도 |
| E10 | [Microsoft — Virtual Secure Mode][E10] | VTL별 메모리·신뢰 경계 |
| E11 | [Microsoft — MmCopyMemory][E11] | 부분 읽기·수명·residency·물리 읽기 제약 |
| E12 | [Microsoft — Performing Local Kernel Debugging][E12] | local/정지 kernel 디버깅 기능 차이 |
| E13 | [Microsoft — Time Travel Debugging Overview][E13] | 사용자 모드 기록·재생과 지원 제한 |
| E14 | [Intel — libipt][E14] | 원본 PT decoder 구현 참고 |
| E15 | [AMD — Introduction to IBS][E15] | CPU별 sampling 계약의 차이 |
| E16 | [SafeBreach — PoolParty][E16] | thread-pool의 여러 작업 경로에 대한 기반 연구 |
| E17 | [TLSCheck 2.0, arXiv:2604.20378][E17] | 2026년 TLS metadata·callback 분석 연구; abstract 범위 참고 |
| E18 | [ESET — Gentlemen EDR-killer framework 분석][E18] | 2026-06-18 원본 조사, 보안 무력화의 행위·효과 연결 |
| E19 | [MemProcFS 원본 저장소][E19] | 다양한 memory source·API·forensic 연계 참고 |
| E20 | [DRAKVUF 원본 프로젝트][E20] | VM 외부 분석의 구조와 환경 제약 |
| E21 | [Microsoft — Driver Verifier][E21] | 테스트 환경의 driver 안전성 검증 |
| E22 | [Microsoft — Kernel DMA Protection][E22] | 장치·IOMMU·DMA 보호 범위의 한계 |

외부 자료의 기능·정책은 해당 자료가 설명한 범위만 사용했다. 일부 원문은 검색 도구가 제공한 공식 본문·발췌로 확인했다. 논문 abstract를 참고한 항목은 전체 논문의 실험을 재검증한 것으로 취급하지 않았다. 공개 release 확인도 실행·호환성 시험을 대신하지 않는다.

---

**검토 종료 요약:** 문서·핵심 코드의 고정 리비전 검토와 일차 자료 조사, portable 주소 테스트 및 후보 선택 모델을 수행했다. 저장소 코드나 설정을 수정·push하지 않았다. 본 설계의 완료 조건은 후속 구현·실환경 검증을 위한 제안이며, 현재 제품의 탐지율·안전성·세계 순위 인증이 아니다.


[R01]: https://github.com/kernullist/kn-live-dbg/commit/16c34da0e8e66a0d5f1d39ed54b1cd69d89765c3
[R02]: https://github.com/kernullist/kn-live-dbg/compare/17991819badb926c7d6e113abee6eded4e5ba0f9...16c34da0e8e66a0d5f1d39ed54b1cd69d89765c3
[R03]: https://github.com/kernullist/kn-live-dbg/blob/16c34da0e8e66a0d5f1d39ed54b1cd69d89765c3/docs/ARCHITECTURE.md
[R04]: https://github.com/kernullist/kn-live-dbg/blob/16c34da0e8e66a0d5f1d39ed54b1cd69d89765c3/docs/VALIDATION.md
[R05]: https://github.com/kernullist/kn-live-dbg/blob/16c34da0e8e66a0d5f1d39ed54b1cd69d89765c3/docs/FEATURE_PLAN.md
[R06]: https://github.com/kernullist/kn-live-dbg/blob/16c34da0e8e66a0d5f1d39ed54b1cd69d89765c3/user/SourceCapabilities.h
[R07]: https://github.com/kernullist/kn-live-dbg/blob/16c34da0e8e66a0d5f1d39ed54b1cd69d89765c3/user/AddressSpaceDescriptor.h
[R08]: https://github.com/kernullist/kn-live-dbg/blob/16c34da0e8e66a0d5f1d39ed54b1cd69d89765c3/user/ObservationSource.h
[R09]: https://github.com/kernullist/kn-live-dbg/blob/16c34da0e8e66a0d5f1d39ed54b1cd69d89765c3/user/ProcessObservationSource.h
[R10]: https://github.com/kernullist/kn-live-dbg/blob/16c34da0e8e66a0d5f1d39ed54b1cd69d89765c3/user/HiddenProcessScanner.cpp
[R11]: https://github.com/kernullist/kn-live-dbg/blob/16c34da0e8e66a0d5f1d39ed54b1cd69d89765c3/user/HiddenProcessScanner.h
[R12]: https://github.com/kernullist/kn-live-dbg/blob/16c34da0e8e66a0d5f1d39ed54b1cd69d89765c3/user/NativeObservationSource.h
[R13]: https://github.com/kernullist/kn-live-dbg/blob/16c34da0e8e66a0d5f1d39ed54b1cd69d89765c3/user/ImageVerificationRecipe.h
[R14]: https://github.com/kernullist/kn-live-dbg/blob/16c34da0e8e66a0d5f1d39ed54b1cd69d89765c3/user/ImageVerificationRecipe.cpp
[R15]: https://github.com/kernullist/kn-live-dbg/blob/16c34da0e8e66a0d5f1d39ed54b1cd69d89765c3/user/EvidenceGraph.h
[R16]: https://github.com/kernullist/kn-live-dbg/blob/16c34da0e8e66a0d5f1d39ed54b1cd69d89765c3/docs/KMON_DETECTION_COVERAGE.md
[R17]: https://github.com/kernullist/kn-live-dbg/blob/16c34da0e8e66a0d5f1d39ed54b1cd69d89765c3/user/KmonHunting.h
[R18]: https://github.com/kernullist/kn-live-dbg/blob/16c34da0e8e66a0d5f1d39ed54b1cd69d89765c3/user/EvidenceGraph.cpp
[R19]: https://github.com/kernullist/kn-live-dbg/blob/16c34da0e8e66a0d5f1d39ed54b1cd69d89765c3/docs/MCP_SERVER_DESIGN.md
[R20]: https://github.com/kernullist/kn-live-dbg/blob/16c34da0e8e66a0d5f1d39ed54b1cd69d89765c3/docs/AI_ASSISTED_WORKFLOWS.md
[R21]: https://github.com/kernullist/kn-live-dbg/blob/16c34da0e8e66a0d5f1d39ed54b1cd69d89765c3/docs/BENCHMARK_CORPUS.md
[E01]: https://devblogs.microsoft.com/performance-diagnostics/introducing-windbg-mcp-debug-with-natural-language-grounded-in-evidence/
[E02]: https://devblogs.microsoft.com/performance-diagnostics/etw-mcp-intro/
[E03]: https://devblogs.microsoft.com/performance-diagnostics/introducing-wpa-mcp-early-preview-of-ai-assisted-trace-analysis-in-windows-performance-analyzer/
[E04]: https://www.elastic.co/security-labs/blog/windows-endpoint-security-platform-wesp
[E05]: https://support.microsoft.com/en-us/windows/hardware/drivers/the-windows-driver-policy
[E06]: https://blog.modelcontextprotocol.io/posts/2026-07-28/
[E07]: https://github.com/VirusTotal/yara-x/releases/tag/v1.23.0
[E08]: https://github.com/volatilityfoundation/volatility3/releases/tag/v2.28.2
[E09]: https://github.com/HyperDbg/HyperDbg/releases/tag/v0.24
[E10]: https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/vsm
[E11]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmcopymemory
[E12]: https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/performing-local-kernel-debugging
[E13]: https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/time-travel-debugging-overview
[E14]: https://github.com/intel/libipt
[E15]: https://docs.amd.com/r/en-US/68658-uProf-getting-started-guide/Introduction-to-IBS-Instruction-Based-Sampling
[E16]: https://www.safebreach.com/blog/process-injection-using-windows-thread-pools/
[E17]: https://arxiv.org/abs/2604.20378
[E18]: https://www.welivesecurity.com/en/eset-research/killing-me-gently-inside-gentlemens-edr-killer-framework/
[E19]: https://github.com/ufrisk/MemProcFS
[E20]: https://drakvuf.com/
[E21]: https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/driver-verifier
[E22]: https://learn.microsoft.com/en-us/windows/security/hardware-security/kernel-dma-protection-for-thunderbolt
