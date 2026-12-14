# KnLiveDbg 구현 인수인계

2026-12-14 KST · `main` · Gate 2 / VS3 · P07, P13

**중단 지점은 협력형 READ 두 묶음의 종료 기록 재생이다.** 다음 작업은 격리된 Windows x64 시험 호스트에서 실제 필터와 ETW를 함께 수집하고, 드라이버를 내린 뒤 저장한 결과를 다시 검증하는 것이다. 아래 상태는 개발 브랜치 기준이다. 배포판의 지원 범위는 별도로 확인한다.

## 이번 단계에서 완료한 항목

- [수집기](tools/run-pending-io-trace-e2e.py)는 `--scheduler-trace`에서 두 종료 기록이 시작 전에 비어 있는지 확인한다. 종료 후 원본 카운터, 자식 프로세스 종료, 필터·서비스 정리 결과를 `result.json`에 저장하고 SHA-256을 출력한다. 먼저 작성된 ETL 수집 성공 기록만으로 정리 성공을 판단하지 않는다.
- [재생기](tools/measure-scheduler-waits.py)의 `--read-run`은 결과 파일의 해시에서 시작해 발행 프로세스, 호출자 기록 두 개, 원본 페이지 파일 여섯 개와 해당 시계 기록을 다시 읽는다. [종료 판정](tools/pending_read_final.py)은 두 요청 묶음에서 중복되는 이벤트를 한 번만 세고 실제 페이지 조회는 매번 센다. 정리 실패가 확인돼도 유효한 대기 관측은 보존하고 전체 결과는 부분 확인으로 남긴다.
- [종료 시험](tools/test-pending-read-final.py) 10건을 포함해 x64 Release와 MSVC AddressSanitizer에서 각 151건, 공개 내용 검사 시험 139건을 통과했다. 528바이트 상태의 72개 필드를 네이티브 헤더와 대조했고 기존 판정과 323건이 일치했다. ASan은 일부 Windows 함수에서 가로채기에 실패해 검사 범위가 제한됐다.
- 이전 단계에서 구현한 [시계 마커 대조](docs/VALIDATION.md#pending-read-clock-controls), [파이프 수집 비용 비교](docs/VALIDATION.md#paired-pipe-collection-cost), [작업자 대기 비교](docs/VALIDATION.md#pending-reads-and-scheduler-episodes)를 유지했다. 이번 회귀 시험에서 기존 READ 보고서 48건과 v25~v27의 대표 결과가 직전 커밋과 일치했다.

이번에 사용한 입력은 네이티브 시험 링, 통제된 종료·스케줄러 기록, 별도 실행에서 저장한 실제 Windows ETL이다. 실제 ETL은 잘못된 연결을 거부하는 시험에 사용했다. 이번 단계에서 드라이버를 로드하거나 관리자 ETW 세션을 시작하지 않았다. [상세 검증 범위](docs/VALIDATION.md#pending-read-teardown-replay)

## 재개할 때 우선할 항목

1. **실제 동시 수집** — 승인된 시험용 필터를 실행할 수 있는 격리 호스트에서 [수집 절차](docs/COMMAND_REFERENCE.md#record-the-scheduler-with-pending-reads)를 따른다. 취소 묶음과 상위 인스턴스 분리 묶음을 같은 실행에서 기록한다. 결과와 원본, 해시, 빌드 정보는 비공개로 보관한다.
2. **종료 검증** — [실행 전체 재생](docs/COMMAND_REFERENCE.md#verify-a-pending-read-run-after-teardown)에서 두 원본 기록과 실제 조회 수가 일치하는지 확인한다. 종료 후 활성 조회·작업자·연결·보류 문맥과 잔여 세션·필터·서비스를 별도로 확인한다. 실제 호스트의 거부 요청이 카운터에 반영되는지도 검증한다.
3. **시계와 결과 재현** — `trace_run_ledger_verified`, `trace_read_clock_matched`, `matched_read_episodes`와 각 공백을 따로 확인한다. 같은 보고서 해시로 재생해도 부분 확인은 그대로 남아야 한다. 상위 계층에서 관측하지 못한 완료와 실제로 스레드를 깨운 원인은 추가 근거가 필요하다.
4. **비용과 독립 비교** — 실제 필터에서 수집을 끈 대조군과 켠 실행의 순서를 교차해 시간·자원·누락을 비교한다. 파이프에서 얻은 결과로 필터 비용을 추정하지 않는다.

## 전체 설계에서 남은 일

[설계의 종료 조건](docs/KnLiveDbg_full_kernel_security_design_20261106_16c34da.md#24-우선-실행-순서와-완료-조건)과 [P01~P16 구현 현황](docs/FEATURE_PLAN.md#full-kernel-integration-design-2026-11-06)을 기준으로 정리했다. 각 행의 확인 범위는 일부 시험에 한정된다.

| 단계 | 구현하거나 확인한 범위 | 남은 검증과 통합 |
| --- | --- | --- |
| Gate 0 · P01, P04, P14, P16 | 후보 재방문 스케줄러, [257·1,025개 후보 대조](docs/VALIDATION.md#hidden-process-scheduling-checkpoint-2026-11-06), 실행 시 기능 확인 | 장시간 부하에서 미관측 구간과 실패 분모 측정, 소스·권한·플랫폼별 검증 확대 |
| Gate 1 · VS1 · P02, P03, P06 | 읽기 기록, 이미지 비교와 [원본 제거 후 재생](docs/VALIDATION.md#replaying-image-recipes-after-fixture-cleanup-on-2026-11-24), 저널 복구 | 실제 대상 수명과 참조 출처 검증, 중단·정상 로더 변화 대조, 저장소 전반의 보존 정책 검증 |
| Gate 2 · VS2, VS3 · P05, P07, P08, P10, P13 | 타입 브로커, 시간 관계와 판정 정책, [객체 수명 대조](docs/VALIDATION.md#game-object-lifetime-validation-on-2026-11-22), 요청·대기 그래프 | 위 실험과 교차 소스 IRP 정체성, 다른 VM·시점·주소 재사용의 잘못된 연결 거부, 런타임별 타입·수명 근거 확대 |
| Gate 3 · VS4 · P11, P12 | 저장한 ETL과 CPU 표본 판독 | 수집 시점 코드 버전과 실제 실행 근거 연결, 손실·재매핑·시계 충돌 검증, 지원 장비에서 PT/VMI 검증 |
| Gate 4 · P09, P14, P15, P16 | 작업 순환과 예산, [로컬 실행 기록](docs/VALIDATION.md#signed-local-broker-executions), 반복 비용 비교 | 장기 부하 목표, 독립 정답과 분리된 평가 표본, 원격 인증·암호화·중단 복구·업그레이드 검증 |

[기능별 미완료 목록](docs/FEATURE_PLAN.md#remaining-domain-work)에는 개별 플랫폼과 백엔드의 제한도 남아 있다. 다음 변경에서도 원본 증거, 실제 실행한 시험, 미검증 환경을 구분해 기록한다.
