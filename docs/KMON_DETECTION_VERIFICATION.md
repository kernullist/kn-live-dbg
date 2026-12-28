# kmon 실행 코드 검증

`!kmon`은 이름에 관계없이 순환 선택된 모든 프로세스의 메인 EXE와 DLL, 로드된 커널 이미지의 실행 섹션을 페이지 단위로 검사한다. 실행 섹션은 PE 속성으로 선택하며, 파일의 PE/PDB 식별 정보와 재배치를 확인한 뒤 메모리 바이트와 비교한다. 이미지 밖 실행 영역의 전체 페이지와 PE 선언에 없는 실행 권한도 별도 검사한다.

이미지 커서는 프로세스 생성 시각·기준 주소·확인된 원본 파일 정체성을 기준으로
공유한다. DOS/장치 경로를 문자열만으로 합치지 않는다. 전용 후속 순회는
최대 1,024페이지, 비교 페이지 사이 25ms 예산으로 재개한다. 이 값은 한 API 호출의
실행 시간을 제한하는 기한이 아니다. 결과 게시도 별도 상한으로 제한한다.
레이아웃·참조 대기가 각각 256개 이상이거나 원본 TI/라이브 대기가 각각 1,024개
이상이면 후속 순회를 양보한다. 감시/배경과 최초/재검사에는 각각 3:1로 차례를
배정하고, 배경 최초 검사는 일반 회전·대형 이미지 진행·짧은 잔여 작업을 나눠
처리한다. 세부 선택과 재검사 이력은 [프로세스 레이아웃](KMON_PROCESS_LAYOUTS.md)에
설명한다. 백그라운드 재개 자체는 캐시 발견 시각을 갱신하지 않는다.

`coverage.image_progress`는 종료 시 각 이미지의 페이지 수·커서·직전 완료 순회의
compared/failed/skipped 바이트를 기록한다. `image_traversed_items`는 현재 캐시에서
한 번 이상 순회한 항목 수이며 검증 성공 수가 아니다. 새 순회의 남은 페이지와
과거 완료를 구분하고, 제외·실패 바이트가 있으면 계속 partial로 표시한다.

```text
!kmon start /name game.exe /background /log C:\kmon-evidence
!kmon status
!kmon recent 100
!kmon cases /json
!kmon save C:\kmon-evidence\session.jsonl
!kmon stop
```

## 관측과 판정

커널·유저 연관 사건, 비 IOCTL 채널의 검사 범위와 외부 비교 절차는 [연관 헌팅](KMON_CROSS_DOMAIN_HUNTING.md)을 참고한다.

콘솔의 `[category]`와 JSONL의 `evidence.event_category`는 `observation`(관측),
`lead`(조사 단서), `coverage`(검사 범위), `sensor`(수집 상태)를 구분한다.
기존 이벤트 종류는 유지하지만 `finding.*` 접두사 자체는 악성 판정이 아니다.
모든 게시 이벤트에 `maliciousness=not_established`를 기록한다. 정상 패치,
JIT, 로더 동작도 메모리 차이를 만들 수 있다. 구체적인 수정과 대조군 결과는
[오탐 검토 기록](https://github.com/kernullist/kn-live-dbg/blob/v0.0.35/docs/KMON_FALSE_POSITIVE_AUDIT_20260920.md)에 정리했다.

| 기록 | 의미 |
|---|---|
| `finding.code_modified` | 비교 가능한 실행 바이트가 로컬 참조 파일과 다름 |
| `finding.execution_path` | 콜백·디스패치·IAT 등의 분기 경로에 변조 코드 또는 소유 이미지가 확인되지 않은 실행 영역이 있음 |
| `finding.executable_memory` | 전체 영역 페이지 순환에서 변형/비소유 실행 페이지를 확인함. 실행 참조는 요구하지 않음 |
| `finding.executable_permission` | PE에서 비실행으로 선언한 페이지에 실제 실행 권한이 있음 |
| `finding.game_object` | 적용된 빌드 명세와 객체의 vptr 또는 슬롯 대상이 다름 |
| `finding.unexplained_memory` | 관측된 쓰기 이벤트로 설명되지 않는 메모리 상태. 쓰기 방식과 원인은 미확정 |
| `coverage.region` | 실행 영역 후보. PE 헤더, import stub, 쓰기 권한은 등록의 필수 조건이 아님 |
| `coverage.image_cow` | 이미지 페이지의 COW 관측. 이 속성만으로 변조나 악성을 판정하지 않음 |
| `coverage.image`, `coverage.kernel_pages` | 비교·실패·제외 범위, 순회 커서 및 완료 상태 |
| `coverage.process_hints` | [처리된 생성 알림](COMMAND_REFERENCE.md#kmon-process-creation-hints)의 첫 PID 조회 결과와 조회 전 교체·퇴출·만료·대기 건수 |
| `coverage.process_reads` | [한 회차의 필드 읽기와 PID 조회](COMMAND_REFERENCE.md#process-field-read-receipts) 결과, [PID 응답 길이와 검증 결과](COMMAND_REFERENCE.md#process-lookup-replies), [목록 조회 및 종료 결과](COMMAND_REFERENCE.md#process-inventory-queries), [핸들 소유자·CID 읽기 요약](COMMAND_REFERENCE.md#process-inventory-memory-reads), [검사 한도와 중지 사유](COMMAND_REFERENCE.md#process-scan-limits). 후보 기록의 `read_operation_id`로 연결한다. |
| `coverage.process_candidates` | [연속 두 회차의 후보](COMMAND_REFERENCE.md#process-candidate-turnover) 중 이번 목록에서 빠진 PID 수 |
| `coverage.process_session_end` | [마지막 후보 목록](COMMAND_REFERENCE.md#process-candidates-at-kmon-shutdown)과 [세션 전체](COMMAND_REFERENCE.md#candidate-gaps-across-a-kmon-session)의 후보별 대기 시간 집계 |
| `coverage.capture*`, `coverage.pipeline` | 캡처 예약·저장 결과, 첫 바이트 지연, 큐 초과 및 수집 손실 |
| `coverage.channel`, `coverage.user_references` | firmware/hive/ETW 등록 및 프로세스 실행 참조의 관측 범위 |
| `coverage.page_candidates`, `coverage.user_pages`, `coverage.image_permissions` | 전체 범위 예약·퇴출, 사용자 PTE 재개·실패, PE/PTE 권한 검사 커서 |
| `coverage.executable_memory` | 현재 실행 페이지의 소유 이미지 또는 원본을 검증하지 못함. 읽은 바이트는 조사 자료로 보존 |
| `sensor.*` | 수집 기능의 실패나 제한 상태 |

모듈 범위에 포함된 주소도 `owned_unverified`일 수 있다. `owned_verified`는 **명시된 비교 범위**의 바이트가 일치한다는 뜻이다. 서명·파일 경로·이미지 포함 관계만으로 전체 함수의 정상성을 보증하지 않는다. 참조 파일 자체가 신뢰할 수 있는 배포본인지는 운영 환경에서 관리해야 한다.

로더 가변 범위와 동적 재배치 제외 마스크를 적용한 뒤, 비교 가능한 바이트가
다르면 같은 범위를 다시 읽어 안정성을 확인한다. 제외 바이트의 변화는 다른
코드의 안정적인 차이를 무효화하지 않는다. 비교 종료 전 원본 파일의 식별과
정상·변경 결과의 PE 식별을 재확인한다. 불일치·짧은 읽기·재읽기 실패는 미확인
상태로 남긴다. `INIT` 등 폐기 가능한 실행 섹션은 `discardable_section` 제외
범위이며 정상 바이트로 확인한 범위에 포함하지 않는다. IAT의 정상 export 전달은
요청한 함수 이름/ordinal과 최종 주소가 일치해야 한다. 해석할 수 없는 전달 경로를
정상으로 간주하지 않는다.

정적 분기 추적은 모듈 내부 목적지도 따라간다. 깊이 제한, 순환, 읽기 실패, 페이지 끝에서 잘린 명령, 계산할 수 없는 레지스터 목적지는 종료 이유로 남는다. 현재 분기 디코더는 native x64에 적용하며, WOW64 또는 아키텍처 확인 실패는 coverage로 남긴다. 해당 경우에도 PE 실행 페이지 비교는 계속한다. 콜백이나 vtable의 참조를 현재 RIP 실행 관측으로 표시하지 않는다.

IAT, vtable, CFG 및 그래픽스 데이터의 포인터 슬롯은 경로 검사 전후와 캡처 완료 뒤에 다시 읽는다. 값이 바뀌거나 읽을 수 없으면 해당 경로의 finding을 coverage로 낮추고 준비한 참조와 주소 연결을 보류한다. 프로세스 인스턴스와 확보한 EPROCESS/DTB의 불일치도 같은 방식으로 처리한다. 슬롯을 직접 재검증할 수 없는 참조에는 `reference_consistency=not_revalidated`를 남기며, 원래 관측 이후 생성된 매핑 세대와 연결하지 않는다.

루트 슬롯이 그대로여도 중간 분기 코드나 간접 슬롯은 바뀔 수 있다. 경로 게시
전에는 관측한 각 분기의 바이트와 간접 목적지도 다시 확인한다. 이 재읽기는
검사 도중의 일부 경쟁을 걸러내며, 전체 메모리의 원자적 스냅샷을 보장하지 않는다.

관측에는 boot ID, PID와 생성 시각, 확보한 EPROCESS/session 정보, 출처, 의존 그룹과 시각을 기록한다. 세대는 **관측된 매핑 변경을 구분하는 번호**이다. 관측 사이에서 일어난 할당 해제와 재사용까지 알아냈다는 뜻은 아니다. PFN 관계에는 가까운 관측 시각과 동일한 전체 페이지 SHA-256을 요구하며, 이것도 쓰기 주체나 동시 매핑을 확정하지 않는다.

`coverage.region`의 `pfn`과 `allocation_base`는 현재 표본에 값이 없으면
`unknown`이다. `backing_object`의 미확인 값은 기존 형식대로 `0`이다.
같은 프로세스와 정확히 같은 범위에서 이전 값과 충돌하면 `previous_generation`과
해당 필드의 `previous_pfn`, `previous_allocation_base`, `previous_backing_object`
중 충돌한 항목이 기록된다. 각 항목의 `_source`와 `_observed_tick_ms`에 이전 값의
출처와 시각이 남는다. 원본 참조에는 `_observed_at`의 FILETIME도 있다.
이전 기준 주소의 출처가 `VirtualQueryEx`이면 `previous_allocation_base_query_begin_tick_ms`와
`previous_allocation_base_observed_tick_ms`가 그 호출의 시작과 끝이다. 예를 들어
PFN이 120, 미확인, 140 순서로 관측됐다면 마지막 이벤트의 `previous_pfn`은
120이고 출처와 시각은 첫 관측의 값이다. 세대 번호는 KMON 실행마다 다시
매기므로 서로 다른 실행의 기록을 대조할 때는 수집 세션을 함께 확인한다.

`mapping_catalog_scope`는 번호를 발급한 카탈로그를, `mapping_range_base`와
`mapping_range_size`는 당시의 범위를 나타낸다. `coverage.capture`에
`mapping_generation_basis=capture_request`가 있으면 캡처를 예약할 때의
세대다. 저장된 원본에 연결한 페이지 영수증은 `coverage.evidence_bundle`의
`mapping_receipt`에서 확인한다. [오프라인 세대 비교](TIMELINE_COMMAND_USAGE.ko.md#실행-페이지의-관측-세대-비교)

## 수집, 캡처와 검사 예산

이벤트 수집, 메모리 캡처, 파일 저장, 분석은 별도 스레드에서 실행된다. 이미지 비교와 카탈로그 갱신은 분석 경로에 남는다. TI와 라이브 타임라인의 도착 순번을 사용하며, 원본 링에서 놓친 구간과 내부 큐의 초과를 기록한다.

캡처는 첫 페이지를 우선 읽고 이후에도 페이지 경계를 넘지 않는 최대 4 KiB 청크로 순환 처리한다. 접근 불가 페이지 뒤의 읽기 가능한 영역도 계속 수집한다. guard/noaccess 및 미커밋 영역은 읽지 않고 skipped로 남기며, 정체성이 바뀌면 요청을 중단한다. 드라이버 대체 읽기는 EPROCESS를 확인하고 생성 시각이 일치할 때만 사용한다. 일반 요청은 기본 256 KiB, 드라이버 이미지 요청은 최대 16 MiB이며, 세션 저장 예산은 256 MiB이다. 저장 파일은 다음 형식이다.

```text
captures\capture-<collector-pid>-<session-tick>-<capture-id>-<offset>.bin
```

`coverage.capture`의 `capture_id`, `chunk_offset`, `address`, `requested_bytes`, `capture_bytes`, `capture_sha256`, `persistence`로 청크를 연결한다. 원본 비교 바이트와 변경된 메모리 바이트는 서로 다른 캡처 ID로 저장한다. 예약 성공은 저장 성공이 아니다. 실패한 읽기, 큐 초과, 종료로 중단된 후속 청크는 부분 캡처로 취급해야 한다.

`coverage.capture_result`는 요청별 읽기 순회 결과이다. requested = compared + failed + skipped이며, `unvisited_bytes`는 순회하지 못한 부분, `known_unreadable_bytes`는 확인된 접근 불가 부분이다. `read_completion=true`도 skipped/failed가 있으면 partial이다. 영속화 성공은 각 `coverage.capture`와 파일 해시로 별도 확인한다. `capture_failures`는 접근 불가 영역을 포함한 기존 공백 집계이며, `capture_read_failed_requests/bytes`와 `capture_known_unreadable_bytes`가 실제 읽기 오류와 제외 영역을 구분한다.

실행 영역 후보의 첫 캡처가 실패하면 이후 영역 검사에서 최소 5초 간격으로 재시도한다. 같은 세대의 첫 청크가 저장되면 재시도를 멈춘다. 재시도 상태는 최대 16,384개이며, 퇴출된 상태는 다시 캡처될 수 있다. 저장 실패로 예약한 바이트는 세션 예산에 반환한다. 종료 시 영역 메타데이터 큐를 모두 비우고 마지막 손실·검사 지표를 기록한다.

종료 시 생산자와 분석 스레드를 합류한 뒤, 접수된 원본 이벤트와 원본 버퍼에 보류한 구간, layout/실행 참조, 후속 캡처를 각 단계 최대 5초 작업 예산으로 마무리한다. 라이브 원본의 마지막 이벤트 ID와 TI 원본의 세대·마지막 시퀀스를 고정하며 이후 이벤트나 다른 TI 세대로 이 경계를 충족시키지 않는다. 정체성·매핑·관측 나이 검증은 그대로 적용한다. 캡처/저장 스레드를 기다리는 동안 결과 큐도 처리한다. 분석하지 못한 접수 이벤트는 원문으로, 원본에 남은 구간은 경계와 미처리 수로 기록하고 `shutdown_events_unanalyzed`에 합산한다. 이 예산은 항목 사이에서 확인하므로 느린 단일 I/O를 강제로 중단하는 기한이 아니다.

`validate-kmon-live.ps1 -RequireQueueHealth -RequireCompletedWork`는 접수된 원본·layout·참조·캡처의 남은 대기, 종료 시 미처리 이벤트와 원본 구간 및 미순회 캡처 바이트가 0인지 확인한다. 알려진 접근 불가 영역이나 미접수된 이미지 전체 스캔까지 완료했다는 뜻은 아니다. 이미지 캐시의 `image_remaining_pages`와 개별 coverage의 공백은 계속 공개한다.

기본 상한은 TI/라이브 분석 큐 각각 2,048건, 우선 캡처와 후속 캡처 각각 256건, 저장 대기 512청크, 실행 참조 1,024건, 영역 카탈로그 16,384건이다. 카탈로그 퇴출과 큐 손실도 상태에 포함된다. 참조 캐시는 최대 2,048개이며, 용량 부족은 coverage 이벤트로 남는다.

TI/라이브 원본은 한 번에 최대 512건을 가져오되 분석 큐의 남은 공간을 넘지 않는다.
빈자리가 없으면 원본 소비 위치를 유지한다. 기다리는 동안 원본에서 덮어쓴
이벤트는 연속성 손실로 기록하므로, 분석 큐 손실 0과 전체 수집 손실 0은 별도다.

같은 프로세스 세대·주소·크기·매핑 속성·이미지 경로의
미처리 layout 후보를 FIFO 위치를 유지한 채 최신 관측으로 합친다. 속성이 바뀐
관측과 layout change 기록은 별도로 남긴다. 긴 스캔 사이와 모듈 경계에서도
이벤트·layout·실행 참조를 처리한다. layout은 25ms, 분석 경계의 참조 검증은
한 차례 최대 128건·기본 75ms를 배정한다. 참조가 128건 이상 대기하거나 가장
오래된 참조가 5초 이상 기다리면 시간 예산을 250ms로 늘린다. 새 이벤트를
접수하기 전후로 처리하며 기존 30초 참조 만료 기준은 유지한다. 예산은 항목
사이에서 확인하므로 느린 단일 읽기를 중단하는 실시간 기한은 아니다.
layout 후보의 이미지 비교는 방문당 최대 8페이지로 순회한다. 전체 이미지의 미검사 페이지는 다음 방문에서 계속한다.

감시 참조 메타데이터는 정밀 검사의 프로세스 몫과 별도로 한 대상씩 순환하며,
방문 종료 후 최소 2초 뒤 다음 대상을 선택한다. 자동 자식 감시는 저장된 생성
시각을, 이름 감시는 열린 핸들의 현재 이름을 확인한다. IAT descriptor·thunk
사이에서도 분석 작업을 처리한다. [추가 방문의 상태와 해석](KMON_CROSS_DOMAIN_HUNTING.md)을
참고하며, 방문 횟수를 전체 참조 검증 완료 횟수로 해석하지 않는다.

대량 정적 참조는 IAT/모듈 테이블당 16개, 드라이버 디스패치·콜백·SSDT·IDT·HAL
테이블당 64개씩 코드 경로 검증 위치를 순환한다. 대기 참조가 256개 이상이면
미접수 위치를 보존해 다음 순회에서 재개한다. 기존 표면 검사와 직접 이상 판정은
계속하며, 별도 이벤트 참조에는 1,024개 큐의 나머지 공간을 남긴다. 커서는 유저
프로세스 세대와 모듈별로 분리하며 용량 퇴출도 기록한다. 이는 전체 경로 검사 완료나
짧은 수명의 모든 참조를 관측했다는 뜻이 아니다.

개발 브랜치의 `coverage.process_hints`는 세션 누계다. 여러 회차를 더하면 중복된다.
`hints_json`의 `with_exit_hint`는 대기 중 같은 PID의 종료 알림이 처리됐다는 뜻이다.
실제 프로세스 수명과 첫 조사 전에 사라진 전체 대상 수는 이 값만으로 알 수 없다.
[검증 기록](VALIDATION.md#kmon-process-creation-hints-on-2026-12-24)은 알림 전달 이후의 범위만 다룬다.

개발 브랜치에서는 [종료 시점의 타임라인 집계](COMMAND_REFERENCE.md#kmon-collection-across-timeline-clears)를 먼저 확인한다.
`live_source_assigned`는 `live_source_read`, `live_source_missing`, `live_source_deferred`의 합이다.
`live_source_clears`는 타임라인을 비운 횟수다. 초기화 전에 모든 항목을 읽었다면 유실은 0건일 수 있다.
이 합계는 모든 출처를 포함한다. 생성 알림의 유실은 [출처별 집계](COMMAND_REFERENCE.md#kmon-timeline-source-groups)에서 확인한다.
`ring_create`는 커널 링 입력 경로, `label_create`는 같은 표시가 있는 다른 입력 경로다.
각 그룹의 `missing`은 타임라인 번호를 받은 뒤 수집기가 읽지 못한 건수다. `deferred`는 종료 기준까지 읽기가 남은 건수다.
`balanced`가 참이어도 유실은 있을 수 있다. 거짓이면 상세 집계를 사용할 수 없다.
[초기화 전후 검증](VALIDATION.md#kmon-collection-across-timeline-clears-on-2026-12-28)에서 이전 번호가 재사용된 사례를 확인한다.

번호 발급 전의 상태는 [수집 기록](COMMAND_REFERENCE.md#kmon-timeline-admission)에서 확인한다.
읽기 실패는 건수만 알 수 있다. 반환 뒤 저장하지 못한 행과 종료 시 아직 처리 중인 행은 따로 센다.
드라이버의 누적 유실 증가량과 응답에서 빠진 순번은 한 사건을 함께 가리킬 수 있으므로 합산하지 않는다.
비교할 수 없는 구간은 두 값이 모두 null이다. [모의 검증](VALIDATION.md#kmon-timeline-admission-on-2026-12-28)에서는 중간에 누계가 감소한 경우를 포함한다.

개발 브랜치에서 [드라이버 카운터](COMMAND_REFERENCE.md#kmon-timeline-driver-counters)를 요구하려면 분석기에 `--require-driver-counters`를 지정한다.
시작과 끝의 번호만 보지 말고 연결과 링 세대가 이어졌는지 확인한다. 중간에 기존 형식의 응답이 끼어도 비교가 끊긴다.
혼잡으로 순번을 받지 못한 스레드 이벤트는 유실 누계에만 포함되고, 덮어쓴 항목은 순번 공백에도 들어간다.
[검증 사례](VALIDATION.md#kmon-timeline-driver-counters-on-2026-12-28)처럼 응답 순번과 누계가 모두 증가했어도 세대가 바뀌면 구간 수치를 사용할 수 없다.

[링 읽기 시간](COMMAND_REFERENCE.md#kmon-timeline-drain-timing)은 `--require-drain-timing`으로 요구한다.
`--max-drain-gap-us`에 미리 정한 한도를 주면 시작·종료 경계를 포함한 최장 공백을 판정한다.
한도를 넘거나 유효한 응답이 없으면 보고서를 출력하고 종료 코드 3을 반환한다.
대기, 읽기와 저장소 반영 시간의 분포를 따로 확인한다. [모의 부하 결과](VALIDATION.md#kmon-timeline-drain-timing-on-2026-12-28)만으로 실제 콜백의 지연을 추정하지 않는다.

`coverage.pipeline`은 원본 연속성 손실, TI/라이브 분석 큐 손실·최대 점유,
layout 병합 및 참조 접수·처리·만료를 구분한다. `execution_references_peak`와
`execution_references_max_queue_wait_ms`는 참조 큐의 최대 점유와 처리·만료까지의
최대 대기 시간을 기록한다. 콘솔 `lost`도 내부 분석 큐 손실을 합산한다.
[최신 참조·TI 큐 검증](VALIDATION.md#reference-watch-and-ti-queue-review-2026-10-29)과
[v0.0.36의 큐 검증 기록](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_QUEUE_VALIDATION_20261023.md)은 서로 다른 바이너리의 결과다.

핸들은 한 번에 8개 PID를 순환하며, 프로세스별로 128개 변경 기록의 연결을 해석한다. 사용자 정밀 검사는 우선 대상 6개와 배경 대상 2개씩 진행한다. 우선 대상 6자리 중 최대 4자리는 명시적 `/pid`·`/name` 감시에 먼저 배정하며, 남은 자리를 다른 우선 대상에 배정한다. 명시적 감시·다른 우선 대상·배경 대상은 각각 독립 커서로 순환한다. 이미지당 16페이지, 프로세스당 8개 이미지, private heap 64페이지의 커서를 유지한다. 커널 페이지 테이블도 VA 커서로 재개한다. 그래픽스 드라이버의 writable data는 한 번에 최대 4 KiB 또는 후보 포인터 32개까지 살펴보고, 모듈 내부 목적지도 공통 검증기에 전달한다. 데이터 포인터의 존재만으로 실제 실행이나 훅을 단정하지 않는다. 이 수치는 작업량 예산이며 실시간 주기 보장은 아니다. `!kmon status`의 가장 오래 검사하지 못한 대상, 미완료 페이지, 마지막 완료 시각과 지연을 확인해야 한다.

정상 DLL의 PE 헤더를 orphan-PE 단서에서 제외하려면 현재 `MEM_IMAGE` 매핑,
완전한 로더 목록, 해당 할당의 AllocationBase, 현재 backing 경로와 로더 경로의
정확한 일치가 모두 필요하다. 파일 이름만 같거나 다른 볼륨의 경로,
`MEM_PRIVATE`·`MEM_MAPPED` PE, 불완전한 로더 목록에는 이 제외를 적용하지 않는다.
이 제외는 정상 이미지의 PE 헤더를 중복 단서로 만들지 않도록 하는 검사이며,
별도 이미지 바이트·실행 참조 검증을 대체하지 않는다. 실제 정상 DLL 음성 대조와
fixture 결과는 [2026-10-06 호스트 기록](https://github.com/kernullist/kn-live-dbg/blob/v0.0.35/docs/LIVE_HOST_VALIDATION_20261006.md)에 있다.

로더 목록과 이미지 바이트 비교 후보는 별도로 유지한다. VAD에서 발견한 파일 기반
PE를 비교 후보에 추가해도 로더 소유권을 부여하지 않는다. 비등록 `SEC_IMAGE`는
`exe_orphan_image` 검사에 계속 남는다. VAD PE 단서의 backing 종류는 현재
`VirtualQueryEx` 결과와 VAD private 속성으로 구분하며, `image_pe`, `mapped_pe`,
`section_pe` 또는 `vad_pe`를 사용한다. 정보가 모순되거나 부족하면 private로
추정하지 않는다. `*_wiped`는 헤더 이상 단서이며, PE의 존재만으로 실제 실행을
판정하지 않는다. 재현과 수정 후 결과는 [2026-10-23 KMON 실검증](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_LIVE_VALIDATION_20261023.md)에 있다.

`!kmon stop`은 수집을 멈추고 분석을 합류시킨 뒤 캡처·저장을 정리한다. 이후 iotrace를 drain/disarm하고 장치 참조를 해제한다. disarm 실패 시 장치 참조와 활성 상태를 남겨 재시도를 허용한다.

## 정확한 빌드의 객체 명세

명세는 선택 사항이다. 지정하지 않아도 범용 이미지·참조·영역 검사는 동작한다. 생성기는 x64 PE와 GUID/age가 일치하는 private PDB를 사용한다. 실행 구간, 재배치 목록, 이미지/PDB SHA-256을 저장하고, 객체 타입 크기와 vftable 심벌 및 슬롯의 함수 범위를 DIA로 확인한다. 필요한 심벌을 확인할 수 없으면 생성에 실패한다.

입력 레이아웃은 해당 빌드에서 검사할 수 있는 안정적인 객체 루트와 vptr 위치를 명시한다. 숫자는 16진수이다. `indirect=1`이면 root RVA에 객체 포인터가 들어 있고, `0`이면 객체 자체가 들어 있다. secondary vptr도 같은 객체의 별도 offset으로 지정한다.

```text
# object <name> <root-rva> <object-size> <indirect-0-or-1>
object player 12000 80 1
# vptr <object-name> <vptr-offset> <vftable-rva> <slot-count>
vptr player 0 24000 4
vptr player 20 24040 2
```

위 숫자는 형식 예시이며 실제 게임에 적용할 값이 아니다. 슬롯 허용 범위는 참조 이미지의 vftable 포인터와 PDB 함수 범위에서 생성한다. 런타임에 생성되는 임의의 힙 객체 목록을 자동으로 추정하지 않는다. 루트의 객체 수명은 게임이 보장해야 하며, 검사 중 루트나 vptr가 바뀌면 불완전 관측으로 남긴다.

```powershell
.\x64\Release\KnLiveDbg.exe --game-manifest create game.exe game.pdb layout.txt game.knmanifest
.\x64\Release\KnLiveDbg.exe --game-manifest verify game.knmanifest game.exe
```

레이아웃 대신 `-`를 주면 이미지 정보만 생성한다. 생성기는 기존 출력 파일을 덮어쓰지 않는다. 명세는 버전 1의 엄격한 텍스트 형식이며, 범위 초과·중복 객체/vptr·알 수 없는 후행 토큰을 거부한다.

```text
!kmon start /name game.exe /manifest C:\build\game.knmanifest /background
```

현재 자동 적용 대상은 감시 프로세스의 메인 이미지이다. SHA-256, PDB GUID/age, 실행 구간, 재배치 집합을 확인한 뒤 객체 규칙을 활성화한다. 불일치는 `coverage.manifest`로 남고 범용 검사는 계속한다. 슬롯이 허용 함수 범위 안에 있어도 코드 목적지 검증을 별도로 수행한다. `/manifest`는 첫 start에 지정하며 변경하려면 stop 후 다시 시작한다.

<a id="game-object-lifetime"></a>

### 게임이 발행한 객체 세대와 컨테이너 소속 확인

수명을 제공하는 x64 게임은 검사할 객체마다 메인 이미지의 읽기·쓰기 가능한 데이터 섹션에 `KnGameObjectSlotV1` 레지스트리 항목을 둔다. `ContainerId`는 이 빌드에서 정한 컨테이너 식별자이고 `MemberAddress`는 그 컨테이너에 실제 등록된 완전한 객체의 주소다. `Generation`은 새 할당마다 바뀐다. 한 프로세스 수명 동안 세대와 발행 번호를 재사용하지 않는 것이 이 계약의 전제다. [레지스트리 구조](../shared/KnGameObjectLifetime.h)

게임은 하나의 쓰기 주체가 생성·소멸, 루트 교체, 컨테이너 가입·탈퇴와 객체 상태 변경을 발행하도록 동기화한다. 변경을 시작하기 전에 `Sequence`를 홀수로 만들고, 관련 쓰기가 모두 끝난 뒤 다음 짝수로 발행한다. 두 경계에는 메모리 배리어가 필요하다. 0은 미발행이다. `Phase` 값은 0 비어 있음, 1 생성 중, 2 활성, 3 소멸 중, 4 GC 진행 중이다. [Windows Interlocked 동기화](https://learn.microsoft.com/en-us/windows/win32/sync/interlocked-variable-access)

생성용 레이아웃에 `lifetime <객체명> <레지스트리 RVA> <컨테이너 ID>`를 추가한다. 해당 객체의 각 `vptr` 행에는 PDB의 하위 객체 타입명을 마지막에 붙인다. 생성기는 레지스트리의 다섯 필드와 타입·크기·오프셋을 검사한다. vptr에는 루트 타입 또는 고정 오프셋의 직접 비가상 기저 타입을 사용할 수 있다. PDB의 vftable 심벌도 완전한 객체 타입과 해당 기저 타입에 대응해야 한다. 아래는 자체 테스트 게임을 본뜬 레이아웃이다. RVA와 컨테이너 ID는 빌드에서 제공한 16진수 값으로 채운다. [DIA 기저 클래스 정보](https://learn.microsoft.com/en-us/visualstudio/debugger/debug-interface-access/baseclass?view=vs-2022)

```text
object player 12000 10 1
lifetime player 12100 17
vptr player 0 24000 1 Primary
vptr player 8 24010 1 game::Secondary
```

`--game-manifest create`는 수명 규칙이 있을 때 v2를 발행한다. 기존 레이아웃은 v1으로 저장한다. KMON은 대상 루트와 레지스트리의 멤버 주소가 일치하고, vptr·슬롯을 읽기 전후에 컨테이너·세대·활성 상태와 발행 번호가 모두 같을 때 `reported_active_member`를 기록한다. 생성·소멸 중이거나 읽는 도중 발행이 바뀌면 `coverage.game_object`에 이유를 남긴다. 검사 시점에는 원래 슬롯 값을 보존하고, 보류한 결과의 코드 목적지 검사는 예약하지 않는다.

| 이벤트 필드 | 해석 |
| --- | --- |
| `before_*`, `after_*` | 각 관측에서 읽은 발행 번호, 세대, 컨테이너, 멤버 주소와 상태. 읽기에 실패한 필드는 생략한다. |
| `observer_begin_uptime_ms`, `observer_end_uptime_ms` | 검사 시작과 종료를 수집기 PC의 가동 시간(밀리초)으로 나타낸다. |
| `vptr_role`, `subobject_type`, `subobject_size` | 명세가 지목한 primary·secondary vptr와 하위 객체. 활성 멤버에서 확인한 경우 하위 객체 주소도 기록한다. |
| `manifest_file_sha256`, `image_sha256` | 실제 읽은 명세 파일과 선택한 PE의 SHA-256. 기존 `manifest_sha256` 필드는 이미지 해시를 유지한다. |
| `lifetime_qualified_vptrs`, `lifetime_deferred_vptrs` | 한 번의 순회에서 게임의 수명 발행을 확인했거나 보류한 vptr 규칙 수. v1 규칙의 수명 상태는 `not_declared`다. |

같은 주소가 새 세대로 재등장하면 KMON은 이벤트 링에 새 `observation.game_object`를 남긴다. 정상 세대의 반복은 같은 발행 번호일 때 중복으로 처리한다. 이 결과의 신뢰 범위는 선택한 명세와 게임의 발행 계약에 한정된다. 게임 자체가 거짓 상태를 발행한 경우, 제3자 엔진의 할당 이력, 해당 코드의 실행 여부는 다른 소스의 확인이 필요하다. [실제 다중 상속 객체 검증](VALIDATION.md#game-object-lifetime-validation-on-2026-11-22)

## 재현 가능한 검증

```powershell
.\tools\validate-kmon-core.ps1
.\tools\validate-kmon-core.ps1 -Configuration Debug
.\tools\validate-kmon-core.ps1 -Sanitize
.\tools\validate-kmon-manifest.ps1
.\x64\Release\KnLiveDbg.exe --self-test console
.\x64\Release\KnLiveDbg.exe --self-test timeline
# 관리자 PowerShell: 실제 드라이버와 6개 자체 프로세스 대조군
.\tools\validate-kmon-live.ps1 -ObserveSeconds 180 -ProbeDriver
.\tools\validate-kmon-live.ps1 -ObserveSeconds 180 -ProbeDriver -RequireQueueHealth
```

핵심 테스트는 네이티브 File 핸들 스냅샷, 25개 PID 순환, 닫힘·재등장·PID 재사용, 장치 스택 대조군, 다중 실행 섹션과 페이지 경계 재배치, 분기 순환/읽기 실패, COW와 매핑 재사용을 검사한다. 자체 EXE의 두 번째 실행 페이지 중간 바이트를 변경했다 복구하는 시험도 포함한다.

콘솔 테스트는 자체 RX 페이지를 캡처한 뒤 원본을 해제하고, 지연시킨 저장 스레드가 원래 바이트를 보존했는지 확인한다. 명세 테스트는 실제 다중 상속 C++ EXE/PDB를 빌드해 primary·secondary vptr 명세를 생성하고, 잘못된 바이너리·PDB·문법을 거부하는지 검사한다.

적대적 리뷰에서 추가한 회귀는 다음 실패 조건을 다룬다.

- 종료 큐에 남은 600개 영역 메타데이터와 마지막 상태 기록의 누락.
- 늦게 도착한 캡처, 영역 중간의 해제, 포함 관계의 오래된 기록, 주소 재사용 후의 잘못된 참조 연결.
- 이미지 식별 실패 후 복구 시 첫 페이지를 건너뛰는 검사 커서와 동일 경로의 참조 파일 교체.
- 저장 실패 시 예산 누수, 실패한 후보 캡처의 재시도, 이미 저장한 세대의 중복 캡처.
- 실행·비실행 섹션 중첩, 짧은 헤더, 파일 밖 raw data 및 헤더와 섹션의 중첩.
- 큰 페이지 내부의 모듈 사이 빈 구간, 그 구간부터 재개하는 순회, 큰 페이지 PAT 비트와 물리 주소의 분리.
- 큰 사용자 페이지에서 VAD 빈 구간과 비실행 VAD가 섞인 경우의 기록 순서. 결과 상한 1개에서도 앞 구간을 반복하지 않고 전체 페이지를 끝까지 처리하는지 확인한다.
- 경로 검사 전 또는 도중에 변경된 포인터 슬롯과 캡처 뒤 늦게 바뀐 슬롯의 재검증.
- 용량 초과 목록에서 미완료 범위가 계속 퇴출되는 꼬리 페이지 누락, PID 재사용 시 다음 순회 차례의 변경.
- 실제 물리 읽기와 전후 번역의 PFN 모순, 상위 PS 예약 비트와 큰 페이지 예약 주소 비트의 실행 권한 오판.
- 다시 관측한 사건이 예전 위치에 남아 제한된 출력에서 빠지는 정렬 오류.
- 한 번만 바뀐 이미지 바이트, 두 번째 읽기의 실패, 폐기된 INIT와 검사 중 바뀐 PE 식별.
- 루트 슬롯은 같지만 중간 분기 코드 또는 RIP 상대 간접 슬롯이 바뀐 경로.
- 정상 export 전달과 다른 함수/ordinal, 순환·잘린 전달 문자열, 파일 조회 오류 및 반복 증거의 수명 경계.
- VAD 전용 PE 후보가 로더 목록을 오염시키는 누락과 private/image/mapped/미확정 backing 분류.

추가로 감시 대상 변경과 종료의 로깅 제어를 직렬화하고, 객체 보고 캐시를 규칙·슬롯 수로 제한했다. 초기 수집 순번부터 링 손실을 계산하며, 명세 생성 중에는 이미지와 PDB가 교체되지 않도록 읽기 핸들을 유지한다.

현재 릴리즈와 실제 KMON의 날짜별 결과는 [검증 현황](VALIDATION.md)에 모았다.
13개 대조군·실제 vctip·배경 이미지 범위의 반복 검증은
[현재 체크리스트](MANUAL_TEST_CHECKLIST.md#kmon-all-process-validation)와
[fixture 안내](KMON_TEST_TARGET.md)를 사용한다. 합성·자체 프로세스·실호스트·
외부 표본 비교를 구분하며, 한 환경의 통과를 전체 커널 수명·게임 호환성·
장시간 오탐률 보증으로 해석하지 않는다.
