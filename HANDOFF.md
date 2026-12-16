# KnLiveDbg 구현 인수인계

2026-12-16 KST · `main` · Gate 4 · P09, P16

**이벤트 기록 시간은 줄었지만 혼합 부하에서 페이지 기록 스레드가 대기열 여유를 기다린 시간은 늘었다.** 두 빌드를 8회씩 비교했다. 혼합 부하에서 `RecordEvent` 누적 시간은 10.84초에서 3.86초로 줄었다. 재개한 대기는 16건 1.09초에서 19건 2.12초로 늘었고 이 중 1.49초는 소비 호출 밖에서 발생했다.

## 이번 단계에서 완료한 항목

- [이벤트 기록 구간](docs/ARCHITECTURE.md#recording-a-diagnostic-event)을 준비, 잠금과 복사, 필터, 링 버퍼, 로그와 출력으로 나눴다. 비활성 상태이거나 종료 중이면 로그 잠금 안에서 열린 파일을 확인한다. 기록할 수 없을 때는 직렬화를 생략한다. 종료 요청 전에 연 파일에는 계속 기록한다.
- [고정 입력 시험과 부하 비교](docs/VALIDATION.md#event-recording-on-2026-12-16)에서 이전 형식과 새 형식으로 만든 5,152쌍의 UTF-8 바이트가 모두 일치했다. 같은 이벤트의 직렬화 중앙값은 19µs에서 7µs로 줄었다. 로그를 켠 2,048건에서는 기록 시간의 90.7%를 파일 쓰기 구간에서 보냈다. 10ms 예산을 넘긴 소비 호출은 페이지 단독 159/279회에서 67/310회, 혼합 부하 225/400회에서 56/257회로 줄었다.
- [재생 절차](docs/COMMAND_REFERENCE.md#measure-event-recording)와 [분석기](tools/analyze-record-events.py)를 추가했다. 중복 순번, 합계를 맞춘 가짜 출력 요청, 해시를 다시 계산한 출처 변경을 거부했다. 두 빌드 모두 종료 시험에서 파일 272개를 다시 열었다. 캡처 이벤트 16건과 시간 기록 17건이 빠진 결과는 부분 확인으로 남겼다. 드라이버는 로드하지 않았다.

## 앞서 완료한 진단 이벤트 소비 시간 측정

**페이지 기록 스레드의 대기 시간 중 소비자가 다음 이벤트를 꺼낼 때까지 걸린 비중은 페이지 단독 92.0%, 혼합 부하 85.3%였다.** 재개한 대기 23건과 22건을 각각 합산했다. 종료 요청으로 대기를 끝낸 8건은 별도 집계했다.

- [진단 이벤트 처리](docs/ARCHITECTURE.md#diagnostic-event-consumption)에서 호출 사이의 간격, 준비 시간, 인출 건수와 개별 기록 시간을 구분했다. 대기열이 384건에서 383건으로 줄어든 시각과 기록 스레드가 여유를 확인한 시각을 인출 순번으로 대조한다.
- [두 시험을 8회씩 실행](docs/VALIDATION.md#diagnostic-event-consumption-on-2026-12-16)했다. 10ms 예산을 준 호출 중 페이지 단독 372회에서 206회, 혼합 부하 322회에서 167회가 실제로 10ms보다 길었다. 개별 이벤트 기록은 최장 983.96ms가 걸렸다. 호스트 한 대에서 확인한 경과 시간으로 스레드가 실행되지 않은 시간도 포함한다.
- [재생 절차](docs/COMMAND_REFERENCE.md#replay-diagnostic-drains)와 [분석기](tools/analyze-diagnostic-drain.py)를 추가했다. 소비자 통계와 함께 가짜 이벤트 한 건을 추가한 기록 두 개를 거부했다. 대기 중 종료한 시험에서도 매번 파일 272개를 다시 열어 대조했다. 캡처 이벤트 16건과 시간 기록 17건이 빠진 결과는 부분 확인으로 남겼다. 드라이버는 로드하지 않았다.

## 앞서 완료한 페이지 파일 닫기 이후의 지연 측정

파일을 닫은 후의 누적 처리 시간 중 진단 대기열의 여유를 기다린 비중은 페이지 단독 89.2%, 혼합 부하 82.7%였다. 각 8,192건 중 실제로 대기한 페이지는 35건과 18건이었다. 한 장비에서 실행한 시험으로, 파일을 쓰거나 버퍼를 비우는 데 걸린 시간은 이 비율에 포함하지 않았다.

- [페이지 저장 이후의 보고 시간](docs/ARCHITECTURE.md#page-reporting-after-file-close)을 해시 계산, 이벤트 작성, 대기열 진입 전 대기, 실제 편입과 반환까지 구분했다. 캡처 이벤트와 작업 시간 기록의 편입 결과를 정상 작업과 종료 작업별로 집계한다. [실행 방법](docs/COMMAND_REFERENCE.md#measure-page-reporting)과 [독립 분석기](tools/analyze-page-reporting.py)를 추가했다.
- [같은 입력으로 8회씩 실행](docs/VALIDATION.md#page-reporting-after-file-close-on-2026-12-16)해 매번 세 조건에서 파일 272개씩을 다시 열어 내용까지 확인했다. 대기 중 종료를 요청하고 소비를 보류한 경우에는 캡처 이벤트 16건과 시간 기록 17건이 누락됐다. 분석기는 남은 255건의 백분위수를 전체 272건의 집계와 구분한다.
- 같은 빌드에서 기존 부하 시험도 8회 실행했다. 파일 닫기부터 반환까지 P99는 페이지 단독 181µs, 혼합 부하 153µs였다. 최댓값은 각각 229.6ms, 362.0ms였다. 자체 프로세스의 메모리만 읽었고 드라이버는 로드하지 않았다.

## 앞서 완료한 페이지 대기열과 동시 처리

읽기 완료부터 파일 닫기까지 P99는 페이지 단독 2.07초, 혼합 부하 4.67초였다. 이전 단계에서 페이지 384건을 먼저 쌓고 기록 스레드를 시작한 한 장비의 결과다. 실제 배포 환경의 지연 한도는 별도 검증이 필요하다.

- [페이지 대기열](docs/ARCHITECTURE.md#page-backlog-and-overlapping-calls)의 최대 점유량과 읽기 스레드가 대기한 횟수·시간을 기록한다. 진입 거부와 페이지 손실, 진단 이벤트 유실을 구분한다. [실행 및 재검사 방법](docs/COMMAND_REFERENCE.md#measure-page-backlog)과 [분석기](tools/analyze-publication-load.py)를 추가했다.
- [자체 프로세스 8회 실측](docs/VALIDATION.md#page-backlog-and-overlapping-calls-on-2026-12-16)에서 두 부하 모두 매번 읽기와 쓰기 또는 버퍼 비우기 호출이 겹쳤다. 각 8,192건 중 페이지 단독 2,833건, 이미지와 증거 묶음을 함께 처리할 때 3,445건이었다. 드라이버는 로드하지 않았다.
- 원본 해제 후 페이지 파일 20,488개와 증거 묶음 32개를 다시 열고, 비교 기록 48개를 재생했다. 대기열이 꽉 찼을 때 512건은 저장되고 한 건이 거부됐다. 독립 페이지를 처리하는 도중 종료를 요청해도 보류한 비교 기록을 다음 이미지보다 먼저 저장했다. 파일 쓰기 도중의 중단과 전원 장애는 검증하지 않았다.

## 앞서 완료한 이미지 비교 기록의 저장 순서 조정

증거 묶음 대기 중앙값은 183.2ms에서 123.5ms로 줄었고, 뒤의 페이지 대기는 192.7ms에서 234.7ms로 늘었다.

- [이미지 비교 기록의 저장 순서](docs/ARCHITECTURE.md#image-sweep-publication-turns)를 조정했다. 원본 이미지 기록을 저장한 뒤 다음 차례인 독립 증거 묶음이나 페이지를 최대 한 건 먼저 처리한다. 다른 저널 작업이 먼저거나 종료 요청이 보이면 비교 기록부터 저장한다. 대기 시간과 판정 근거 작성, 파일 저장, 저널 반영, 색인 시도 후 반환을 따로 기록한다.
- [고정 대기열 두 종류와 반복 유입 실측](docs/VALIDATION.md#image-sweep-publication-turns-on-2026-12-16)에서 증거 묶음 없이 페이지가 다음 차례였을 때는 16회 모두 대기가 줄었다. 세 작업이 모두 대기한 경우 새 순서에서 후속 비교 기록 저장 시간의 68.3%를 판정 근거 작성에 썼다. 페이지 대기가 가장 길었던 790.0ms 중 근거 작성이 402.8ms, 파일 저장이 167.1ms였다. 반복 유입은 매번 앞선 두 작업과 비교 기록의 완료를 확인하고 다음 입력을 준비했다. 연속 과부하나 실시간 상한은 검증하지 않았다.
- [독립 검사](tools/test-publication-scheduling.py)와 복구 시험에서 수집 160건의 저널 592개 구간을 확인했다. 원본 제거 뒤 비교 기록 208건을 재생했다. 비교 기록 저장이 막힌 16건은 누락을 확인했다. 독립 파일 충돌 뒤에도 후속 기록을 저장했고, 종료 때까지 읽지 못한 두 번째 페이지 4,096바이트는 미관측으로 남았다. 드라이버는 로드하지 않았다.

## 앞서 완료한 증거 묶음과 이미지 기록 저장 시간 측정

저장 순서 변경 전에는 32회 모두 이미지 저장 작업이 먼저 실행됐고, 증거 묶음 대기 시간의 98.0%가 이 작업과 겹쳤다. 이때는 후속 비교 기록을 저장한 뒤에 이미지 작업의 반환 시각을 기록했다.

- [증거 묶음과 이미지 기록](docs/ARCHITECTURE.md#evidence-and-image-publication-timing)을 실제로 포함한 읽기부터 추적했다. 원본 파일 확정, 새 저널 기록 검증과 반영, 색인 시도 후 반환, 수집 종료 장부의 시각을 나눴다. 재사용한 기록에는 새 반영 시각을 부여하지 않는다.
- [독립 검사](tools/test-publication-scheduling.py)는 각 입력을 작업 ID로 구분하고 실제 저장 순서대로 시각을 대조한다. 원본이 남아도 저널 반영에 실패한 경우, 일부 파일만 남은 경우, 필요한 재현 기록이 빠진 경우와 기존 파일 충돌을 확인했다.
- [32회 실측](docs/VALIDATION.md#evidence-and-image-publication-on-2026-12-16)에서 마지막 읽기부터 저장 완료까지 중앙값은 이미지 기록 111.4ms, 증거 묶음 220.2ms였다. 원본 파일 224개를 다시 열고 저널 구성원 128개를 대조했다. 이미지 저널 호출이 반환된 뒤 작업이 끝날 때까지의 시간이 증거 묶음 전체 대기의 43.5%였다. 이전 측정에서는 이 구간에 포함된 개별 작업의 비용을 구분하지 못했다.

## 앞서 완료한 페이지 저장 시간 측정

정상 페이지 1,024개 중 1,018개에서 읽은 뒤 가장 오래 걸린 구간은 저장 대기였다.

- [페이지별 저장 시간](docs/ARCHITECTURE.md#page-read-and-publication-timing)을 수집 번호, 캡처 번호, 조각 위치로 연결했다. 읽기 호출, 대기열 진입과 인출, 쓰기, 버퍼 비우기와 파일 닫기를 같은 시계로 잰다. 닫기 실패도 저장 실패로 판정한다.
- [독립 검사](tools/test-publication-scheduling.py)에서 각 페이지의 시간 순서와 해시, 종료·실패·시점 미상의 분모와 구간별 백분위수를 대조했다. 코어에서 쓰기·버퍼 비우기·닫기 실패를 주입했다. 실제 파일 생성 차단과 용량 한도 소진도 확인했다.
- [16회 실측](docs/VALIDATION.md#captured-page-publication-on-2026-12-16)에서 읽기 완료부터 닫기까지 중앙값은 저장 스레드를 먼저 시작하면 46.6ms, 원본 메모리를 해제하고 시작하면 40.2ms였다. 정상 1,024개와 종료 중 32개를 다시 열어 원본과 대조했다. 두 조건 모두 첫 저장 작업에 앞서 모든 페이지가 대기열에 들어갔다. 동시 처리 효과와 목표 지연은 아직 판단할 수 없다.

## 앞서 완료한 자식 종료 순서 대조

자식들에게 종료를 모두 요청한 뒤 확인하자 기존 대상의 관측 공백 중앙값이 390ms에서 218ms로 줄었다. 종료를 확인하는 동안 조사는 여전히 멈춘다.

- [종료 순서 대조](docs/BENCHMARK_CORPUS.md#compare-serial-and-batched-exit-requests)에 `--removal-rounds`를 추가했다. 두 구간 모두 초기 12개 세대를 유지하고 신규 자식을 4개씩 편입한다. 종료 요청을 하나씩 보내고 확인하는 방식과 모두에게 보낸 뒤 확인하는 방식을 대조한다.
- [재생 도구](tools/owned_module_removal.py)는 각 자식의 요청·응답, 프로세스 종료와 작업 개체 구성 복귀를 검증한다. [실패 시험](tools/test-owned-module-removal.py)에서 요청이나 확인을 일부만 마친 시도도 분모에 남겼다. 작업자 오류 기록에 제어기 줄 번호를 추가해 실행 당시의 파일 해시와 대조할 수 있다. 이전 시험의 중단 원인은 확정할 수 없다.
- [실측 16회](docs/VALIDATION.md#module-coverage-across-exit-requests-on-2026-12-16)에서 기존 대상 192개 중 일괄 요청으로 공백이 줄어든 대상은 173개, 같은 대상은 4개, 늘어난 대상은 15개였다. 종료 전후 1초 초과는 순차 36건, 일괄 0건이었다. 신규 대상의 첫 관측까지 1초가 넘은 경우는 종료 요청 전에도 있었다. 모든 실행이 강제 정리 없이 끝났다.

## 앞서 완료한 묶음별 편입 시험

- [묶음별 편입 시험](docs/BENCHMARK_CORPUS.md#compare-whole-and-incremental-admission)에 `--admission-rounds`를 추가했다. 두 구간 모두 이미지 비교와 초기 대상 12개 조사를 유지한다. 신규 자식 12개 또는 24개를 한꺼번에 편입하거나 준비된 순서대로 4개씩 편입한다. 묶음마다 별도 조사를 완료한다.
- [재생 도구](tools/owned_module_pipeline.py)가 묶음별 첫 조사와 구성원, 전체 편입 전 첫 성공, 신규 대상 대기와 기존 대상 공백을 대조한다. 앞 묶음의 첫 성공이 뒤이은 자식 준비 및 이미지 비교와 겹쳤는지 확인한다. 취소와 일부 편입 뒤 실패는 전체 실행 수에 남긴다.
- [한 장비의 8회 측정](docs/VALIDATION.md#incremental-module-admission-on-2026-12-16)에서 준비부터 첫 성공까지 1초를 넘긴 신규 대상은 방식별 144개 중 일괄 편입 96개, 묶음별 편입 1개였다. 초기 대상 96개 중 61개는 묶음별 편입에서 유입 구간 최장 공백이 늘었다. 신규 집단의 등급별 구성은 8쌍 모두 달랐다.
- 별도 16회에서도 신규 대상 대기 중앙값은 1,562ms에서 281ms로 줄었다. 전체 수명 기준으로 초기 대상 192개 중 48개가 1초 한도를 넘었다. 48건 모두 신규 집단 제거 구간을 걸쳤다. 가장 긴 2,328ms 중 2,156ms가 제거와 구성 확인에 쓰였다. 두 측정의 24회는 모두 강제 정리 없이 종료했다.

## 앞서 완료한 신규 자식 준비 중 관측 시험

- [신규 자식 준비 중 관측 시험](docs/BENCHMARK_CORPUS.md#keep-observing-during-child-startup)에 `--pipeline-rounds`를 추가했다. 이미지 비교를 계속하면서 신규 집단 준비를 기다리는 방식과 별도 스레드에서 준비하는 동안 기존 대상을 계속 조사하는 방식을 대조한다. 두 방식 모두 전체 집단을 한 번에 편입하고 편입 뒤 같은 횟수로 조사한다.
- [재생 도구](tools/owned_module_pipeline.py)가 준비 중 추가 조사, 전체 집단 인계와 편입, 신규 자식의 첫 성공, 초기 자식의 미선택과 관측 공백을 확인한다. 신규 자식 준비와 이미지 비교, 기존 대상의 모듈 확인 성공이 실제로 겹치지 않으면 해당 비교를 보류한다.
- [한 장비의 8회 측정](docs/VALIDATION.md#module-coverage-during-child-startup-on-2026-12-16)에서 준비 중 274회 추가 조사했다. 초기 자식별 최장 공백은 유입 구간 전체에서 중앙값 기준 2,298ms 줄었고 편입 뒤에는 16ms 늘었다. 신규 자식의 준비 완료부터 편입까지 대기 중앙값은 1,063ms에서 1,359ms로 늘었다. 신규 집단의 등급별 구성이 8쌍 중 7쌍에서 달랐다.
- 별도 16회에서는 유입 구간의 1초 초과가 192개 중 192개에서 0개로 줄었다. 고정 작업의 초기 자식 192개 중 1개는 준비 후 첫 관측까지 1,094ms 걸렸다. 24회 모두 강제 정리 없이 종료했다. 시간 초과와 일부 자식만 준비된 뒤 실패한 실행은 별도 시험에서 전체 분모에 남기고 비교에서 제외했다.

## 앞서 완료한 신규 유입과 이미지 비교 동시 부하 시험

- [신규 유입과 이미지 부하 대조](docs/BENCHMARK_CORPUS.md#measure-arrivals-during-image-sweeps)에 `--burst-rounds`를 추가했다. 각 작업은 같은 초기 자식 12개를 계속 조사한다. 고정 작업은 유휴 상태와 이미지 비교를, 유입 작업은 신규 자식 12개 또는 24개가 편입될 때 4MiB·32MiB 이미지를 함께 비교한 경우와 비교하지 않은 경우를 대조한다.
- [재생 도구](tools/owned_module_burst.py)가 신규 자식의 시작과 할당, 초기 자식의 모듈 확인, 신규 자식의 첫 성공이 실제 비교 구간과 겹쳤는지 확인한다. 신규 집단 제거와 초기 구성 회복을 검증하고 편입 전 대기와 편입 후 공백을 구분한다. 실행 순서나 필수 중첩을 확인하지 못한 비교는 보류한다.
- [한 장비의 8회 측정](docs/VALIDATION.md#module-arrivals-during-image-sweeps-on-2026-12-16)에서 유입 작업의 초기 자식 96개 모두 1,000ms 한도를 넘겼다. 고정 작업은 96개 모두 한도 이내였다. 가장 긴 공백 4,485ms 중 3,953ms가 자식 시작·확인과 겹쳤다. 매번 두 신규 집단의 등급별 구성이 달라 이미지 비교만의 영향으로 단정할 수 없다.
- 조사 간격을 25ms 이상, 구간당 16회로 달리한 별도 16회에서도 초기 자식 192개 모두 유입 작업에서 한도를 넘겼다. 고정 작업에서는 0개였다. 두 실측은 각각 집계했고 24회 모두 강제 정리 없이 종료했다. 32회 규모의 합성 재생에서는 실행 시각이 겹친 비교를 모두 보류했다.

## 앞서 완료한 대형 이미지 비교 부하 시험

- [이미지 비교 부하 시험](docs/BENCHMARK_CORPUS.md#measure-module-coverage-during-image-sweeps)에 `--image-rounds`를 추가했다. 각 작업에서 초기 자식 12개를 계속 조사한다. 유휴 구간과 부하 구간의 순서를 바꾸고 부하 제거 뒤의 회복도 기록한다. 대조군에도 같은 파일과 메모리 사본을 준비한다.
- [재생 도구](tools/owned_module_image.py)가 검증한 2MiB 단위 비교 구간과 실제 조사·모듈 확인 호출이 겹쳤는지 대조한다. 실행 순서나 중첩을 확인하지 못하면 해당 비교를 보류한다. 중지 요청과 응답 사이 시간, 그 전후를 잇는 관측 공백도 분리했다.
- [한 장비에서 8회 측정](docs/VALIDATION.md#module-coverage-during-image-sweeps-on-2026-12-16)했다. 1,489회에 걸쳐 총 10,296MiB를 비교했다. 부하 구간의 조사 256회 중 249회, 모듈 확인 2,016회 중 1,932회가 비교와 겹쳤다. 부하와 유휴 구간의 최장 공백 차이 중앙값은 30ms, 대조군은 0ms였다. 양쪽 초기 자식 모두 전체 관측 기간에 1,000ms 한도를 넘지 않았다. 한 장비의 합성 부하로 운영 지연이나 인과관계를 확정할 수 없다.
- 의도적으로 부모를 종료하는 시험에서 끊긴 응답 경로에 쓰는 문제를 고쳤다. 별도 시간 초과 시험에서는 활성 프로세스가 0개가 된 뒤에도 임시 파일이 남아 공유 위반이 해소될 때까지 삭제를 재시도하도록 수정했다. 같은 시험에서 남은 파일과 활성 프로세스는 0개였고 시간 초과 건은 비교에서 제외됐다. 수정 후 본 측정 8회 모두 강제 정리 없이 종료했다.

## 앞서 완료한 순차 시작과 사전 준비

- [순차 시작과 사전 준비 대조](docs/BENCHMARK_CORPUS.md#compare-serial-and-prepared-arrivals)에 `--entry-rounds`를 추가했다. 6개 또는 12개를 미리 준비한 집단과 유입 시점에 차례로 시작한 집단을 같은 작업에서 비교한다. 초기 12개는 다섯 구간 내내 같은 세대와 등급을 유지한다. 각 집단을 제거하고 초기 구성으로 돌아왔는지 확인한다.
- [재생 도구](tools/owned_module_entry.py)가 준비·할당·조사 편입·첫 성공을 구분한다. 초기 자식은 유입 직전과 직후의 성공 사이 간격, 구간 안의 최장 공백, 직전 기준 구간과의 차이를 각각 확인한다. 편입 전 대기도 전체 수명의 한도 판정에 포함했다.
- [한 장비에서 8회 측정](docs/VALIDATION.md#serial-and-prepared-arrivals-on-2026-12-16)했다. 신규 유입이 있는 작업에서 초기 96개 모두 순차 시작 때 유입 전후 관측 간격이 더 길었다. 같은 자식끼리 구한 차이의 중앙값은 517ms였다. 고정 부하의 같은 비교에서는 96개 중 17개가 길었고 중앙값은 0ms였다.
- 준비부터 편입까지 1,000ms를 넘긴 신규 자식은 사전 준비 72개 중 72개, 순차 시작 72개 중 1개였다. 편입부터 첫 관측까지 중앙값은 둘 다 109ms였다. 신규 집단의 등급별 구성이 매번 달라 시작 방식만의 효과로 단정할 수 없다. 8회 모두 강제 정리 없이 종료 후 활성 프로세스가 0개였다.

## 앞서 완료한 부하 제거 전후 대조

- [부하 제거 전후 대조](docs/BENCHMARK_CORPUS.md#compare-the-same-children-before-and-after-churn)에 `--recovery-rounds`를 추가했다. 한 작업 안에서 초기 세대와 등급을 유지한다. 신규 유입 6개·12개와 교체 주기 8회·16회를 조합하고, 두 번째 묶음에서는 조건 순서와 고정·교체 부하의 실행 순서를 뒤집었다.
- [재생 도구](tools/owned_module_recovery.py)가 세대별로 선택되지 않은 조사 횟수와 최장 연속 횟수, 선택 후 실패, 구간별 공백을 구분한다. 추가한 자식의 종료를 확인한 뒤 작업 개체 목록에 초기 12개만 남아야 회복 구간을 시작한다. 종료 직후 목록에 남은 자식은 별도 대조에서 72건 중 37건 관측했다. 최초 예비 시험의 실패 원인은 목록이 없어 확정할 수 없다.
- [실측 8회](docs/VALIDATION.md#module-coverage-after-load-removal-on-2026-12-16)에서 부하별로 16회 준비 후 유입 전·교체 중·제거 후를 각각 64회 조사했다. 교체 부하에서 초기 세대 96개 모두 유입 전보다 최장 공백이 길어졌다. 제거 후에도 36개는 유입 전보다 길었다. 같은 구간을 비교한 고정 부하에서는 각각 14개와 21개였다.
- 전체 수명 중 1,000ms 초과는 교체 부하 48/96개, 고정 부하 2/96개였다. 교체 부하의 최장 공백 1,797ms 중 1,218ms는 자식 12개를 차례로 시작한 시간과 겹쳤다. 초기 구성 복귀를 확인한 뒤 156ms 이내에 모든 초기 세대를 다시 관측했다. 8회 모두 강제 정리 없이 종료 후 활성 프로세스가 0개였다. 한 장비에서 조건별로 두 번 측정한 결과다.

## 앞서 완료한 지속 부하와 반복 교체

- [지속 부하 계획](docs/BENCHMARK_CORPUS.md#measure-sustained-module-coverage)에 `--steady-rounds`와 `--cadence-ms`를 추가했다. 고정 부하와 교체 부하를 각각 16회 준비 조사한 뒤 본 측정을 시작한다. 교체 부하에서는 새 세대 6개를 추가하고 이후 16회마다 먼저 들어온 2개를 바꾼다. 초기 12개는 유지한다.
- [재생 도구](tools/owned_module_steady.py)가 세대별 수명, 등급별 순환과 우선 배정, 교체 순서를 대조한다. 준비·본 측정 경계에 걸친 공백은 전체 길이로 한도 초과 여부를 판정한다. 각 구간의 최장 공백 중 대상 변경과 주기 대기에 겹친 시간을 따로 표시한다.
- [실측 1회](docs/VALIDATION.md#sustained-module-coverage-on-2026-12-16)는 두 부하를 합쳐 약 11분 13초 걸렸다. 각 부하의 본 조사 640회에서 초기 12개 세대의 최장 공백은 고정 부하 2,484ms, 교체 부하 3,125ms였다. 전체 수명 기준 2,000ms 초과는 각각 12개 중 7개와 97개 중 40개였다. 강제 정리 없이 작업 개체의 활성 프로세스가 0개임을 확인했다.
- 두 최장 공백 모두 대상이 네 번 연속 조사 목록에 있었고 네 번째에 선택됐다. 교체 부하의 최장 공백 중 3,109ms는 주기 대기에 겹쳤다. 실제 자식 교체와 겹친 시간은 없었다. 초기 등급별 대상 수가 서로 달라 교체만의 영향은 확인하지 못했다.

## 앞서 완료한 자식 시작 방식과 조사 간격 대조

- [실행 계획](docs/BENCHMARK_CORPUS.md#compare-child-startup-and-census-spacing)에 `--startup-study`를 추가했다. 초기 자식 12개를 한 개씩 시작하고 확인하는 방식과 모두 시작한 뒤 확인하는 방식을 각각 25ms·100ms 조사 간격과 조합한다. 네 번씩 묶어 순서를 번갈아 뒤집는다.
- [재생 도구](tools/owned_module_study.py)가 자식별 시작·준비·확인과 첫 조사 요청·편입을 대조한다. 이후 15회는 처리 시간과 주기를 맞추는 대기, 다음 편입까지의 시간을 구분한다. 자료가 빠지거나 다른 실행과 시간이 겹치면 영향을 받은 비교를 보류한다. 등록한 시도는 분모에 남긴다.
- [실측 8회](docs/VALIDATION.md#module-startup-and-census-spacing-on-2026-12-16) 모두 재생과 정리를 확인했다. 자식을 모두 시작한 뒤 확인하면 같은 부하·주기에서 초기 최대 대기가 31~563ms 짧았다. 일부 재관측 간격은 길어졌다. 조건별 2회로 장기 성능이나 최적 주기를 판단할 수 없다.

## 앞서 완료한 모듈 미관측 시간과 사전 한도

- [저장 자료 재생](docs/BENCHMARK_CORPUS.md#measure-gaps-between-module-observations)에 `--observation-intervals`를 추가했다. 프로세스 준비부터 첫 관측, 재관측, 종료 확인 또는 측정 종료까지의 간격을 복원한다. 관측하지 못한 대상과 측정 종료 시 살아 있던 대상을 따로 센다.
- [반복 시험 등록](tools/owned_module_campaign.py)의 `--max-gap-ms`로 최초 실행 전에 한도를 정한다. 전체와 최초 12개 세대의 결과를 나눠 비교한다. 누락된 실행은 분모에 남기고, 이미 확인한 초과 건은 그대로 보고한다.
- [실측](docs/VALIDATION.md#module-observation-gaps-on-2026-12-16) 최종 3회에서 1,000ms를 넘긴 대상은 고정 부하 36개 중 4개, 교체 부하 66개 중 7개다. 모두 첫 관측 전이었다. 앞선 별도 3회에서는 재관측 간격도 한도를 넘겼다. 이 한도는 시험용이며 제품 성능 목표는 미정이다.
- 종료 신호 뒤에도 남는 작업 개체의 활성 수를 제한 시간 안에 재조회한다. 추가 유휴 대조 시험 4회는 강제 정리 없이 종료했다. 최초 실패 1건은 상세 기록이 없어 원인을 확정하지 못했다.

## 앞서 완료한 서명된 실행과 별도 ETL의 대조

- [병합 ETL 재생](docs/TRACE_IMPORT.md#compare-a-signed-arithmetic-run-with-a-merged-etl)에 `--merged-etl`과 `--merged-etl-sha256`을 추가했다. 서명된 네 파일의 스레드 표본 결과와 병합 ETL의 CPU 표본 대조 결과를 구분한다. 병합 ETL은 서명 대상에 포함되지 않는다.
- [대조 도구](tools/managed_sample_profile.py)가 실행별 기록 36건의 내용과 시각을 검사한다. 헤더 시각은 서명된 작업 구간과 대조한다. 감독자가 핸들을 확인하기 전에 프로세스와 스레드가 시작됐는지, 종료 경계가 맞는지, 같은 ID의 수명이 겹치는지 확인한다.
- [실측](docs/VALIDATION.md#arithmetic-replay-with-a-separate-etl)에서 원본을 다시 저장한 3회와 두 세션을 동시에 기록한 3회 모두 계산·코드·CLR 기록이 일치했다. 커널 CPU 표본이 없어 6회 모두 부분 확인이다. 메모리 안에서 구성한 시험에서는 다섯 쌍 모두 연결됐고 CPU 표본 하나를 범위 밖으로 옮기면 세 쌍, 첫 스레드 표본을 빼면 네 쌍이 남았다.
- 승인된 장비에서 같은 서명 실행의 커널 CPU 표본과 주소 재사용 전후의 코드 변경을 확인해야 한다. 표본 순간의 바이트, 실행 중 변경·복원, 수집기 신원과 무결성 검증도 남았다.

## 앞서 완료한 같은 실행의 ETW와 EventPipe 대조

- [서명 수집과 재생](docs/TRACE_IMPORT.md#cross-check-arithmetic-thread-samples-with-etw)에 `--track-arithmetic`을 추가했다. 감독자가 확인한 부모·자식 수명과 메서드별 보조 기록 12개, 연속 NetTrace, 자체 ETL을 같은 실행에 연결한다.
- [대조 도구](tools/managed_sample_arithmetic.py)가 부모가 별도로 읽은 코드와 자식이 계산 전후에 측정한 해시·영역 정보를 비교한다. 두 관측이 다르거나 손실이 있으면 전체 표본에서 메서드 오프셋을 보류한다. 중간 순서 지점에서 스택 ID를 초기화하고 기록 스레드별 누락 건수를 이어 계산한다.
- [실측 6회](docs/VALIDATION.md#signed-arithmetic-observations-in-etw-and-eventpipe)에서 36개 계산 구간의 읽기 72쌍이 일치했다. 스레드 표본 11,434건 중 422건을 메서드에 연결했다. 주소 재사용 24건 모두 해시가 달랐고 양쪽에서 스레드 표본을 확인했다. 기존 v1~v6 자료 77건은 이전 판독기와 출력·종료 코드가 같았다.
- 자체 ETL의 CPU 표본 대조는 6회 모두 부분 확인이다. 커널 CPU 표본을 같은 실행에서 확보하는 일, 표본 순간의 바이트와 런타임 무결성 확인, 두 읽기 사이의 변경·복원 검증이 남아 있다.

## 앞서 완료한 계산 전후의 코드 해시와 메모리 영역

- [자체 .NET 10 작업](tools/ClrHistoryWorkload/ArithmeticCode.cs)에 `sample-reuse-code`를 추가했다. 런타임이 알려 준 산술 메서드의 범위만 읽고, 여섯 계산 전후에 SHA-256과 메모리 영역 정보를 기록한다. 원본 코드 바이트는 표식에 넣지 않는다.
- [원본 한 개를 대조하는 도구](docs/TRACE_IMPORT.md#compare-code-at-a-reused-arithmetic-address)가 계산 전후의 읽기와 JIT 적재·해제 기록을 연결한다. 읽기가 빠졌거나 같은 계산 전후에 해시 또는 영역 정보가 바뀌면 해당 구간과 연결된 코드 비교를 보류한다. CPU 표본 대조 수는 따로 기록한다.
- [검증](docs/VALIDATION.md#code-observations-around-arithmetic-windows)에서 자체 작업 3회의 계산 구간 18개와 읽기 36회를 확인했다. 시작 주소를 재사용한 12건 모두 메서드 ID와 영역 정보가 같았지만 코드 해시는 달랐다. 자체 ETL에는 CPU 표본이 없어 표본 대조는 0건이었다.
- 실제 재사용 전후의 CPU 표본과 두 계산의 코드 기록을 같은 ETL에서 대조하는 일이 남았다. 두 읽기 사이의 변경·복원, 표본 순간의 바이트와 독립적인 실행 검증도 남아 있다.

## 앞서 완료한 계산 구간과 CPU 표본 선택

- [자체 .NET 10 작업](tools/ClrHistoryWorkload/TimedArithmetic.cs)이 여섯 계산 구간의 실행 식별자, PID·TID, QPC 범위와 계산 결과를 ETW에 기록한다. [WPR 프로필](tools/ClrHistoryWorkload/ClrReuse.wprp)에 CPU 표본, 문맥 전환, 프로세스·스레드, CLR JIT와 계산 표식을 지정했다.
- [대조 도구](docs/TRACE_IMPORT.md#find-cpu-samples-around-arithmetic-address-reuse)가 원본 한 개에서 같은 시작 주소의 수명을 구분한다. 표본을 선택하면 `--clr-pair`, 원본 재생, 오프라인 조회 결과와 Windows 기록을 대조한다. 프로세스 종료 시각과 적재 시점의 독립 대조를 추가했다. 시각이 겹친 쌍은 보류한다.
- [실측과 통제 시험](docs/VALIDATION.md#arithmetic-windows-and-cpu-sample-selection)에서 자체 작업 3회의 계산 구간 18개와 주소 재사용 12건을 확인했다. 자체 ETL에는 CPU 표본이 없어 12건 모두 표본 대조를 보류했다. 별도 공개 ETL에서 실제 표본 세 쌍의 CPU 이동과 프로세스·스레드 수명을 확인했다.
- 로컬 WPR에서 프로필 구성을 확인했다. 현재 계정에는 커널 프로파일링 권한이 없어 시스템 수집을 시작하지 않았다. 실제 재사용과 CPU 표본을 같은 원본에 담아 대조하는 일, 표본 당시의 주소 공간과 코드 바이트 확인이 남아 있다.

## 앞서 완료한 두 CPU 표본의 CLR 수명 비교

- [두 표본 비교](docs/TRACE_IMPORT.md#compare-two-cpu-samples-across-clr-lifetimes)에 `--clr-pair A B`를 추가했다. 표본이 서로 다른 페이지에 있어도 처리한다. 같은 수명과 재사용한 범위를 구분하고, 중간에 다른 수명이 있는지도 표시한다. 재생 결과에 두 순번이 빠지고 첫 페이지처럼 보이던 문제를 고쳤다.
- [저장 페이지 판독기](user/EtlTracePage.cpp)가 두 표본 사이와 앞뒤에 생략된 표본 및 인용한 기록이 들어갈 공간이 있는지 확인한다. 출력 한도와 관계없이 양쪽의 기록을 대조해 비교 결과를 다시 계산한다.
- [Windows 대조 시험](docs/VALIDATION.md#comparing-two-sampled-clr-lifetimes)에서 여섯 쌍을 이전 실행 파일과 대조했다. 문맥 전환이 없는 별도 원본에서는 같은 수명을 확인하고 CPU 비교를 보류했다. [자체 .NET 작업](tools/ClrHistoryWorkload/TimedArithmetic.cs) 3회에서 18개 계산 구간과 12건의 시작 주소 재사용을 확인했다.
- 두 표본이 주소 재사용 전후에 있는 경우는 통제 입력으로 확인했다. 자체 ETL에는 CPU 표본이 없었다. 실제 재사용 전후 CPU 표본을 한 원본에서 대조하는 일과 표본 순간의 매핑·코드 바이트 확인이 남아 있다.

## 앞서 완료한 CPU 표본과 같은 시작 주소의 CLR 수명 대조

- [같은 시작 주소의 CLR 수명](docs/TRACE_IMPORT.md#inspect-clr-lifetimes-at-the-same-start-address)을 확인하는 `--clr-history`를 추가했다. 적재부터 표본까지, 표본부터 해제까지의 QPC 틱과 앞뒤 수명의 순번을 보관한다. 메서드 ID가 같아도 해제 전후를 구분한다.
- [저장 페이지 판독기](user/EtlTracePage.cpp)가 CLR 시각과 프로세스·스레드·표본 순서를 대조한다. 다른 행에 딸린 수명이 표본 주소와 시각을 함께 덮을 때도 거부한다. 출력 한도 밖의 행도 검사한다.
- [Windows 대조 시험](docs/VALIDATION.md#clr-lifetimes-at-a-sampled-address)에서 CPU 표본 18,556건 중 1,117건이 CLR 적재와 해제 사이에 있었다. 979건은 다른 CPU로 이동했고 138건은 같은 CPU로 돌아왔다. 자체 작업 3회에서 적재·해제 18쌍을 확인했다. 이 중 12쌍은 직전 수명과 주소 및 메서드 ID가 같았다.
- 공개 ETL에는 같은 시작 주소의 재적재가 없었고, 자체 CLR 기록에는 CPU 표본이 없었다. 한 원본에서 둘을 함께 대조하는 일과 표본 순간의 코드 바이트 검증이 남아 있다.

## 앞서 완료한 CPU 이동과 적재 시점 대조

- [CPU 이동 대조](docs/TRACE_IMPORT.md#check-whether-a-sampled-thread-changed-cpus)에 `--sample-migration`을 추가했다. 표본의 현재 실행 구간과 같은 스레드의 직전 전환을 찾는다. 다른 페이지에 있는 표본과도 충돌 여부를 확인한다.
- [저장한 페이지 판독기](user/EtlTracePage.cpp)가 이전 CPU, 실행을 멈춘 기간의 QPC 틱, 프로세스 시작 기록, 이미지와 CLR 메서드의 적재 시점을 대조한다. 경과 시간을 함께 바꿔도 페이지 전체의 전환 순서와 시각이 어긋나면 거부한다.
- [검증 결과](docs/VALIDATION.md#cpu-changes-before-a-sample)에서 Windows 원본과 4,676건을 대조했다. 다른 CPU로 이동한 표본 1,625건 중 프로세스 수명까지 연결한 것은 65건이고, 이 중 8건에서 이미지 적재 기록까지 확인했다. 잘린 원본에서는 128건 모두 시간 판정을 보류했다.
- 실제 CLR 메서드 기록이 없는 ETL이었다. CLR 적재 시점은 통제 입력으로만 시험했다. 표본 순간의 코드 바이트와 실제 명령 실행은 미검증이다.

## 앞서 완료한 자체 .NET 동적 메서드의 해제와 주소 재사용

- [서명 수집과 재생](docs/TRACE_IMPORT.md#check-individual-dynamic-method-unloads)에 `--track-unload`를 추가했다. [대상](tools/ManagedSamples/UnloadTarget.cs)이 같은 모듈의 대리자 하나를 계속 유지하며 산술식 네 개를 차례로 컴파일하고 해제한다. [수집기](tools/ManagedSamples/UnloadWindow.cs)는 각 산술식의 이름, JIT 시작·적재와 계산 결과를 확인한다.
- [판독기](tools/managed_sample_unload.py)는 연속 기록과 보조 원본 8개에서 메서드별 해제까지 대조한다. `unload_witness`에 표본 두 건과 그 사이의 해제·재적재 순번을 남긴다. 같은 기록 스레드에서 순번과 시각의 순서가 어긋나도 정상 판정하던 문제를 수정했다.
- [실측과 오류 시험](docs/VALIDATION.md#individual-dynamic-method-unloads)에서 6회 모두 개별 해제 기록을 확인했다. 해제 뒤 24개 범위가 모두 커밋된 상태였고, 인접한 12쌍에서 같은 ID와 주소에 서로 다른 코드가 관측됐다. 기존 v1~v5 자료 48건은 출력과 종료 코드가 같았다.
- 자체 .NET 작업의 스레드 표본에 한정한다. 두 읽기 사이의 변경과 복원, 표본 순간의 정확한 코드 바이트와 실제 CPU 실행은 미검증이다.

## 앞서 완료한 자체 .NET 모듈 해제와 주소 재사용

- [서명 수집과 재생](docs/TRACE_IMPORT.md#check-address-reuse-after-module-unload)에 `--track-reuse`를 추가했다. [대상](tools/ManagedSamples/ReuseTarget.cs)이 내장 어셈블리를 네 번 적재하고 해제한다. [수집기](tools/ManagedSamples/ReuseWindow.cs)는 작업 전후 코드를 읽고 해제 뒤에는 이전 범위의 메모리 상태를 조회한다.
- [판독기](tools/managed_sample_reuse.py)는 연속 기록과 보조 원본 8개에서 모듈과 어셈블리의 수명, 메서드, 스레드, 시각을 확인한다. 표본에는 해당 작업 구간의 메서드만 연결한다. 주소가 다시 쓰이면 `reuse_witness`에서 양쪽의 원본 표본 순번을 확인할 수 있다.
- [실측과 오류 시험](docs/VALIDATION.md#managed-module-unload-and-address-reuse)에서 6회 모두 해제된 주소에 다른 코드가 적재됐다. 총 24개 구간에서 해제 후 `MEM_FREE`를 확인했고 인접 세대 12쌍에서 같은 주소의 표본을 확인했다. 기존 v1~v4 자료 42건의 출력과 종료 코드는 그대로다.
- 개별 메서드의 해제 이벤트는 나오지 않았다. 모듈과 어셈블리의 해제 기록, 약한 참조와 메모리 조회 결과를 대조했다. 관측 사이의 변경과 복원, 표본 순간의 정확한 바이트, 실제 CPU 실행은 미검증이다.

## 앞서 완료한 자체 .NET 메서드의 JIT 버전 대조

- [서명 수집과 재생](docs/TRACE_IMPORT.md#compare-sampled-jit-versions)에 `--track-versions`를 추가했다. [수집기](tools/ManagedSamples/VersionWindow.cs)는 자체 대상이 준비를 마쳤을 때와 네 작업 구간이 끝날 때마다 그때까지 관측한 각 코드의 바이트와 매핑을 읽는다.
- [판독기](tools/managed_sample_versions.py)가 연속 기록과 보조 기록의 메서드, 버전, 주소와 시각을 대조한다. 두 로드 시각이 이전 표본과 이후 표본 사이에 있어야 전환을 인정한다. 결과의 `version_witness`에는 표본 2건의 원본 순번과 두 로드 시각을 남긴다.
- [실측과 오류 시험](docs/VALIDATION.md#managed-jit-version-comparisons)에서 6회 모두 서로 다른 코드의 표본을 확인했다. 전체 스레드 표본 8,122건 중 156건에 앞뒤 읽기를 연결했다. 보조 기록의 시각을 무시하던 문제를 수정했다. 단일 버전 대조군은 `partial`로 재생됐다.
- 같은 메서드의 코드들이 서로 다른 주소에 공존한 경우를 확인했다. 실제 동일 주소 재매핑, 두 읽기 사이의 변경과 복원, 정확한 전환 시각과 CPU 실행은 미검증이다.

## 앞서 완료한 자체 .NET 수집기 실행과 대상 수명 서명

- [서명 수집과 재생](docs/TRACE_IMPORT.md#verify-a-signed-managed-collector-launch)을 기본 표본과 코드 대조 모드에 추가했다. [감독자](tools/managed_sample_supervision.py)가 대상 프로세스와 주 스레드의 핸들을 기록 시작 전부터 종료 후까지 보관한다. 대상은 실행별 확인값을 원본에 기록한다.
- v3 보고서는 수집기 실행 기록, 수집기와 감독자가 따로 확인한 대상 수명, 원본의 해시를 함께 인증한다. 공개키 지문, 승인한 수집기 해시와 확인값은 별도로 보관한다. 감독자 서명과 실행 등급을 구분한다.
- [검증](docs/VALIDATION.md#supervised-managed-sample-captures)에서 종료 시각을 한 틱 바꾼 수집기는 두 모드 모두 서명받지 못했다. 서명된 실제 기록 6건은 재생 결과가 일치했다. 이 중 1건은 관측한 영역 크기가 달라 코드 연결을 보류했다. 기존 v1·v2 자료 29건은 이전 판독기와 출력·종료 코드가 같았다.
- 시험 키와 신뢰한 호스트에서 확인한 범위다. 운영 키 관리, 런타임 무결성과 표본 순간의 코드 버전, 실제 CPU 실행은 미검증이다.

## 앞서 완료한 작업 구간 전후의 JIT 코드 대조

- [수집 명령](docs/TRACE_IMPORT.md#compare-the-jit-code-around-managed-samples)에 `--verify-code`를 추가했다. [수집기](tools/ManagedSamples/CodeWindow.cs)는 직접 실행한 자식의 메서드를 준비한 뒤 작업 전후와 두 중간 정지 시점에 코드와 매핑을 읽는다. 대상은 관측 기록 해시를 본 세션에 남긴다.
- [재생](tools/managed-samples.py) 시 준비 원본과 해시를 `--jit-trace`, `--jit-sha256`으로 함께 지정한다. 두 세션의 메서드 정보와 시각을 확인하고 표본을 둘러싼 읽기 번호를 표시한다. 코드·매핑 변화나 손실이 있으면 상대 주소와 읽기 번호를 비운다.
- [검증](docs/VALIDATION.md#managed-code-observations-around-samples)에서 네 번의 수집으로 표본 1,040개 중 56개를 연결했다. 중간 읽기를 건너뛰던 문제와 두 세션에서 JIT 플래그가 다른 기록을 수락하던 문제를 고쳤다. 기존 v1 정상 기록 20건의 출력과 종료 코드는 같았다.
- 실제 변경·재매핑은 미검증이다. 오류 시험에서는 저장한 자료를 바꿨다. 두 관측 사이의 변경과 복원은 배제할 수 없다. 수집기 인증과 실제 CPU 실행은 계속 미검증이다.

## 앞서 완료한 별도 수집기의 .NET 스레드 표본 기록과 재생

- [수집 명령](docs/TRACE_IMPORT.md#managed-thread-samples-from-a-separate-process)이 승인한 수집기를 실행하고, 수집기는 같은 실행 파일로 자체 작업만 시작한다. 두 프로세스와 대상 주 스레드의 수명을 확인한다. 작업 시작 전에 대상에게 보내는 확인값을 두 표식에 기록한다.
- [재생 도구](tools/managed-samples.py)가 원본과 보고서의 해시를 확인한다. [별도 판독기](tools/managed_sample_trace.py)와 TraceEvent가 얻은 스레드별 시각과 표본 종류, 스택 맨 위 주소를 대조한다. 표식 사이에 기록된 JIT 메서드의 범위와 연결한 표본에만 상대 주소를 붙인다.
- [실측과 오류 시험](docs/VALIDATION.md#managed-thread-samples-from-an-owned-process)에서 원본의 주소를 바꾸고 해시를 갱신하면 통과하던 문제, 입력 대기 시간 제한이 동작하지 않던 문제와 종료 신호의 순서에 따른 간헐적 실패를 고쳤다. 수집 기록과 보고서는 비공개로 보관한다.
- 이 경로는 서명되지 않았다. 두 판독기가 같은 원본을 사용한다. 대상 CPU와 실제 실행 바이트·주소 공간은 미검증으로 남긴다. 실행 등급은 `unqualified`다.

## 앞서 완료한 감독자의 자체 ETW 기록 스레드 수명 확인

- [감독자](tools/Invoke-EtlCanaryObservation.ps1)에 `-VerifyWriterLifetime`을 지정하면 첫 기록 전에 프로세스와 스레드의 [핸들](tools/EtlCanaryWriterLifetime.cs)을 확보한다. 실행 파일과 소유 관계, 생성 시각을 확인하고 종료 후 같은 핸들에서 수명을 대조한다. 감독자가 최종 파일을 다시 재생한 뒤 서명한다.
- [v4 재생 예제](docs/TRACE_IMPORT.md#verify-the-etw-writer-lifetime-at-the-supervisor)는 `--require-writer-lifetime`을 사용한다. 감독자의 서명과 수명 기록이 일치한 경우에만 `writer_lifetime_independently_verified`를 참으로 표시한다. 기존 v1~v3 재생 32건은 두 빌드에서 출력과 종료 코드가 같았다.
- [실측과 오류 시험](docs/VALIDATION.md#supervisor-observation-of-live-etw-writer-handles)에서 서명 전 두 보고서의 종료 시각을 함께 바꾸면 서명을 거부했다. 종료 때 재확인한 생성 시각이나 쓰기 구간 판정이 바뀌어도 서명하던 문제를 고쳤다. 감독자가 모듈 목록을 너무 일찍 조회해 실패하던 문제도 수정했다. Release와 ASan 판독기는 수명 필드 17개를 각각 바꾼 서명을 모두 거부했다.
- 임시 키로 같은 호스트에서 자체 기록 스레드의 수명만 확인했다. 런타임과 실제 CPU 실행은 계속 미검증이다. 빌드 경고와 ASan의 Windows 함수 가로채기 경고가 남았다.

## 앞서 완료한 관측기 실행 서명

- [감독자](tools/Invoke-EtlCanaryObservation.ps1)가 승인된 Python과 [관측 패키지](tools/pack-etl-canary-observer.py)를 직접 실행한다. 관측기의 프로세스 ID·생성 시각·종료 상태와 관측 시간 범위, 실행별 확인값, 원본 네 파일의 해시를 함께 서명한다.
- [서명 재생 예제](docs/TRACE_IMPORT.md#verify-a-signed-observer-launch)는 수집 전에 따로 보관한 공개키와 확인값, 승인 해시를 사용한다. [검증 시험](docs/VALIDATION.md#signed-etw-observer-launches)에서 두 보고서의 스레드 종료 시각과 해시를 함께 바꾸면 기존 v2 재생은 통과했지만 서명된 v3 재생은 거부했다. Release와 ASan 판독기 모두 서명한 본문 변형 24건과 헤더 변형 4건을 거부했다.
- 수집 직후 부모 관측 파일이 사라져도 서명을 남기던 문제를 수정했다. 감독자는 ETL과 두 보고서의 해시를 다시 확인하고 서명 저장이 끝날 때까지 세 파일을 열어 둔다. 기존 v1·v2 재생 16건은 이전 빌드와 출력·종료 코드가 일치했다.
- 임시 키를 사용해 자체 관측기의 실행만 확인했다. 런타임 무결성과 실제 CPU 실행은 미검증이다. 기존 빌드 경고와 ASan의 Windows 함수 가로채기 경고가 남아 있다.

## 앞서 완료한 부모 프로세스의 기록 스레드 수명 관측

- [부모 관측 도구](tools/record-etl-canary.py)가 실행 파일을 확인하고 직접 시작한 자식의 기록 스레드 핸들을 복제한다. 첫 쓰기 전과 종료 후에 같은 프로세스와 스레드의 시각을 읽는다. [재생 명령](docs/TRACE_IMPORT.md#observe-the-writer-from-its-parent)에 `--writer-witness`를 추가하면 별도 관측 기록까지 대조한다.
- [검증 시험](docs/VALIDATION.md#etw-writer-observations-from-the-parent-process)에서 일반 표식 10건, 손실 시험 표식 7건이 일치했다. 제어기의 스레드 종료 시각을 한 틱 바꾸고 보고서 해시를 갱신해도 부모 관측과 다르면 거부했다. Release와 ASan 판독기 모두 29개 필드의 개별 변형을 거부했다.
- 미리 보낸 응답을 수락하던 문제와 실패한 재시도에서 이전 보고서에 출력할 수 있던 문제를 수정했다. 별도 시험 18회에서 세션과 복제 핸들의 종료를 확인했다. 기존 링커 경고와 ASan의 Windows 함수 가로채기 경고가 남았다.
- 실제 관측은 자체 자식의 수명에 한정된다. 별도 해시를 신뢰하는 파일 대조만으로는 관측자 인증, 실행 시점의 주소 공간과 코드 버전, 실제 CPU 실행을 입증할 수 없다.

## 앞서 완료한 기록 종료 후 ETW 표식 재생

- [`--etl-canary-replay`](docs/TRACE_IMPORT.md#replay-a-saved-writer-context)가 수집 때 따로 보관한 SHA-256 세 개로 ETL, 원래 v3 보고서, 실행 파일을 확인한다. 기록된 주소는 실행 파일에서 해당 바이트를 찾는 데만 쓴다. 파일 경로가 바뀌어도 재생할 수 있다.
- [종료 후 재생 시험](docs/VALIDATION.md#replay-of-saved-etw-writer-contexts)에서 일반 표식 10건과 손실 시험 표식 7건을 각각 대조했다. 거부된 쓰기 3건은 재생 수에서 제외했다. Release와 ASan 판독기 모두 해시를 갱신한 보고서 변형 47건과 표식 변형 17건을 거부했다. 출력 중단 뒤 세 파일이 모두 다시 쓰기 접근을 허용했다.
- 원래 보고서 해시까지 바꾸면 순서가 맞는 다른 종료 시각도 통과할 수 있었다. 수집기와 대상의 수명, 당시의 주소 공간 및 코드 변경을 독립 기록으로 확인하는 일이 남아 있다. 실행 등급은 계속 미검증이다. 기존 빌드 경고와 ASan의 Windows 함수 가로채기 경고도 남았다.

## 앞서 완료한 자체 ETW 기록 스레드의 문맥과 코드 대조

- [`--etl-canary --verify-code`](docs/TRACE_IMPORT.md#check-the-writer-context-against-the-executable)가 실행 파일의 SHA-256을 확인하고, 자체 스레드의 문맥을 얻기 전후로 같은 지점의 32바이트를 대조한다. 저장된 v3 표식에는 주소, 시각, 실행 파일 해시와 코드 바이트가 들어간다. 기록과 보고서는 비공개로 보관한다.
- [일반·손실 시험](docs/VALIDATION.md#etw-writer-context-and-code-bytes)에서 각각 문맥 10건을 확인했다. ETW는 일반 시험에서 10건, 손실 시험에서 7건을 전달했다. 실행 파일 해시가 다르면 세션을 시작하지 않는다. 대조한 문맥이 없으면 보고 등급도 비운다.
- 별도 오류 시험에서 총 24개 세션의 종료를 확인했다. 첫 실행 이후 핸들 수는 일정했다. 기존 링커 경고와 ASan의 Windows 함수 가로채기 경고는 남아 있다.
- 이번 검증은 자체 프로세스의 X1 문맥에 한정한다. 다음에는 외부 수집기와 대상의 수명, 실제 CPU 표본의 시각과 주소 공간, 실행 중 코드 변경과 재매핑을 독립적으로 확인해야 한다.

## 앞서 완료한 CPU 표본과 프로세스·이미지 기록 대조

- [저장 페이지 조회](docs/TRACE_IMPORT.md#read-process-and-image-records-for-a-saved-sample)가 프로세스와 스레드의 기록 순서, 시각, 로거와 수명을 대조한다. 프로세스 시작·종료가 확인된 경우에만 `reported_process_generation`을 채운다. CLR 메서드 조회도 같은 검사를 거친다.
- 이미지 양쪽 기록의 주소 범위와 메타데이터가 일치해야 `reported_image_mapping`에 기록 번호와 상대 주소를 표시한다. 같은 페이지의 다른 표본이 키 비교 결과나 수명에 관해 모순된 근거를 제시하면 조회를 거부한다.
- [검증 기록](docs/VALIDATION.md#process-and-image-records-for-saved-cpu-samples)에 숫자 PID로 찾은 범위와 프로세스 수명까지 대조한 매핑을 구분했다. Release와 ASan에서 각각 변형 보고서 50건을 거부했다. 불완전한 ETL은 재생 후에도 `partial`을 유지했다. ASan의 Windows 함수 가로채기 경고와 기존 빌드 경고가 남았다.
- 다음에는 표본 시점의 주소 공간과 실제 코드 바이트를 독립 기록으로 대조해야 한다. 현재 조회는 파일에 적힌 관계만 확인하며 수집기 인증과 실행 등급은 미검증으로 남긴다.

## 앞서 완료한 CPU 표본과 문맥 전환 대조

- [`--etl-profile`의 `--sample-schedule` 옵션](docs/TRACE_IMPORT.md#check-the-scheduled-thread-at-a-cpu-sample)이 표본 전후의 같은 CPU 문맥 전환과 스레드 수명을 확인한다. 조건이 맞으면 전환부터 표본까지, 표본부터 다음 전환까지의 QPC 차이를 표시한다.
- [v9 오프라인 조회](docs/TRACE_IMPORT.md#query-and-reproduce-a-saved-etl-profile-page)는 근거가 된 전환 번호와 충돌 기록을 보존한다. 조회 범위 밖에서 같은 구간에 다른 스레드 표본이 발견돼도 경과 시간을 비운다. 수집기와 실행 등급은 미검증으로 남긴다.
- [공개 ETL 대조](docs/VALIDATION.md#cpu-samples-between-context-switches)에서 Windows 판독 결과와 표본 4,676개를 대조했다. 4,241개는 구간을 확인했고 435개는 근거 부족이나 충돌로 시간을 비웠다. 불완전한 ETL 재생은 `partial`을 유지했다.
- Release와 ASan 판독기가 각각 변형 보고서 25건을 거부했다. 기존 v1~v8 출력은 이전 빌드와 일치했다. ASan의 Windows 함수 가로채기 경고와 기존 빌드 경고가 남았다. 실제 수집기 인증과 표본 시점의 코드·주소 공간 연결이 다음 과제다.

## 앞서 완료한 자체 ETW 기록 스레드의 수명 검증

- [`--verify-placement`](docs/TRACE_IMPORT.md#check-the-writer-lifetime)를 요청하면 제어기가 기록 스레드의 핸들을 보관한다. 첫 쓰기를 허용하기 전에 소유 PID, 스레드 ID와 두 생성 시각을 기록자의 조회와 대조한다. 종료 후 같은 핸들로 생성 시각과 종료 시각·코드를 확인한다.
- v2 보고서의 `writer_lifetime`에 제어기가 확인한 값과 쓰기 시간 범위를 남긴다. 거부된 쓰기도 포함한다. 모든 CPU가 제외됐다면 쓰기 시간 판정은 비워 두고 실행 전체는 `unavailable`로 남긴다. 이전 v2에는 이 정보가 없다.
- [실패 조건을 넣은 별도 시험](docs/VALIDATION.md#etw-writer-lifetime-checks)에서 정상 4건이 통과하고 변형 14건은 모두 성공 판정을 받지 못했다. 18개 세션 모두 종료를 확인했다. 이전 빌드와 현재 빌드에서 첫 실행 때 프로세스 핸들이 3개씩 늘었고 이후 11회씩은 증가하지 않았다. 최초 증가 원인은 미확인이다.
- 콘솔 검사 581개와 공개 자료 검사 145개를 통과했다. ASan에서 Windows 함수 가로채기 경고 2건이 있었다. 이번 검증은 같은 프로세스 안에서 수행했다. 외부 수집기 인증, 실제 ID 재사용과 실행 당시 코드 매핑은 미검증이다.

## 앞서 완료한 자체 ETW 표식의 위치와 시각 검증

- [`--etl-canary <로컬-디렉터리> --verify-placement`](docs/COMMAND_REFERENCE.md#check-a-private-etw-collection-path)로 기록한 표식의 프로세스·스레드 생성 시각과 ETL의 CPU, 원본 시각, 버퍼·손실 수를 대조한다. [v2 보고서](docs/TRACE_IMPORT.md#verify-etw-marker-placement)는 호출 전후의 성능 카운터와 대조 결과를 남긴다.
- 기록 스레드가 상속한 CPU 범위를 넓히던 오류를 고쳤다. v1과 v2 모두 허용 범위 밖 CPU에는 쓰지 않는다. 일부 CPU만 허용돼도 실행 전체는 `unavailable`이고 허용된 CPU의 기록은 보존한다.
- [두 CPU에서 실행한 시험](docs/VALIDATION.md#private-etw-marker-placement)에서 v2 표식 10건이 모두 전달됐다. 손실을 유도했을 때는 7건이 전달되고 3건이 거부됐다. TraceEvent로 원본 시각과 표식 해시를 대조했다. 콘솔 검사 581개와 공개 자료 검사 145개가 통과했다. 별도 ASan 시험에서는 Windows 함수 가로채기 경고 2건이 발생했다.
- CPU 번호가 연속된 단일 그룹에서만 위치를 판정한다. 실제 대상의 실행과 당시 코드 매핑, 다른 공급자의 손실 검증이 남았다.

## 앞서 완료한 CPU 기능 사전 확인

- [로컬 CPU 조회](docs/COMMAND_REFERENCE.md#check-local-trace-cpu-features)가 Intel PT 메모리 출력, AMD IBS 명령 가져오기와 연산 표본 기능을 논리 CPU별로 확인한다. `--require-all`로 고른 기능이 모든 CPU에서 확인돼야 종료 코드 0을 반환한다.
- [CPU 범위 확인](docs/ARCHITECTURE.md#local-trace-cpu-inventory) 과정에서 작업 스레드가 프로세스에 허용된 CPU 범위를 넓히던 오류를 고쳤다. 첫 번째 또는 마지막 CPU만 허용한 시험 네 건에서 허용 범위가 유지됐다. 제외된 CPU는 분모에 남고 전체 결과는 `incomplete`다.
- [지원표](docs/SUPPORT_MATRIX.md)에 새 조회와 기존에 빠진 AI 항목 8개를 반영했다. 분리하거나 잘라낸 CPU 기록, 한 줄로 저장한 배열도 공개 자료 검사에서 차단한다.
- [검증 기록](docs/VALIDATION.md#local-trace-cpu-checks)에서 AMD 가상 환경의 논리 CPU 2개를 별도 .NET 판독과 대조했다. 세 기능 모두 노출되지 않았고 각각의 필수 조건 검사는 실패했다. 네이티브 시험 135개와 공개 자료 검사 145개가 통과했다. ASan은 기본 실행에서 시작하지 못했고 경고 2건을 허용한 재실행에서 135개가 통과했다.
- 실제 지원 CPU와 여러 프로세서 그룹에서의 양성 검증, 수집기 권한과 활성화, 실행 당시 매핑 및 VMI 쓰기 관측이 남았다.

## 앞서 완료한 Intel PT 추적 중지와 재개 검증

- [추적이 꺼졌다가 재개된 원본](docs/COMMAND_REFERENCE.md#inspect-code-changes-after-intel-pt-resumes)에서 최대 8개 구간의 코드 버전과 명령 순서를 대조한다. 같은 주소에 다른 코드가 들어와도 각 구간의 두 경계에서 유효한 바이트만 사용한다.
- [판독기 두 개와 제어기](docs/ARCHITECTURE.md#isolated-intel-pt-replay)가 구간별 분기 수와 패킷 위치를 확인한다. 중지 위치를 한 바이트 앞당겨도 제어기가 받아들이던 문제를 고쳤다. 시각·재개 주소·중지 표식의 원본 바이트까지 대조한다.
- [v3 보고서](docs/TRACE_IMPORT.md#code-versions-across-intel-pt-disable-and-enable)는 꺼진 시간과 구간별 경로를 분리한다. 원본 또는 서명된 목록에서 다시 판독해도 전체는 `partial`이다. 추적이 켜진 도중의 코드 변경이나 판독기 불일치는 경로를 비운다.
- [통제 시험](docs/VALIDATION.md#intel-pt-disable-and-resume-checks)에서 28개 원본에 포함된 140개 구간의 명령 주소 980개와 경계 패킷을 대조했다. CLI 66개, 공개 자료 검사 144개, Release와 ASan 네이티브 검사 각 1,456개가 통과했다. ASan에는 Windows 함수 가로채기 경고 2건이 있었다.
- 실제 장비에서 수집한 PT, 수집기와 실행 당시 매핑은 미검증이다. 활성 구간 안에서 변경된 코드의 명령별 유효 시점도 아직 확인할 수 없다.

## 앞서 완료한 Intel PT 수집 목록 검증

- [수집 제어기용 서명 도구](tools/New-IntelPtSeriesStatement.ps1)가 원본 색인 해시, 구간별 서명 파일의 해시와 순번, 마지막 수집 순번과 종료 상태를 한 목록에 묶는다. 키는 제어기가 메모리에서 전달한다.
- [목록 검증을 요청한 재생](docs/COMMAND_REFERENCE.md#verify-the-controllers-intel-pt-series-order)은 별도로 보관한 목록 해시와 공개키·세션을 사용한다. 서명된 구간을 빼거나 순서를 바꿔 색인을 다시 만들어도 원본과 다르면 판독 전에 종료한다. 기존 구간별 서명 모드는 그대로 유지한다.
- [v2 보고서](docs/TRACE_IMPORT.md#signed-intel-pt-series-inventory)는 수집 순번의 누락과 표본 순번의 공백을 구분한다. 제어기가 수집 중단이나 누락을 보고하면 개별 경로가 모두 판독돼도 전체를 `partial`로 남긴다.
- [통제 시험](docs/VALIDATION.md#intel-pt-series-inventory-checks)에서 466개 조합의 누락 범위를 독립 계산과 대조했다. CLI 55개, 공개 자료 검사 144개, Release와 ASan 네이티브 검사 각 1,018개가 통과했다. ASan에는 Windows 함수 가로채기 경고 2건이 있었다. 별도 사용자 모드 빌드에서 기존 경고 37건이 나왔고 비공개 ETL 서명 회귀 시험은 통과했다.
- 확인한 순서는 제어기가 신고한 범위에 한정된다. 실제 장비의 기록 누락과 수집 프로세스의 정체성, 실행 당시 매핑은 아직 검증하지 않았다.

## 앞서 완료한 Intel PT 여러 구간 재생

- [구간 색인 생성과 재생](docs/COMMAND_REFERENCE.md#replay-an-ordered-intel-pt-series)을 추가했다. 원본을 따로 보관하거나 순서대로 합쳐도 같은 보고서를 얻는다. 서명 검증을 요청하면 모든 구간이 같은 제어기 키와 세션에 연결돼야 한다.
- [구간별 판독](docs/ARCHITECTURE.md#isolated-intel-pt-replay)은 앞 구간의 복귀 이력을 이어 쓰지 않는다. 다른 구간에 손실이나 코드 충돌의 근거가 있으면 영향받는 경로를 비운다. 시각·순번·주소 공간·스레드 수명 등 경계 정보가 달라지면 개별 판독 결과를 보존하고 전체를 `partial`로 표시한다.
- [통제 시험](docs/VALIDATION.md#intel-pt-series-replay-checks)에서 CLI 46개와 공개 자료 검사 144개가 통과했다. 네이티브 검사 1,013개가 Release와 ASan에서 각각 통과했다. ASan에는 Windows 함수 가로채기 경고 2건이 있었다. 출력 중에는 입력 13개와 10개가 각각 쓰기 접근을 거부했고 종료 후 모두 원래 해시와 일치했다.
- 구간별 서명은 호출자가 정한 순서나 기록의 완전성을 보증하지 않는다. 실제 장비에서의 수집, 실행 당시 매핑과 연속 실행은 미검증이다.

## 앞서 완료한 Intel PT 간접 분기와 복귀 검증

- [간접 분기와 복귀](docs/TRACE_IMPORT.md#intel-pt-branch-targets)를 두 판독기로 재생한다. 명시된 목적지에는 원본 패킷 위치와 크기를 기록하고 압축 복귀에는 해당 TNT 결정 번호를 남긴다. 복귀 이력이 부족하거나 목적지가 보관한 코드 범위를 벗어나면 경로를 비운다.
- [제어기](docs/ARCHITECTURE.md#isolated-intel-pt-replay)가 분기 기록을 담을 수 없을 만큼 작은 패킷 수를 허용하던 오류를 고쳤다. 두 목적지 패킷 사이의 조건 분기와 압축 복귀를 담을 바이트와 패킷이 충분한지 확인한다.
- [통제 시험](docs/VALIDATION.md#intel-pt-target-and-return-checks)에서 목적지 50개의 주소·위치·길이가 Intel 패킷 덤프와 일치했다. CLI 시험 30개와 공개 자료 검사 144개가 통과했다. 네이티브 검사 644개가 Release와 ASan에서 각각 통과했다. ASan에는 Windows 함수 가로채기 경고 2건이 있었다.
- 실제 하드웨어에서 수집한 기록과 당시의 매핑은 미검증이다. 판독 경로만으로 메모리 값이나 쓰기 주체를 확정하지 않는다.

## 앞서 완료한 Intel PT 세션 서명 검증

- [서명 검증을 요청한 재생](docs/COMMAND_REFERENCE.md#require-a-controller-signature-for-intel-pt)은 외부에서 지정한 공개키와 세션 ID로 제어기의 서명을 확인한다. [원본과 수집 범위](docs/TRACE_IMPORT.md#signed-intel-pt-controller-statement)가 하나라도 다르면 판독 전에 종료하며 보고서를 내지 않는다.
- 검증에 성공한 v2 보고서는 제어기의 진술과 입력이 일치했음을 기록한다. 수집 프로세스와 당시 매핑은 계속 미확인이다. 무서명 v1과 마찬가지로 손실이 있으면 경로를 비우고 `partial`을 유지한다.
- [통제 시험](docs/VALIDATION.md#intel-pt-controller-signature-checks)에서 다른 공개키·세션과 다시 서명한 잘못된 필드 13개를 모두 거부했다. 원본 패킷이나 코드만 바꾸고 해시를 갱신해도 기존 서명은 통과하지 못했다. 직전 빌드와 무서명 정상·손실 결과를 대조했다. 공개 자료 검사 144개가 통과했다.
- 네이티브 검사 360개와 CLI 시험 20개가 통과했다. OpenSSL과 .NET으로 각각 만든 서명을 확인했다. 별도로 빌드한 사용자 모드 프로그램에서 비공개 ETL 서명 회귀 시험도 통과했다. 이 빌드의 변경 범위 밖에서 경고 37건이 나왔다.

## 앞서 완료한 단일 Intel PT 구간 재생

- [KnPtReplay](docs/COMMAND_REFERENCE.md#replay-a-saved-intel-pt-segment)는 선택적으로 빌드하는 x64 오프라인 도구다. 원본 패킷과 두 경계의 CPU·시각·스레드·주소 공간, 당시 코드 버전을 [한 구간](docs/TRACE_IMPORT.md#single-segment-intel-pt-input)으로 묶는다.
- [두 격리 프로세스](docs/ARCHITECTURE.md#isolated-intel-pt-replay)가 libipt와 별도 패킷 판독기·Zydis로 각각 재생한다. 판독 결과가 다르거나 코드 변경·기록 손실로 근거가 부족하면 명령 목록을 비운다. 경로가 일치해도 수집기와 당시 매핑은 미검증으로 남는다.
- [통제 시험](docs/VALIDATION.md#offline-intel-pt-segments)에서 짧은 분기 조합 126개가 모두 예상 경로와 일치했다. 반복문의 마지막 주소를 처음 지날 때 판독을 멈추던 오류를 고쳤다. 명령행 시험 13개, 네이티브 검사 360개, 공개 자료 검사 143개가 통과했다. 네이티브 ASan 검사에는 Windows 함수 가로채기 경고 2건이 있었다.
- 실제 PT 장비와 VMI는 사용하지 않았다. 이 호스트에서 기존 READ 시험 필터를 로드할 수 있는 격리 환경도 확인되지 않았다. 아래 두 검증 작업을 각각 이어 간다.

## 앞서 완료한 READ 페이지별 종료 검증

- [시험 필터](docs/ARCHITECTURE.md#pending-read-page-receipts)는 기존 두 종료 기록과 함께 최초 128건의 조회 결과를 별도로 남긴다. 응답이 성공하면 72바이트 헤더를 기록하고, 거부한 경우에는 사유와 상태 코드를 남긴다. 용량이 차면 기존 기록을 보존하고 총계는 계속 센다.
- [수집과 재생](docs/COMMAND_REFERENCE.md#verify-individual-page-requests-after-unload)에 `--page-audit`를 추가했다. 수집 단계에서 선택하면 `--read-run`이 세 번째 종료 기록을 자동으로 대조한다. 비용 시험에서는 계획할 때 선택해 양쪽 실행에 적용한다.
- [통제 시험](docs/VALIDATION.md#pending-read-page-receipt-checks)에서 바이트 변경 888건과 총계·상태 코드가 같은 두 거부 요청의 순서 변경을 찾아냈다. 다른 실행의 실제 ETL을 연결하면 페이지 대조가 성공해도 시계와 대기 구간은 미확인으로 남았다. 기존 v28 결과는 이전 커밋과 일치했다.
- 수집기에서 큐 검사 후 마지막 연결을 확인할 때 요청 정보와 연결 정보를 혼동하던 오류를 수정했다. 두 묶음을 실행하는 회귀 시험을 포함해 Release와 ASan에서 각각 192개, 공개 자료 검사에서 142개 시험을 통과했다. ASan은 일부 Windows 함수를 가로채지 못했다.
- WDK Release·Debug 빌드와 서명 데이터 검사는 통과했으나 이 PC가 테스트 루트를 신뢰하지 않아 두 이미지 모두 SignTool 정책 검증에 실패했다. 신뢰 설정을 바꾸거나 필터를 로드하지 않았다.

## 앞서 완료한 파이프 동시 대기 비교

- [스케줄러 재생](docs/COMMAND_REFERENCE.md#compare-the-pipe-observer-and-reader-waits)에 `--pipe-observer`를 추가했다. 관찰 스레드의 생성·종료와 대기 함수 안에서 얻은 표본을 대조한다. 취소 전에는 세 스레드, 취소 후에는 남은 읽기 작업자와 관찰자의 대기 구간을 교차한다.
- [재생 시험](docs/VALIDATION.md#replaying-concurrent-pipe-waits)에서 실제 파이프 기록과 통제된 스케줄러 기록을 사용했다. 새 시험 10개를 별도로 10회 반복했다. 다른 실행의 실제 ETL은 비교를 보류했고, 기존 v25·v29 출력은 바이트 단위로 일치했다.
- [Windows Server 2025 실측](docs/VALIDATION.md#concurrent-pipe-waits-on-windows-server-2025)에서 관찰자를 켠 두 실행의 대기 8건 모두 원본 기록과 일치했다. 취소 전 세 스레드가 함께 기다린 구간 4건, 취소 후 두 스레드가 함께 기다린 구간 4건을 확인했다. 두 보고서 모두 재생한 해시가 일치했다.
- Release와 ASan에서 각각 184개 시험이 통과했다. ASan의 Windows 함수 가로채기 경고로 검사 범위에 제한이 있다. 공개 자료 검사 시험 141개도 통과했다.

## 앞서 완료한 파이프 이벤트 관찰

- [두 완료 이벤트 관찰](docs/COMMAND_REFERENCE.md#observe-both-pipe-completion-events)에 `--event-waits`를 추가했다. 한 슬롯의 취소와 다른 슬롯의 데이터 수신을 각각 확인한다. 관찰자와 발행 작업자의 스레드 세대를 대조하고 다음 회차가 시작되기 전에 관찰자 종료를 확인한다.
- [로컬 실측](docs/VALIDATION.md#independent-pipe-event-waits) 25회에서 이벤트 대기 100건을 검증했다. 이 중 대기 함수 안에서 실제 Waiting 상태를 확인한 표본은 81건이었다. 준비 응답만으로 대기 진입을 확정하지 않는다.
- 같은 실행의 ETL을 비교할 때는 발행 스레드의 Ready 시각과 취소·쓰기 및 신호 변화 시각의 차이를 범위로 표시한다. 다른 실행의 ETL에서는 비교를 보류했다. Release와 ASan에서 각각 174개 시험이 통과했다. ASan은 일부 Windows 함수를 가로채지 못했다.
- [Windows Server 2025에서 수집한 스케줄러 기록](docs/VALIDATION.md#pipe-event-waits-in-a-live-scheduler-trace)으로 별도 4회 실행을 대조했다. 시계 표식을 적용한 뒤 발행 스레드 표본 24건이 모두 일치했다. 관찰자를 켠 두 실행에서는 관찰자의 대기 8건을 모두 확인했고, 원본 기록으로 발행 스레드의 Ready 시각과 동작·신호 사이의 시간 범위 8쌍을 재검증했다.

실제 필터가 관여한 실행에서 대기 객체와 그 객체에 신호를 보낸 요청의 관계를 확인해야 한다. 아래의 필터 동시 수집·종료 검증·비용 비교도 남아 있다.

## 앞서 완료한 DPC 비교

[네 활동 구간의 원본 대조](docs/VALIDATION.md#disk-completions-in-the-readythread-dpc)에서는 읽기 6건 모두 같은 DPC에서 디스크 완료 한 건이 ReadyThread보다 앞섰다. 별도 대기에서는 쓰기 완료 두 건을 모두 보존했다. 후보가 한 건이어도 대기를 해제한 요청은 확정하지 않는다.

## 앞서 완료한 활동 대기 비교

[일곱 사건의 순서](docs/COMMAND_REFERENCE.md#place-file-and-disk-completions-around-a-wait)는 파일과 디스크의 시작·완료, 스레드의 대기 진입·Ready·재실행을 원본 순번과 QPC로 대조한다. [읽기 6건](docs/VALIDATION.md#file-and-disk-completions-around-a-wait) 모두 디스크 완료가 Ready보다 앞섰고 파일 완료는 재실행 뒤에 관측됐다. 요청이 겹쳐도 같은 대기 시간은 한 번만 센다.

## 앞서 완료한 파일·디스크 수명 비교

- [파일·디스크 수명 비교](docs/COMMAND_REFERENCE.md#compare-file-and-disk-request-lifetimes)는 `--record`와 `--disk-init`으로 원본 두 건을 선택한다. 같은 로거와 포인터 폭에서 각 패킷의 완료를 확인하고, 한 발행 스레드의 수명 안에서 레코드 번호와 QPC 순서가 모두 맞아야 `temporal_candidate`를 반환한다. 파일 객체의 열기·닫기와 페이지 해시 일치 여부는 따로 표시한다.
- [독립 판독기 대조](docs/VALIDATION.md#file-and-disk-request-lifetimes)에서 읽기 6쌍, 쓰기 3쌍, 플러시 1쌍의 시작·완료 기록과 경과 시간이 일치했다. 파일 시작을 찾지 못해 한 번만 읽은 경우와 디스크 완료를 시작으로 잘못 선택한 경우도 구분한다.
- 네이티브 시험 76건을 x64 Release와 MSVC AddressSanitizer에서 각각 통과했다. ASan의 Windows 함수 가로채기 경고 2건과 Release 빌드 경고는 검증 문서에 남겼다. 기존 조회 8건과 재생 4건의 출력·종료 코드가 이전 실행 파일과 일치했다. 명령 자체 시험 3,111건과 공개 내용 검사 139건도 통과했다.

같은 디스크 쓰기가 두 파일 쓰기에 모두 포함된 사례가 있었다. 서로 다른 가상 머신, 시점 또는 재사용한 주소만으로는 요청을 연결하지 않는다.

## 앞서 완료한 READ 비용 비교

- [비용 비교 도구](tools/measure-pending-read-cost.py)는 같은 필터에서 ETW를 양쪽 모두 끄거나 한쪽만 켜는 시험을 계획한다. 각 쌍의 실행 순서를 교차하고, [수집기](tools/run-pending-io-trace-e2e.py)의 `--cost-slot`은 직전 기록의 해시와 시험 환경을 확인한 뒤 한 번만 실행한다.
- [재생 판정](tools/pending_read_cost.py)은 양쪽의 호출자 기록과 원본 페이지, [종료 기록](docs/VALIDATION.md#pending-read-teardown-replay)을 다시 대조한다. ETW를 켠 실행에서는 시계와 대기 구간 네 개도 확인한다. 정확한 데이터가 반환되지 않거나 종료·시계·작업 개체 집계에 공백이 있는 쌍은 차이 계산에서 제외한다. 중단된 실행도 계획한 쌍의 수에 포함한다.
- [비용 시험](tools/test-pending-read-cost.py) 13건을 포함해 x64 Release와 MSVC AddressSanitizer에서 각각 164건, 공개 내용 검사에서 139건을 통과했다. ASan은 일부 Windows 함수에서 가로채기에 실패해 검사 범위가 제한됐다.

네이티브 시험 링과 통제된 기록으로 계산을 검증했다. 실제 Windows 작업 개체에서는 자식 프로세스 두 개가 종료된 뒤 제어기 하나만 남는지 확인했다. 별도 실행의 실제 ETL을 연결하면 해시를 모두 다시 계산해도 비교에서 제외됐다. 실제 필터의 수집 비용은 아직 측정하지 않았다. [상세 검증 범위](docs/VALIDATION.md#pending-read-cost-controls)

## 재개할 때 우선할 항목

**Gate 4의 관측 지연 검증** — 설계 13.3에 따라 혼합 부하에서 페이지 기록 스레드가 대기하는 동안 소비 호출 밖에서 어떤 작업이 진행되는지 확인한다. 주기적 상태 작성, 다른 수집 작업, 다음 호출까지의 간격을 나눠 측정하고 같은 입력의 첫 관측·게시 지연과 순서, 유실을 대조한다. 실제 로그를 켠 동시 부하, 다른 장비와 읽기 경로, 장기 과부하, 신규 집단 제거 중 관측 중단과 준비 후 첫 관측 지연, 독립 평가 집합의 검증도 남았다.

**Gate 3의 실행 검증** — 승인된 격리 장비에서 [수집·대조 절차](docs/TRACE_IMPORT.md#find-cpu-samples-around-arithmetic-address-reuse)에 따라 `ClrReuse` 프로필을 시작한 뒤 [`sample-reuse-code` 작업](docs/TRACE_IMPORT.md#compare-code-at-a-reused-arithmetic-address)을 실행한다. 종료 후 병합 ETL을 `tools/check-etl-clr-windows.py`의 `--require-code` 옵션으로 대조한다. 주소 재사용과 해시 변화, CPU 표본 대조, 두 읽기 사이에 들어온 표본 쌍의 수와 보류 사유를 따로 남긴다. 자체 ETL과 공개 CPU 표본을 섞지 않는다. [서명 수집](docs/TRACE_IMPORT.md#cross-check-arithmetic-thread-samples-with-etw)을 쓸 때는 자체 ETL과 병합 ETL을 따로 보존한다. [서명된 실행과 병합 ETL 대조](docs/TRACE_IMPORT.md#compare-a-signed-arithmetic-run-with-a-merged-etl)로 두 원본의 기록 36건과 감독자가 확인한 수명을 검증한다. `merged_profile.signed_reused_starts` 중 `matched_profile_pairs`에 포함된 수를 확인하고 공백의 원인을 기록한다. 표본 순간의 매핑과 코드 바이트는 별도 근거로 확인한다. 손실과 시계 충돌로 연결을 보류한 표본도 집계한다. EventPipe 스레드 표본은 CPU 실행 등급으로 올리지 않는다. 운영 키 관리와 관측기의 런타임 무결성 검증도 남아 있다. 승인된 장비에서 `--capabilities --probe-trace-cpu --require-all intel_pt_memory`로 사전 조건을 확인한다. 각 CPU의 조회 결과와 실제 수집기 시작·중지 결과를 따로 보관한다. 소유 코드의 실행 순서와 원본 PT, 코드 버전, CPU·시계·주소 공간 기록을 함께 확보한다. 배포한 제어기 키와 실제 수집 프로세스의 연결을 확인한다. 제어기가 실제로 부여한 기록 순번과 손실·재매핑, 추적 재개 전후의 코드 버전을 독립 기록과 대조한다. 추적 중 코드 변경은 경계를 가리키는 근거가 있을 때만 분리한다. 수집 시작이나 종료에 실패한 시도도 분모에 포함한다. VMI 쓰기 검증은 별도 과제다.

**Gate 2의 필터 검증** — 다음 절차에는 시험 필터를 로드할 수 있는 격리 호스트가 필요하다.

1. **실제 동시 수집** — 승인된 최신 시험용 필터를 실행할 수 있는 격리 호스트에서 [수집 절차](docs/COMMAND_REFERENCE.md#record-the-scheduler-with-pending-reads)에 `--page-audit`를 추가한다. 취소 묶음과 상위 인스턴스 분리 묶음을 같은 실행에서 기록한다. 결과와 원본, 해시, 빌드 정보는 비공개로 보관한다.
2. **종료 검증** — [실행 전체 재생](docs/COMMAND_REFERENCE.md#verify-a-pending-read-run-after-teardown)에서 세 종료 기록과 실제 조회 수, 페이지 헤더, 거부 순서를 대조한다. `trace_page_audit_verified`와 실행 전체 판정을 구분한다. 종료 후 활성 조회·작업자·연결·보류 문맥과 잔여 세션·필터·서비스를 따로 확인한다.
3. **시계와 결과 재현** — `trace_run_ledger_verified`, `trace_read_clock_matched`, `matched_read_episodes`와 각 공백을 따로 확인한다. 같은 보고서 해시로 재생해도 부분 확인은 그대로 남아야 한다. 상위 계층에서 관측하지 못한 완료와 실제로 스레드를 깨운 원인은 추가 근거가 필요하다.
4. **비용과 독립 비교** — [필터 비용 비교 절차](docs/COMMAND_REFERENCE.md#compare-scheduler-costs-on-the-read-fixture)에 따라 off/off와 off/on 시험을 각각 새 디렉터리에 계획한다. `--plan`에 `--page-audit`를 지정하고 실행마다 `result.json`과 `cost.knioschedule`의 해시를 따로 보관한다. 순서별 시간·자원 차이, ETW 손실, 제외 사유와 실제 비교한 쌍의 수를 확인한다. [파이프 시험](docs/VALIDATION.md#paired-pipe-collection-cost) 결과로 필터 비용을 추정하지 않는다.

## 전체 설계에서 남은 일

[설계의 종료 조건](docs/KnLiveDbg_full_kernel_security_design_20261106_16c34da.md#24-우선-실행-순서와-완료-조건)과 [P01~P16 구현 현황](docs/FEATURE_PLAN.md#full-kernel-integration-design-2026-11-06)을 기준으로 정리했다. 각 행의 확인 범위는 일부 시험에 한정된다.

| 단계 | 구현하거나 확인한 범위 | 남은 검증과 통합 |
| --- | --- | --- |
| Gate 0 · P01, P04, P14, P16 | 후보 재방문 스케줄러, [257·1,025개 후보 대조](docs/VALIDATION.md#hidden-process-scheduling-checkpoint-2026-11-06), 실행 시 기능 확인 | 장시간 부하에서 미관측 구간과 실패 분모 측정, 소스·권한·플랫폼별 검증 확대 |
| Gate 1 · VS1 · P02, P03, P06 | 읽기 기록, 이미지 비교와 [원본 제거 후 재생](docs/VALIDATION.md#replaying-image-recipes-after-fixture-cleanup-on-2026-11-24), 저널 복구 | 실제 대상 수명과 참조 출처 검증, 중단·정상 로더 변화 대조, 저장소 전반의 보존 정책 검증 |
| Gate 2 · VS2, VS3 · P05, P07, P08, P10, P13 | 타입 브로커, 시간 관계와 판정 정책, [객체 수명 대조](docs/VALIDATION.md#game-object-lifetime-validation-on-2026-11-22), 요청·대기 그래프 | 위 실험과 교차 소스 IRP 정체성, 다른 VM·시점·주소 재사용의 잘못된 연결 거부, 런타임별 타입·수명 근거 확대 |
| Gate 3 · VS4 · P11, P12 | [서명된 실행과 별도 ETL 대조](docs/VALIDATION.md#arithmetic-replay-with-a-separate-etl), [같은 실행의 ETW와 EventPipe 대조](docs/VALIDATION.md#signed-arithmetic-observations-in-etw-and-eventpipe), [계산 전후의 코드 해시와 메모리 영역](docs/VALIDATION.md#code-observations-around-arithmetic-windows), [계산 구간과 CPU 표본 선택](docs/VALIDATION.md#arithmetic-windows-and-cpu-sample-selection), [두 CPU 표본의 CLR 수명 대조](docs/VALIDATION.md#comparing-two-sampled-clr-lifetimes), [CPU 표본의 CLR 수명과 주소 재사용](docs/VALIDATION.md#clr-lifetimes-at-a-sampled-address), [CPU 이동과 적재 시점](docs/VALIDATION.md#cpu-changes-before-a-sample), [CPU별 PT·IBS 기능](docs/VALIDATION.md#local-trace-cpu-checks), [자체 ETW 표식의 CPU·시각과 손실](docs/VALIDATION.md#private-etw-marker-placement), [기록 스레드 수명](docs/VALIDATION.md#etw-writer-lifetime-checks), [기록 스레드의 문맥·코드 32바이트](docs/VALIDATION.md#etw-writer-context-and-code-bytes), [프로세스 종료 후 표식 재생](docs/VALIDATION.md#replay-of-saved-etw-writer-contexts), [부모의 스레드 수명 관측](docs/VALIDATION.md#etw-writer-observations-from-the-parent-process), [관측기 실행 서명](docs/VALIDATION.md#signed-etw-observer-launches), [감독자의 기록 스레드 수명 검증](docs/VALIDATION.md#supervisor-observation-of-live-etw-writer-handles), [저장한 CPU 표본과 문맥 전환 대조](docs/VALIDATION.md#cpu-samples-between-context-switches), [표본의 프로세스 수명과 이미지 범위](docs/VALIDATION.md#process-and-image-records-for-saved-cpu-samples), [별도 수집기의 .NET 스레드 표본](docs/VALIDATION.md#managed-thread-samples-from-an-owned-process), [작업 구간 전후의 JIT 코드·매핑](docs/VALIDATION.md#managed-code-observations-around-samples), [.NET 수집기 실행과 대상 수명 서명](docs/VALIDATION.md#supervised-managed-sample-captures), [JIT 버전별 표본과 코드 대조](docs/VALIDATION.md#managed-jit-version-comparisons), [모듈 해제 뒤 주소 재사용](docs/VALIDATION.md#managed-module-unload-and-address-reuse), [동적 메서드별 해제와 ID·주소 재사용](docs/VALIDATION.md#individual-dynamic-method-unloads), 여러 PT 구간의 분기·복귀·손실과 [재개 전후 코드 버전](docs/TRACE_IMPORT.md#code-versions-across-intel-pt-disable-and-enable) 대조, [서명된 수집 목록](docs/TRACE_IMPORT.md#signed-intel-pt-series-inventory)과 순서·누락 검증 | 실제 수집기와 수집 순번의 독립 검증, 표본 시점의 주소 공간·코드 바이트 대조, 실행 중 코드 변경·손실·재매핑·시계 충돌 실측, 지원 장비에서 PT/VMI 검증 |
| Gate 4 · P09, P14, P15, P16 | 작업 순환과 예산, [종료 순서와 관측 공백](docs/VALIDATION.md#module-coverage-across-exit-requests-on-2026-12-16), [묶음별 편입 시험](docs/VALIDATION.md#incremental-module-admission-on-2026-12-16), [신규 자식 준비 중 관측](docs/VALIDATION.md#module-coverage-during-child-startup-on-2026-12-16), [이미지 비교와 신규 유입](docs/VALIDATION.md#module-arrivals-during-image-sweeps-on-2026-12-16), [대형 이미지 비교 부하](docs/VALIDATION.md#module-coverage-during-image-sweeps-on-2026-12-16), [순차 시작과 사전 준비](docs/VALIDATION.md#serial-and-prepared-arrivals-on-2026-12-16), [같은 세대의 부하 제거 전후 대조](docs/VALIDATION.md#module-coverage-after-load-removal-on-2026-12-16), [지속 부하와 반복 교체](docs/VALIDATION.md#sustained-module-coverage-on-2026-12-16), [자식 시작 방식과 조사 간격 대조](docs/VALIDATION.md#module-startup-and-census-spacing-on-2026-12-16), [미관측 시간 재생과 사전 한도 등록](docs/VALIDATION.md#module-observation-gaps-on-2026-12-16), [페이지 읽기부터 파일 닫기까지 실측](docs/VALIDATION.md#captured-page-publication-on-2026-12-16), [증거 묶음과 이미지 기록 저장 실측](docs/VALIDATION.md#evidence-and-image-publication-on-2026-12-16), [비교 기록 저장 순서와 복구 대조](docs/VALIDATION.md#image-sweep-publication-turns-on-2026-12-16), [페이지 대기와 실제 중첩](docs/VALIDATION.md#page-backlog-and-overlapping-calls-on-2026-12-16), [파일 닫기 이후의 지연과 기록 유실](docs/VALIDATION.md#page-reporting-after-file-close-on-2026-12-16), [진단 이벤트 인출과 기록 재개 지연](docs/VALIDATION.md#diagnostic-event-consumption-on-2026-12-16), [이벤트 기록과 로그 비용](docs/VALIDATION.md#event-recording-on-2026-12-16), [로컬 실행 기록](docs/VALIDATION.md#signed-local-broker-executions), 반복 비용 비교 | 장기 부하 목표, 독립 정답과 분리된 평가 표본, 원격 인증·암호화·중단 복구·업그레이드 검증 |

[기능별 미완료 목록](docs/FEATURE_PLAN.md#remaining-domain-work)에는 개별 플랫폼과 백엔드의 제한도 남아 있다. 다음 변경에서도 원본 증거, 실제 실행한 시험, 미검증 환경을 구분해 기록한다.
