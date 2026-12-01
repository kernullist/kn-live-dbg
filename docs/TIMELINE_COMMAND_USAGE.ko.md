# Timeline Command Usage

이 문서는 단순화된 `!timeline` 사용 흐름을 정리한다. 목표는 분석가가 외워야 할
명령을 최소화하는 것이다. 보통은 `!timeline`으로 수집/갱신하고,
`!timeline dashboard`에서 시각적으로 살펴보면 된다.

## 기본 흐름

```text
!timeline
!timeline dashboard
```

plain `!timeline`은 일반 운영 경로다. 실행하면 다음을 켤지 물어본다.

1. Threat-Intelligence ETW capture.
2. Kernel live process/image/thread callback.

yes로 답하면 KnLiveDbg가 해당 collector를 자동으로 켠다. TI는 PPL
Antimalware가 필요할 수 있으므로 guided path는 `!ti start` 전에 기존
`set-ppl-antimalware` 흐름을 시도한다. write mode, symbol, driver device가
준비되지 않았으면 실패 이유를 출력하고, 이미 사용 가능한 evidence만 갱신한다.

프롬프트 이후 `!timeline`은 다음 evidence를 갱신한다.

- timeline TI cursor보다 새로운 최근 TI ring record;
- 현재 snapshot baseline이 있으면 baseline evidence;
- live callback이 켜져 있으면 queued live callback event.

live callback을 켜면 user-mode auto-drain worker도 함께 시작된다. 이 worker는
kernel ring을 주기적으로 비워 in-memory timeline store에 넣으므로, 짧게
생겼다가 사라지는 process/thread activity가 다음 수동 refresh까지 driver ring에만
남아 있지 않는다.

`!timeline dashboard`는 고정 self-contained HTML dashboard를 연다. source,
domain, PID, image/driver/DLL, TI task, risk, text filter는 command
parameter가 아니라 dashboard 내부 control로 선택한다. 현재 filter 결과를
JSONL로 보존해야 할 때도 dashboard export 버튼을 사용한다.
dashboard는 HTML을 만들기 직전에 recent TI ring record와 queued kernel-live
event를 한 번 더 timeline store로 복사한다. 그래서 최신 live/TI evidence를 보기
위해 별도 `!timeline update`를 먼저 입력할 필요가 없다. 화면 왼쪽 Analyst Focus는
현재 filter 결과가 baseline뿐인지, TI memory/cross-process/remote-thread evidence가
있는지 먼저 판정한다. dashboard는 생성 시점의 live/auto-drain 상태, matched
live-analysis rule, semantic relationship, 그리고 선택한
process/thread/driver/DLL/TI record, host, file, registry key, service, scheduled
task, WMI entity, memory/VAD transition, snapshot-diff milestone 주변 related event도
함께 보여준다.

## 이미지 로드 원본 검증

현재 `main`에서 `!timeline graph`의 `mapped_from` 간선은 Windows가 해당 이미지 로드 시점에 제공한 backing 파일 객체를 가리킨다. 그래프에서 `first`에 표시된 10진 이벤트 ID와 `original_event_sha256`을 복사한다. 이벤트가 저장소에 남아 있을 때 영수증을 만들고 같은 행이 들어 있는 JSONL을 보관한다.

파일 ID도 수집하려면 이미지 로드 전에 `!timeline live on /image-files`를 실행한다. 명시적으로 수집을 시작하면 링이 초기화된다. 드레인 시점에 콜백에서 보관한 파일 객체로 ID를 조회한다. 24바이트를 모두 받고 볼륨 일련번호와 128비트 파일 ID가 유효하며 관측 시간이 순서에 맞으면 그래프에 해당 이벤트에 한정된 `volume-file` 노드가 생긴다. 원본 행에는 조회의 NTSTATUS, 반환 바이트 수, 시작·종료 FILETIME이 남는다. 조회 전에 같은 경로의 파일이 교체될 수 있다. [Windows 이미지 파일 객체](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_image_info_ex)

링은 이미지 로드 최대 32건의 참조를 보관한다. 수집 중 드레인하면 조회 전에 밀려나는 참조를 줄일 수 있다. `reference_not_retained`는 조회 전에 참조가 해제됐음을, `file_cleanup_completed`는 원래 파일 객체가 이미 정리됐음을 뜻한다. 조회가 실패하거나 응답이 짧아도 콜백의 파일 객체 증거는 남는다. 이 기능을 지원하지 않는 드라이버에서는 수집 시작 전에 오류가 표시된다.

특정 파일과 대조하려면 이미지 로드 전에 `!timeline live on /reference reference.dll`을 실행한다. 파일 ID도 함께 수집된다. 클라이언트는 1바이트 이상 64 MiB 이하인 로컬 파일의 SHA-256을 계산하고 자동·수동 드레인에 같은 핸들을 사용한다. 수집을 중지하거나 새로 시작하거나 연결을 닫을 때까지 해당 스트림에 쓰거나 선택한 이름으로 파일을 삭제할 수 없다. NTFS에서는 핸들을 유지하는 동안에도 다른 하드 링크를 삭제할 수 있다. 대기 중인 로드의 스트림 비교가 필요하면 중지 전에 드레인한다. 재검증용 참조 파일은 `/retain`으로 수집 중에 저장하거나 사본을 따로 보관한다.

```text
!timeline graph /source kernel-live /domain image
!timeline export timeline.jsonl /jsonl
!timeline mapped-from <decimal-event-id> <original-event-sha256> load.knimagemap
KnLiveDbg.exe --offline !timeline mapped-from timeline.jsonl load.knimagemap
```

오프라인 명령에 `/reference retained.dll`을 추가하면 보관한 사본을 확인한다. `reference_stream.recorded_comparison`은 수집 당시의 스트림 비교 결과이고 `supplied_bytes_match`는 사본의 길이와 SHA-256이 기록과 일치하는지 알려준다. 사본이 일치하면 `same_stream`과 `different_stream` 모두 종료 코드 0을 반환한다. 참조 스트림으로 향하는 간선은 `same_stream`에서만 생긴다. 비교 근거가 없거나 사본의 바이트가 다르면 종료 코드는 1이다. 하드 링크는 같은 스트림을 가리킬 수 있다. 반대로 같은 NTFS 파일의 두 스트림은 파일 ID와 바이트까지 같을 수 있다. 매핑된 페이지의 내용은 해당 페이지를 별도로 관측해야 확인할 수 있다. [Windows 파일 스트림 식별](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_section_object_pointers)

영수증은 새 로컬 파일에 저장한다. 디버거를 종료한 뒤에도 발급한 Windows 계정과 PC에서 재검증할 수 있다. 성공 결과에는 원본 줄 번호, 두 입력 파일의 SHA-256, 그래프와 동일한 간선이 들어 있다. 비공개 원본에는 콜백이 보고한 이미지 기준 주소, 이미지의 가상 크기, backing 객체 값이 들어 있다. 부분 매핑 여부와 시스템 이미지 여부도 함께 확인한다. 경로명이 없는 로드도 검증할 수 있다. 확장 정보나 파일 객체가 없거나 외부에서 입력된 행이면 간선이 생성되지 않는다.

오프라인 입력 한도는 JSONL 512 MiB, 선택한 행 1 MiB다. 내보낸 파일의 이벤트 ID 순서와 LF 줄 구분을 확인한다. ID가 중복되거나 원본이 변경되거나 영수증을 읽을 수 없으면 상태와 빈 간선을 반환한다. 나중에 관측한 메모리 페이지가 같은 파일에 속하는지 판단하려면 그 페이지에 대한 증거가 필요하다. [Windows 이미지 로드 필드](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_image_info)

### 수집 시 대조한 파일 보관

기존 비공개 저장소를 선택한다. 새로 만들 때는 PowerShell에서 `KnLiveDbg.exe --offline !kmon init-store private-evidence /json`을 실행한다. 이미지 로드 전에 디버거에서 `!timeline live on /reference reference.dll /retain private-evidence`를 실행한다. 클라이언트는 열린 참조 파일에서 읽은 바이트를 SHA-256 이름의 파일에 저장하고 사본을 검증한 뒤 경로를 표시한다. 같은 바이트는 여러 번 수집해도 한 번만 저장한다. 기존 파일의 내용이 다르거나 보호 정책을 확인할 수 없으면 링을 초기화하기 전에 중단한다. EFS로 암호화된 원본에는 EFS 저장소가 필요하다. 사본 검증 후 드라이버 수집 시작이 실패하면 검증된 사본은 저장소에 남는다.

비공개 저장소와 JSONL, 이벤트 영수증을 함께 보관한다. 디버거 종료 후 표시된 사본 경로를 `/retained`에 넘기거나 PowerShell에서 원본 이벤트로 경로를 구한다.

```powershell
$loadReport = .\KnLiveDbg.exe --offline !timeline mapped-from timeline.jsonl load.knimagemap | ConvertFrom-Json
$retainedFile = Join-Path private-evidence ($loadReport.edge.evidence.stream_comparison.reference_sha256 + '.knstreamref')
.\KnLiveDbg.exe --offline !timeline mapped-from timeline.jsonl load.knimagemap /retained $retainedFile
```

`reference_stream.retention_verified`는 사본의 크기·SHA-256과 수집 당시 Windows 계정 및 저장소 디렉터리에 연결된 보호 정책을 재검증한 결과다. 다른 저장소로 복사한 파일도 `/reference`로 내용을 대조할 수 있다. 스트림 판정은 따로 확인한다. 예를 들어 드레인 전에 콜백의 파일 객체가 밀려났으면 사본을 검증해도 스트림 상태는 `reference_not_retained`이고 종료 코드는 1이다.

### 이미지 로드 한 건 보관 및 재생

현재 `main`의 `pack-mapped-from`은 선택한 JSONL 행, 원래 이벤트 영수증, 수집 당시 저장소의 정책 파일, 보관된 참조 바이트를 하나의 `.kntimeline` 파일에 담는다. 보관 시 전체 JSONL의 해시와 행 경계, 이벤트 ID 순서를 확인한다. 전체 JSONL의 SHA-256과 선택한 행 번호는 Windows가 보호하는 별도의 보관 영수증에 연결한다. 다른 이벤트는 원래 JSONL에 남는다.

PowerShell에서 앞 예시의 `$retainedFile`과 새 비공개 저장소를 사용한다. 나중에 재생할 수 있도록 반환된 `package_sha256`을 따로 기록한다.

```powershell
.\KnLiveDbg.exe --offline !kmon init-store case-archive /json
$caseFile = Join-Path case-archive 'load.kntimeline'
$packed = .\KnLiveDbg.exe --offline !timeline pack-mapped-from timeline.jsonl load.knimagemap $retainedFile $caseFile | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw $packed.reason }
.\KnLiveDbg.exe --offline !timeline replay-mapped-from $caseFile $packed.package_sha256
```

보관을 마치면 원래 JSONL과 수집 저장소가 사라진 뒤에도 재생할 수 있다. 발급 PC에서 초기화한 비공개 저장소 바로 아래에 파일을 두고 발급 계정으로 재생한다. EFS 보관 파일에는 EFS 저장소가 필요하다. 판독기는 보관 파일 해시, 두 영수증과 원본 네 개를 메모리에서 검증한다. `current_store_policy_sha256`은 현재 사본이 있는 저장소를 식별한다. 수집 당시 저장소의 해시는 `observation.edge.evidence.stream_comparison.retention`에 있다. `observation.line`과 `observation.archive_sha256`은 보관할 때 확인한 원래 JSONL의 행 번호와 해시다.

종료 코드 0은 보관 파일 검증에 성공했다는 뜻이다. 스트림 비교 결과는 `observation.reference_stream.status`에서 확인하며 미확인 상태도 그대로 재생된다. 보관에는 수집 당시의 검증된 참조가 필요하다. 같은 입력으로 보관을 반복하면 기존 파일을 재사용한다. 다른 이벤트가 같은 파일명을 사용하면 충돌로 처리한다. 최종 이름으로 게시하기 전에 중단됐다면 원래 입력으로 다시 보관한다. 재생에는 최종 `.kntimeline` 파일을 사용한다.

### 보관한 참조와 서명된 배포본 대조

특정 로드에서 보관한 참조가 배포자의 어느 경로에 실린 파일인지 확인할 수 있다. `.kntimeline`과 오프라인 배포 메타데이터 묶음을 각각 SHA-256과 함께 보관한다. 배포자의 최초 루트 해시는 별도 경로로 확보하고, 디버거 실행 파일의 해시는 신뢰하는 빌드 기록에서 가져온다. 메타데이터를 평가할 UTC 시각도 지정한다. [TUF 메타데이터 준비](BENCHMARK_CORPUS.md#verify-a-file-against-a-publishers-release)

저장소 루트에서 `tools/requirements-publisher-truth.txt`의 패키지를 설치한 Python을 사용한다. `$debugger`, `$caseFile`, `$publisherReference`에는 각각 실행 파일, 보관본, 메타데이터 묶음 경로를 지정한다. 아래 인수에는 따로 보관한 각 파일의 해시와 배포자 루트 해시, 배포 목록에 기록된 정확한 대상 경로, `YYYYMMDDTHHMMSSZ` 형식의 UTC 시각을 넣는다.

```powershell
$publisherArgs = @(
    '--debugger', $debugger, '--debugger-sha256', $debuggerPin,
    '--archive', $caseFile, '--package-sha256', $casePin,
    '--publisher-reference', $publisherReference, '--publisher-reference-sha256', $publisherPin,
    '--trusted-root-sha256', $rootPin, '--target', $targetPath, '--verification-time', $verifyAt
)
$assessment = python -B tools/assess-timeline-publisher.py @publisherArgs | ConvertFrom-Json
$assessment | Select-Object status, reason, reference_trust, signed_target_stream_edge
```

지정한 시각은 메타데이터의 만료 여부를 판단하는 기준이다. 해당 바이트를 실제로 처음 배포한 시점을 정하려면 날짜가 확인된 배포 기록이 필요하다.

| 결과 | 해석 |
| --- | --- |
| `matched` | 보관한 참조의 길이와 배포자가 서명한 SHA-256·SHA-512 값이 모두 일치한다. 해당 배포자·경로·평가 시각을 기준으로 참조에 `R-approved`를 부여한다. |
| `different` | 검증된 배포 항목의 길이나 해시가 다르다. 참조의 신뢰 수준은 `R-retained`다. |
| `unresolved` | `reason`과, 있으면 `publisher_proof`를 확인한다. 대상 경로가 없거나 위임 메타데이터 누락, 서명 만료, 루트 불일치 등으로 판정을 보류한 경우다. |
| `rejected` | 입력을 검증할 수 없어 보관본 평가를 거부했다. |

종료 코드는 일치·차이 모두 0, 미확정·거부는 1, 인수 구문 오류나 안전하지 않은 출력은 2다. 판정 보고서는 비공개로 보관한다. `observation.stream_status`는 콜백에서 측정한 결과다. 배포본이 일치하고 콜백의 `same_stream` 관계도 검증됐을 때만 `signed_target_stream_edge`가 생긴다. `observation.event_filetime`은 이벤트 시각이다. 그 시각의 배포 승인, 매핑된 페이지 내용, 실제 실행 여부를 입증하려면 각각 별도 증거가 필요하다. 배포자 루트의 최소 버전은 `--minimum-root-version`으로, 먼저 보관한 이력 체크포인트는 `--previous-checkpoint-sha256`으로 지정할 수 있다. [배포자 이력과 위임](BENCHMARK_CORPUS.md#verify-a-file-against-a-publishers-release)

### 로드 시각의 배포 승인 규칙 확인

배포자가 제공한 파일도 운영 조직에 따라 특정 그룹과 기간에만 승인될 수 있다. 배포 승인 기관의 오프라인 TUF 메타데이터 묶음과 보관한 SHA-256, 별도로 신뢰하는 루트 해시, 대상 경로, 확인할 그룹을 지정한다. 양쪽이 서명한 파일 길이와 해시가 모두 보관한 참조에 맞아야 한다. 두 기관의 대상 경로와 서명 루트는 서로 달라도 된다. 앞 예시에서 만든 `$publisherArgs`를 그대로 사용한다.

```powershell
$deploymentArgs = @(
    '--deployment-reference', $deploymentReference, '--deployment-reference-sha256', $deploymentPin,
    '--deployment-root-sha256', $deploymentRootPin, '--deployment-target', $deploymentTarget,
    '--deployment-scope', $scope
)
$decision = python -B tools/assess-timeline-publisher.py @publisherArgs @deploymentArgs | ConvertFrom-Json
$decision | Select-Object status, reason, requested_scope, policy_covered_stream_edge
```

배포 승인 기관은 대상의 서명된 `custom` 객체에 `kn_image_deployment` 규칙을 넣는다. 판독기는 위임 순서에 따라 실제로 선택한 대상에 있는 규칙을 읽는다. 규칙 객체에는 아래 여덟 필드를 넣고, 그 밖의 배포자 정보는 `custom`의 별도 항목에 둔다. [TUF 대상 형식과 위임](https://theupdateframework.github.io/specification/latest/#file-formats-targets)

| 서명된 필드 | 값 |
| --- | --- |
| `schema`, `policy_id`, `policy_epoch` | `kn.image_deployment_rule.v1`, 정책 식별자, 양의 십진수 문자열로 쓴 정책 버전 |
| `scope` | 대소문자를 구분하는 그룹 ID. ASCII 영문자·숫자로 시작하고 영문자·숫자·마침표·밑줄·하이픈을 포함해 최대 128자 |
| `publisher_root_sha256`, `publisher_target` | 승인 대상 배포자의 루트 해시와 정확한 배포 경로 |
| `not_before_filetime`, `not_after_filetime` | Windows FILETIME을 십진수 문자열로 작성한다. 시작 시각은 포함하고 종료 시각은 제외하며 정밀도는 100ns다. |

`covered`는 원본 행의 FILETIME에 해당 참조가 지정한 그룹의 규칙 범위에 들어간다는 뜻이다. 판독기는 두 기관의 메타데이터와 조회 중 거친 위임 역할의 만료 시각을 확인한다. 파일이 다르거나 규칙이 다른 배포본·그룹·기간을 지정하면 `not_covered`다. 이벤트 시점에 역할이 만료됐거나 규칙·인증 근거가 부족하면 `unresolved`로 남긴다. 기존 배포본 대조 결과는 `release_assessment`에 보존한다. 규칙이 적용되고 콜백의 `same_stream` 관계까지 검증됐을 때만 `policy_covered_stream_edge`가 생긴다. 적용과 비적용은 종료 코드 0, 미확정과 거부는 1, 불완전한 인수나 안전하지 않은 출력은 2다.

승인 기관의 메타데이터 평가 시각은 기본적으로 배포본 평가 시각과 같다. `--deployment-verification-time`으로 별도 UTC 시각을 지정할 수 있다. 승인 기관의 이력에는 `--deployment-minimum-root-version`과 `--deployment-previous-checkpoint-sha256`을, 필요한 최소 정책 버전에는 `--minimum-deployment-epoch`을 사용한다. 적용과 비적용을 확정하려면 양쪽 서명과 요청한 최소 버전을 충족하는 규칙이 필요하다. 그룹은 운영자가 선택한다. 호스트의 그룹 가입, 로드 직전에 공개되어 있던 최신 정책, 실제 설치 여부를 입증하려면 배포 시스템의 기록이 필요하다. [배포본 대조 절차](#보관한-참조와-서명된-배포본-대조)

### 보관한 이미지의 Windows 서명자 확인

`windows-signature`로 `.kntimeline`에 보관한 PE의 서명자를 확인한다. 신뢰할 수 있는 배포 기록에서 서명자 인증서의 DER 바이트에 대한 SHA-256을 확보한다. 카탈로그 서명을 확인할 때는 카탈로그 파일과 별도로 확보한 파일 전체의 SHA-256도 필요하다. 해시는 소문자 16진수로 입력한다. 패키징이 끝나면 원본 PE와 수집 폴더를 지워도 된다. 재생할 때는 보관본이 있는 비공개 저장소에 임시 파일을 만들 권한이 필요하다.

```powershell
$signingArgs = @(
    '--debugger', $debugger, '--debugger-sha256', $debuggerPin,
    '--archive', $caseFile, '--package-sha256', $casePin,
    '--signer-sha256', $signerPin, '--revocation', 'cached_chain'
)
$catalogArgs = @('--catalog', $catalogFile, '--catalog-sha256', $catalogPin)
$signature = python -B tools/assess-timeline-publisher.py windows-signature @signingArgs @catalogArgs | ConvertFrom-Json
$signature | Select-Object status, reason, signature_verified_stream_edge
```

기본 내장 서명을 확인하려면 `@catalogArgs`를 생략한다. `cached_chain`은 재생 호스트의 캐시에서 인증서 폐기 여부를 확인한다. `none`은 폐기 확인을 생략한다. 두 설정 모두 URL 조회에 로컬 캐시를 사용한다. Windows는 저장소의 ACL과 암호화 정책을 적용한 임시 파일을 독점 핸들로 읽으며, 핸들이 닫히면 사본이 삭제된다.

`verified`는 Windows가 서명을 검증했고 인증서가 지정한 SHA-256과 일치한다는 뜻이다. `different_signer`는 Windows가 검증한 서명자가 다른 경우다. 두 결과의 종료 코드는 0이다. `unresolved`에는 확인 가능한 Windows 상태 코드가 남는다. `unresolved`와 `rejected`는 1, 인자 오류와 입력 파일을 덮어쓸 수 있는 출력 경로는 2를 반환한다. JSON 결과는 비공개로 보관한다.

`observation.reference_sha256`은 보관한 파일 전체를 식별한다. Authenticode의 검증 범위는 Windows PE 서명 형식이 정한 부분이며 참조 등급은 `R-retained`다. `signature_verified_stream_edge`에는 원래 수집에서 동일한 스트림을 확인한 경우에만 간선이 생긴다. 로드 당시의 인증서 신뢰 상태, 배포 승인과 메모리에서 실행된 바이트에는 각각 별도 증거가 필요하다. [Windows 실행 파일 서명](https://learn.microsoft.com/en-us/windows/win32/secbp/understanding-pe-signatures)

## 프로세스 생성에 사용된 파일 확인

현재 `main`에서 `--verify-process-image`의 표준 출력 원본과 케이스를 보관하고 보고서의 SHA-256을 기록한다. `--offline !kmon replay-image-source`에 보고서, 해시, 케이스를 넘기면 수집 당시의 파일 대조 결과가 `primary_image_file`에 표시된다. `bound`이면 입력 경로가 하드 링크여도 Windows가 프로세스 생성에 사용한 파일의 볼륨 일련번호와 128비트 파일 ID를 확인할 수 있다. 파일 ID 재사용에 대비해 간선에는 해당 검증 레시피의 해시도 포함된다. 동일성을 확인할 수 없으면 간선은 비어 있고 기존 바이트 비교는 독립적으로 재검증할 수 있다. 개별 DLL이나 이후 KMON 페이지를 연결하려면 해당 매핑의 근거가 필요하다. [수집 및 재검증 명령](COMMAND_REFERENCE.md#identify-the-file-used-to-create-the-process)

## KMON 할당 조회가 가리킨 프로세스 확인

프로세스 종료 후에도 이미지 보고서와 KMON 조회가 같은 프로세스 세대를 가리켰는지 확인할 수 있다. 이미지 원본 보고서와 SHA-256, 이미지 케이스에 이어 `/kmon-query <파일.kncase> <영수증 디렉터리>`를 지정한다. 보통 영수증은 KMON 로그의 `case-mapping-generations`에 있다. `kmon_process_context.status`가 `supported`이면 같은 Windows 부팅에서 두 핸들의 PID와 생성 시각이 일치한다. `contradicted`이면 부팅 또는 프로세스 세대가 다르다. `unfulfilled`이면 `reason`과 각 영수증의 상태에서 부족한 근거를 확인한다. 조회가 `MEM_FREE`를 반환한 경우에도 대상 프로세스는 확인할 수 있다. 조회한 페이지의 파일 소속을 판정하려면 해당 매핑의 증거가 필요하다. [명령 예시](COMMAND_REFERENCE.md#identify-the-process-behind-a-kmon-allocation-query)

이미지와 KMON 원본을 모두 옮길 때는 `archive-kmon-process-query.py pack`으로 대조 결과의 표준 출력 원본과 그 결과가 인용한 파일을 함께 보관한다. 나중에 `replay`에 보관 파일과 별도로 기록해 둔 두 SHA-256(보관 파일, 표준 출력)을 넘기면 두 수집 디렉터리 없이도 당시 결과를 확인할 수 있다. 영수증이 없던 조회는 보관본에서도 `unfulfilled`로 재현된다. [보관·재생·중단 복구 명령](COMMAND_REFERENCE.md#archive-and-replay-a-kmon-process-comparison)

재생 도중 보관기가 강제 종료돼 비공개 작업 복사본이 남으면, 검증된 보관 파일과 해당 작업 디렉터리를 `discard-replay`에 지정한다. 이 명령은 보관본의 결과를 재현한 뒤 복사본을 대조한다. 사용 중이거나 다른 파일이 섞인 디렉터리는 정리를 거부한다.

조회가 `unfulfilled`이면 같은 인수에 `/kmon-query-inputs`를 사용해 세 파일의 읽기 결과를 확인한다. `file_bytes`는 열린 파일에서 확인한 크기이고 `bytes_read`는 실제로 읽은 바이트 수다. 빈 파일, 파일 없음, 크기 한도 초과, 선행 검증 실패로 읽지 않은 경우를 구분할 수 있다. 크기 한도를 넘은 파일을 보관할 때는 해당 파일의 SHA-256을 별도로 제공한다. [입력별 조회 명령](COMMAND_REFERENCE.md#check-which-kmon-input-files-the-reader-could-read)

파일 잠금이 풀렸거나 크기 한도로 건너뛴 원본을 보관할 수 없으면, 당시 실패한 파일을 `--retain-read-gap`으로 지정한다. 예를 들어 번들을 읽고 매핑 영수증에서 오류 32가 났다면 `mapping`을 지정하고 번들까지 보관한다. 재생 결과 `partially_reproduced`의 `read_gap`에서 당시 오류와 재생 시의 파일 없음 결과를 각각 확인할 수 있다. 두 출력은 해당 영수증 바깥의 모든 바이트가 일치해야 한다. [원래의 읽기 실패 보존](COMMAND_REFERENCE.md#preserve-a-historical-kmon-read-failure)

## Evidence Family

Timeline ingest는 분석가가 자주 보는 evidence를 안정적인 key와 relationship
edge로 정규화한다. command surface는 늘어나지 않고, 이 family들은 dashboard
filter, relationship row, matched rule, JSONL export, `graph.query`를 통해 보인다.

- P0: process identity(`process_instance_id`)와 cross-process manipulation
  (`cross_process_operation`, source PID to target PID).
- P1: network/DNS endpoint, executable file artifact, registry persistence key.
- P2: service, scheduled task, WMI persistence, executable memory/VAD transition,
  snapshot-diff milestone.

network/DNS activity 자체를 자동으로 악성으로 보지는 않는다. 이미 risk가 붙은
event이거나 더 강한 evidence와 연관된 경우 matched rule로 승격된다. file,
registry, service/task/WMI, memory/VAD, snapshot-diff event는 executable drop,
persistence path, executable memory, high-risk diff와 맞물릴 때 높은 우선순위로
다룬다.

## 주요 명령

```text
!timeline
!timeline dashboard
!timeline reset
```

`!timeline reset`은 user-mode timeline store를 비운다. TI ring은 지우지 않는다.
TI ring 자체를 지우려면 `!ti clear`를 별도로 사용한다.

수동 live callback status/off/clear/drain 제어는 주요 표면에서 숨긴다.
명시적으로 live callback을 제어해야 할 때만 `!timeline help advanced`를 확인한다.

command-line JSONL export도 주요 표면에서 숨긴다. 분석가 주도 export는 dashboard
버튼을 사용하고, script에서는 advanced `!timeline export`를 사용한다.

지속적인 코드·드라이버 관측은 [KMON](KMON_DETECTION_COVERAGE.md)을 사용한다.
[대조군 안내](KMON_TEST_TARGET.md)에서 검증 범위와 제한을 확인한다.
라이브 tail에서 빠져나와도 수집은 계속된다. Timeline은 증거 그래프/대시보드이며,
수집 손실과 비교 공백은 결과 해석에 계속 반영해야 한다.

## Scenario: 빠른 triage

```text
!timeline
!timeline dashboard
```

먼저 dashboard filter를 사용한다. process, DLL, driver, TI task, risk 검토는
이 경로가 가장 단순하다.

아직 snapshot process baseline이 timeline에 없으면 `!timeline dashboard`는 HTML을
생성하기 전에 현재 실행 중인 프로세스 baseline을 가볍게 캡처해서 timeline에 넣는다.
그래서 live callback을 켜기 전에 이미 떠 있던 프로세스도 dashboard에서 확인할 수 있다.
이미 실행 중이던 프로세스에 대한 RWX VAlloc/AllocVM 같은 memory operation은
process/image/thread live callback만으로는 보이지 않는다. 이런 이벤트는 TI ETW가
수신해야 timeline에 들어오며, TI가 active인데 수신 event가 0이면 dashboard 상단
warning과 Analyst Focus에 표시된다.

## Scenario: TI 중심 분석

```text
!timeline

TI를 켤지 묻는 질문에 yes로 답한다.

... 조사 대상 행위를 재현하거나 관찰 ...

!timeline
!timeline dashboard
```

TI event는 TI ring/log를 지우지 않고 timeline으로 복사된다. 반복 recent refresh는
TI cursor를 사용하고, 현재 ring을 의도적으로 다시 훑고 싶을 때만 advanced
`!timeline ingest ti all`을 사용한다. TI risk(`info`/`warning`/`critical`)는
최종 판정이 아니라 triage 우선순위 신호다.
`AllocVM`, `VAlloc`, `ProtectVM`, `WriteVM`, `QueueUserApc`,
`SetThreadContext`처럼 target PID를 동반하는 TI event는 target process filter와
relationship row에서 cross-process/memory pivot으로 보인다.
선택한 TI event의 TDH payload는 dashboard 우측 `Evidence Fields`에
`payload.<field>` / `payload_type.<field>`로 보존되고, 주소/크기/protection/access
같은 공통 field는 `memory_address`, `allocation_size`, `protection`,
`desired_access`, `start_address` 같은 표준 key로도 승격된다.

### TI 링에서 놓친 순번 확인

`!timeline status`와 `!timeline reconcile snapshot`의 JSON에는
`tiRecentRing`이 나온다. 첫 `recent` 읽기는 빈 링에서도 기준점을 잡는다.
`missingSequences`는 이후 읽기 전에 링에서 사라진 순번의 누계다.
`generationChanges`는 읽기 사이에 확인한 구독 세대 변경 횟수다.
커서가 마지막 발급 순번보다 앞서면 `cursorResets`를 늘리고 현재 링에
남은 첫 레코드부터 다시 읽는다.

`lastReaderGap`에는 가장 최근에 놓친 구간의 첫 순번과 마지막 순번이 나온다.
구독기는 링에서 사라진 최근 256건의 제거 사유와 ETW 헤더의 CPU 정보를
보관한다. `byProcessor`에서 구독 세대, 로거 ID, 프로세서 인덱스 또는
기존 형식의 프로세서 번호별로 링 초과(`overflow`)와 명시적 비우기(`cleared`)
건수를 확인할 수 있다. 제거 사유만 아는 건은 `withoutHeader`, 보관 범위를
벗어나 사유도 알 수 없는 건은 `outsideHistory`에 집계된다. 이 수치는
구독기가 이미 받은 이벤트를 대상으로 한다. ETW 자체의 손실은 세션 카운터에서 확인한다.

다음 읽기에서 새로 놓친 순번이 없으면 직전 구간이 유지된다. 계속 제때 읽은
소비자는 링이 넘쳐도 값이 `null`이다. KMON은 자체 커서로 놓친 구간마다
`ti_ring_reader_gap_json`에 같은 내역을 담은 `sensor.ti` 이벤트를 큐에 넣는다.
종료 중에는 수집 종료 시점에 확인한 마지막 순번까지 집계한다.

`!timeline ingest ti all /limit 1`로 최신 한 건을 다시 읽은 뒤에도
`recent`는 기존 위치에서 이어진다. 대시보드 새로 고침과
`!timeline update recent`도 이 위치를 공유한다. `!timeline clear`는
커서와 누계를 초기화한다. 스냅샷 대조에 TI가 포함되면 누락 순번이 있는
경우 미발견 결과에 `loss-limited`가 붙는다. 누락 순번 없이 세대 변경이나
커서 초기화만 관측됐다면 `source-discontinuous`가 붙는다. 라이브 콜백만
선택한 대조에는 해당 소스의 손실 근거를 적용한다.

### 커널 링 손실 수치 읽기

스냅샷 대조에서 드라이버가 손실 카운터를 반환하면 `kernelRingLoss.status`는
`sampled`가 된다. 이때 `dropped`가 0이면 조회 시점에 링이 보고한 손실이
0건이었다는 뜻이다. 조회가 실패하면 `unavailable`, 수치는 `null`이 되고
`error`에 원래 오류가 남는다. 호출자가 상태를 조회하지 않으면 `not_sampled`와
`null`이 나온다. 두 경우 모두 콘솔에는 `live_dropped=unknown`이 표시된다.
기존 JSON의 숫자 필드 `liveDropped`는 측정값이 없을 때 0을 반환한다.

프로세스·스레드·이미지 도메인의 `kernel-live` 행을 검색 대상으로 삼을 때
커널 손실을 미발견 결과에 반영한다. 카운터 값이 없으면 미발견 결과에
`coverage-unknown`이 붙는다. 이미 손실이나 TI 수집의 단절이 확인됐다면
해당 근거가 우선한다. 예를 들어 `/source ti`로 한정하면
커널 수치는 보고서에 남고, TI 세션 손실과 링 누락, 타임라인에서 밀려난
이벤트가 손실 판단에 쓰인다. 한 번 읽은 카운터로는 대조 구간 전체에서 콜백이
활성 상태였는지 확인할 수 없다.

### TI 세션의 손실 확인

`KnLiveDbg.exe --etl-canary <로컬-디렉터리>`는 자체 ETW 공급자로 작은
이벤트를 보내고 저장한 ETL에서 수신 여부를 확인한다. `--probe-loss`를
붙이면 버퍼보다 큰 쓰기도 시도한다. `rejected_on_cpu`는 쓰기 전후 CPU가
지정값과 일치한 실패 건수다. `accepted_unseen`은 호출이 성공했지만 완전히
읽은 ETL에 대응하는 이벤트가 없었던 건수다. TI 구독기에는 자체 세션 카운터가
있다. [카나리 실행 예와 결과 필드](TRACE_IMPORT.md#measure-delivery-from-an-owned-etw-provider)

`!ti recent`는 수신한 이벤트의 ETW 식별자와 `cpu_index` 또는
`cpu_number`를 표시한다. 자동 로그, `!ti save`, 구조화된 TI 이벤트
조회에는 `etwHeader`가 들어간다. 여기에는 공급자 GUID, 이벤트 식별자와
버전, 헤더 플래그, 로거 ID, CPU 값, 수신 당시의 구독 세대가 있다.
프로세서 인덱스 플래그가 있으면 16비트 `processorIndex`, 그 밖에는
8비트 `processorNumber`를 읽는다. CPU 0도 실제 값이다. 헤더가 없거나
`null`이면 이 정보는 알 수 없다. 로거 ID의 범위는 해당 기록 세션이고,
세대는 이 구독기에서 시작한 횟수다. 타임라인과 개별 TI 이벤트를 분류한
KMON 행은 같은 값을 `ti_etw_header_json`에 보존한다.
[Windows ETW 버퍼 컨텍스트](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-etw_buffer_context)

`!ti status`의 `received`는 일반 ETW 이벤트 헤더에 TI 공급자 GUID가 있는
콜백을 센다. 수신 후 자체 PID 필터로 제외한 TI 이벤트도 이 수에 포함된다.
`!etw ti-cross`는 이 콜백이 도착한 시각을 기준으로 최근 수신 여부를 판단한다.
`tiExcludedCallbacks.records`는 추적 메타데이터 등 제외한 콜백 수다.
그중 클래식 ETW 손실 알림이 몇 번이었는지는 종류별로 표시한다. `rtLostEvent`는
이벤트, `rtLostBuffer`는 버퍼, `rtLostFile`은 AutoLogger 기록 파일에 대한
손실 알림 횟수다. 알림 한 번이 여러 건의 손실을 가리킬 수 있다.
[Windows 콜백 레코드](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nc-evntrace-pevent_record_callback)
[실시간 ETW 손실 알림](https://learn.microsoft.com/en-us/windows/win32/etw/rt-lostevent)

`!ti status`는 소유한 ETW 세션 핸들로 카운터를 읽고 반환된 GUID를 확인한다.
`tiSessionLoss`의 `eventsLost`는 손실 이벤트 건수, `logBuffersLost`는 파일에
기록하지 못한 버퍼 수, `realTimeBuffersLost`는 실시간 전달 중 손실된 버퍼 수다.
해당 구독 세대에서 처음으로 완전한 응답을 받을 때까지 세 수치는 `null`이다.
`sample`은 값을 얻은 요청이 조회인지 중지인지 나타낸다. 이후 요청이 실패하면
기존 값과 측정 시각을 보존하고 `lastRequest`, `lastWin32`, `identityMismatch`에
최근 시도 결과를 남긴다. 두 시각은 UTC FILETIME의 10진 문자열이다.
[Windows 세션 카운터](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-event_trace_properties)

백그라운드 조회는 최대 1초 동안 측정값을 공유한다. KMON은 세대별 첫 측정값을
기준으로 이후의 증가분을 이벤트 손실 합계에 더한다. 파일·실시간 버퍼 손실,
TI 링에서 사라진 순번, 개별 CPU에서 실패한 쓰기는 각각 별도로 확인한다.

`!timeline status`와 `!timeline reconcile snapshot`에서
`tiRecentRing.tiSessionLoss`는 마지막 `recent` 읽기와 같은 구독 세대의
측정 결과다. `lastPositiveTiSessionLoss`에는 이벤트나 버퍼 손실이 한 건
이상 관측된 마지막 표본을 보존한다. 다음 세대에서 0이 돌아와도 이전 표본의
세대와 시각은 `!timeline clear`까지 남는다. `all`로 다시 읽으면 두 표본은
그대로 유지된다. `generationFirstSequence`는 마지막에 읽은 페이지의 세대
시작 순번이다. 어느 페이지에서든 그 페이지의 세대 시작 순번보다 앞선 행을
읽으면 `readEarlierGeneration`이 참이 되고 타임라인을 비울 때까지 유지된다.

`tiRecentRing.lastTiCallbackLoss`에는 손실 알림이 있었던 마지막 `recent`
읽기의 집계와 구독 세대가 남는다. 구독 중에 손실 알림을 받으면 컨트롤러
측정값이 0이어도 상태는 `loss_observed`다. KMON은 알림 횟수를 이벤트
손실 합계와 별도로 표시한다.

TI가 포함된 대조에서 일치하는 이벤트를 찾지 못하면 관측된 손실에 따라
`loss-limited`가 붙는다. 구독 세대나 순번이 끊긴 경우에는
`source-discontinuous`, 다른 누락 근거가 없고 손실 수치를 확인할 수
없다면 `coverage-unknown`이 붙는다. 커널 전용 검색과 실제로 일치한
이벤트는 각각의 근거로 판정한다. 세션 합계로 누락된 개별 이벤트의 PID,
CPU, 시각을 특정할 수는 없다.

### 이 컨트롤러의 TI 요청 확인

```text
!timeline ingest observer
!timeline query /source observer /domain observer_action
```

컨트롤러는 구독 시도 전체에 걸쳐 최근 ETW 제어 요청 64개를 보관한다.
대시보드를 새로 고치거나 위 명령을 실행하면 새 기록을 타임라인으로 복사한다.
복사하기 전에 밀려난 기록이 있으면 그 개수를 표시한다. 각 기록에는 컨트롤러
PID와 프로세스 생성 시각, 세션 세대, 요청·반환 시각, Win32 상태 코드와
처리 결과가 담긴다. `possible_observer_effect`는 요청이 일으킬 수 있는 영향을
설명한다. `effect_verified=false`이면 실제 영향은 별도로 측정하지 않았다.

세션 이름이나 GUID가 충돌하면 `collision`을 기록하고 기존 세션은 계속 실행된다.
시작 도중 실패했을 때는 `!ti status`의 `trace_resources`로 정리할 자원이
있는지 확인하고 `!ti stop`으로 정리를 재시도한다. 컨트롤러가 직접 수집한
기록의 출처는 `ingest_origin=local_controller`다. 일반 이벤트 입력 경로로
받은 관찰자 기록에는 `ingest_origin=supplied_record`가 붙는다.

### 프로세스 핸들 열기와 닫기 확인

`!timeline ingest observer`는 컨트롤러가 기록한 최근 프로세스 핸들 호출
64개도 복사한다. 공용 프로세스 식별 경로, 관측 소스, 아래 수집기가 이 공간을
함께 쓴다. 대시보드 새로 고침과 `!timeline update`는
같은 커서를 사용한다. 다시 실행하면 이후 호출만 들어온다. 복사 전에 밀려난
호출이 있으면 그 개수를 표시한다. 호출자가 빌려준 핸들로 프로세스를 식별하면
소유권 기록은 생기지 않는다.

| `handle_site` | 프로세스를 여는 이유 | 요청 권한 |
| --- | --- | --- |
| `ti_image_lookup` | TI 이벤트와 출력에 쓸 이미지 이름을 조회한다. 캐시에 이름이 있어도 프로세스 생성 시각과 종료 여부를 다시 확인한다. | 제한 조회와 동기화 (`0x101000`) |
| `kmon_user_inventory` | KMON이 프로세스 목록에 넣기로 한 PID의 생성 시각과 이미지 경로를 조회한다. | 제한 조회 (`0x1000`) |
| `hunt_public_details` | 조사 목록에 있는 프로세스의 이미지와 세션을 확인한다. 세션을 조회하는 동안 같은 프로세스 핸들을 유지한다. | 제한 조회 (`0x1000`) |
| `hunt_package_identity` | 스냅샷에 생성 시각이 있는 프로세스의 패키지 정보를 조회한다. | 제한 조회와 동기화 (`0x101000`) |
| `layout_collection` | 레이아웃을 나누어 수집할 때마다 프로세스를 연다. 이전 수집을 이어갈 때는 당시의 프로세스 생성 시각도 기록한다. | 조회와 VM 읽기(`0x410`). 실패하면 조회 전용(`0x400`)으로 재시도 |
| `layout_verification` | 대기 중인 후보의 프로세스와 메모리 영역을 다시 확인한다. 이미 30초가 지난 후보는 만료로 집계하고 핸들을 열지 않는다. | 조회와 VM 읽기(`0x410`) |
| `image_sweep` | 이미지 검증에 사용할 프로세스를 연다. 관측 소스가 핸들을 복제하면 `observation_source` 행에 원본의 획득 ID가 남는다. | 조회와 VM 읽기(`0x410`). 실패하면 제한 조회(`0x1000`)로 재시도 |
| `reference_verification` | 큐에 넣은 실행 참조가 가리키는 프로세스를 확인한다. | `0x410`. 실패하면 `0x1000`으로 재시도 |
| `page_capture` | 일반 사용자 모드 페이지를 캡처할 프로세스를 연다. | `0x410`. 실패하면 `0x1000`으로 재시도 |
| `diagnostic_identity` | PID만 주어진 진단의 중복 여부를 판단할 때 PID가 4보다 크면 현재 프로세스 생성 시각을 조회한다. | 제한 조회(`0x1000`) |
| `watch_maintenance` | 감시 목록과 로깅 기록을 정리할 때 프로세스 상태를 확인한다. 같은 PID의 항목들은 한 차례에 한 번 조회한 결과를 공유한다. | 제한 조회(`0x1000`) |
| `watch_promotion` | 이름이 일치해 감시 목록에 추가할 프로세스의 생성 시각을 조회한다. | 제한 조회(`0x1000`) |
| `logging_identity` | KMON이 로깅을 설정하거나 이전에 성공한 요청을 해제하는 동안 해당 프로세스의 핸들을 유지한다. | 제한 조회(`0x1000`) |
| `logging_control` | 해당 프로세스에 사용자 모드 로깅을 요청할 제어 핸들을 연다. | 정보 설정(`0x200`) |
| `handle_snapshot_before` | 파일 핸들 스냅샷을 수집하기 전에 소유 프로세스의 생성 시각을 조회한다. | 제한 조회(`0x1000`) |
| `handle_snapshot_after` | 스냅샷을 수집한 뒤 같은 프로세스인지 확인한다. | 제한 조회(`0x1000`) |
| `handle_graph_owner` | 핸들 그래프를 조사하는 동안 소유 프로세스의 핸들을 유지하고 종료 여부를 확인한다. | 제한 조회 및 동기화(`0x101000`) |

감시를 해제한 뒤 KMON 이벤트 로그의 `coverage.logging`을 확인한다.
`cleanup_decision`에는 제어를 건너뛴 사유 또는 `control_attempted`가 기록된다.
`control_outcome`은 미시도(`not_attempted`), 미확인(`unconfirmed`), 백엔드 성공 응답(`success_reported`)을 구분한다.
해제 직전에 프로세스를 열어 생성 시각을 검사했다면 `identity_acquisition_id`로 그 핸들의 획득 기록을 찾을 수 있다.
제어 핸들의 열기 결과는 타임라인에 별도로 남는다. 최종 로깅 설정을 확인하려면 대상 측 증거가 필요하다.
로깅을 켜기 전에 대상의 생성 시각을 확인할 수 없으면 KMON은 제어 요청을 건너뛰고 `coverage.logging`의
`enable_decision`에 사유를 기록한다. 같은 대상에서 같은 사유가 반복되면 진단 한 건을 유지한다.

열기 행에서 요청한 생성 시각(`requested_create_time`)과 핸들로 확인한 생성 시각(`observed_create_time`)을 비교한다.
두 값이 있고 서로 다르면 이미지 검증은 핸들 복제를, 참조 검증은 예상 PEB 조회를, 페이지 캡처는 메모리 영역 조회를 건너뛴다.
참조와 캡처의 실패 기록에는 각각 `expected_peb_query_attempted`와 `process_region_query_attempted`로 조회 시도 여부가 남는다.
만료된 참조와 관측 시각이 미래인 참조는 큐에 저장한 대상 정보로 진단을 기록하므로 프로세스 핸들을 열지 않는다.

수집 차례가 오기 전에 PID가 감시 목록에서 빠지고 이름 조건도 없으면
수집기는 프로세스를 열지 않고 `process_outside_scope`를 보고한다.
조회 전용 권한으로 재시도하면 타임라인에 두 열기 결과가 모두
남는다. 닫기 기록은 성공한 열기를 가리킨다. Windows는 조회 전용 권한으로도
메모리 영역의 속성을 조회할 수 있다. [VirtualQueryEx 권한 요건](https://learn.microsoft.com/ko-kr/windows/win32/api/memoryapi/nf-memoryapi-virtualqueryex)

다른 소유자가 참조를 유지하면 종료된 프로세스의 핸들도 열릴 수 있다. 이때
열기 행에는 성공이 기록된다. 이미지·세션·패키지 정보를 사용할 수 있는지는
각 수집기가 따로 확인한다. [Windows 프로세스 ID의 수명](https://devblogs.microsoft.com/oldnewthing/20110107-00/?p=11803)

`/source observer /domain observer_action`으로 조회한 뒤
`process.handle.open`, `process.handle.duplicate`, `process.handle.close`를
확인한다. 각 행에는 컨트롤러 PID, 호출 경로, UTC 요청·반환 시각과 Win32
결과가 담긴다. 비공개 증거에는 요청한 PID와 호출자가 제공한 생성 시각이
들어간다. 핸들을 얻으면 ID가 생기고, 닫기에 실패해도 같은 ID로 오류를
찾을 수 있다. 원본의 ID를 알고 복제한 경우에는 그 ID도 기록한다. 핸들에서
PID와 생성 시각을 읽을 때 발생한 Windows 오류는 별도 필드에 남는다. 핸들의
PID가 요청과 다르면 확인한 PID만 기록하고 생성 시각 조회는 건너뛴다.
동시에 진행된 호출의 시퀀스는 기록 순서다. 실행 구간이 겹쳤는지는 각 호출의
요청·반환 시각으로 확인한다.

열기에는 요청한 접근 권한 마스크가 담긴다. 복제의 `access_mode=same_as_source`는
원본 핸들의 권한을 이어받는 Windows 옵션을 기록한다. 스냅샷 대조와 라이브
이상 분석은 대상 이벤트만 사용한다. 일회성 자체 읽기에 성공하면 이 호출 네
건이 `process_handle_timeline.events`에 담긴다. 다른 수집기의 직접
`OpenProcess` 호출은 별도 범위다. [Windows DuplicateHandle](https://learn.microsoft.com/ko-kr/windows/win32/api/handleapi/nf-handleapi-duplicatehandle)

### 감시 중인 프로세스의 핸들 조사 추적

`!timeline ingest observer`를 실행한 뒤 `!timeline query /source observer /domain observer_action`으로
컨트롤러의 핸들 열기와 닫기를 조회한다. KMON 파일 핸들 이벤트의 `snapshot_before_acquisition_id`와
`snapshot_after_acquisition_id`는 해당 변화를 관측한 스냅샷의 앞뒤 핸들 기록을 가리킨다.
출력이 다음 조사 차례로 미뤄져도 최초 관측의 ID를 유지한다. 열기에 실패하면 획득 ID가 없다.
이때 기존 장치 조회로 생성 시각을 확인할 수 있어도 타임라인에는 Windows 열기 실패가 그대로 남는다.

그래프 결과나 소유 프로세스를 확보한 뒤의 진단은 `owner_acquisition_id`로 같은 컨트롤러의 핸들 기록과 연결한다.
여러 로그를 합칠 때는 `controller_pid`와 `controller_create_time`도 대조한다. 획득 ID는 컨트롤러를 재시작하면 다시 쓰인다.
이 핸들은 소유 프로세스의 수명을 고정한다. 스냅샷에 나타난 개별 객체의 수명과 핸들의 출처는 별도 증거가 필요하다.
자동으로 추가한 감시 대상의 생성 시각을 모르면 두 조사를 보류한다. PID를 감시 목록에서 제거한 뒤 다시 추가하면
파일 핸들 이력과 그래프 커서는 처음부터 시작한다.

### KMON 프로세스 로깅 요청 확인

`!timeline ingest observer`를 실행한 다음 `!timeline query /source observer /domain observer_action`에서
`process.logging.enable`과 `process.logging.cleanup`을 찾는다. 컨트롤러는 최근 로깅 시도 64건을
핸들 기록과 별도로 보관한다. 한 요청에서 나온 시도들은 `identity_acquisition_id`로 대상 확인에 사용한
핸들에 연결된다. 행 상단 PID는 컨트롤러 PID다. 대상 PID와 생성 시각, 확인된 부팅 ID는 증거 필드에 있다.

| 결과 | 컨트롤러가 확인한 내용 |
| --- | --- |
| `control_open_failed`, `api_unavailable` | 사용자 모드에서 설정 함수를 호출하기 전에 중단했다. Win32 오류를 남긴다. |
| `not_submitted` | 요청에 연결된 장치가 닫혔거나 다른 연결로 바뀌었다. 컨트롤러가 제어를 건너뛴 사유와 확인한 연결 세대 번호를 남긴다. |
| `success_reported`, `failure_reported` | 네이티브 호출 또는 대상이 일치하는 드라이버 응답에서 NTSTATUS를 받았다. 네이티브 호출마다 시각·정보 클래스·제출한 플래그가 남는다. 드라이버 행에는 전송 결과와 드라이버가 보고한 플래그가 남는다. |
| `transport_failed`, `invalid_reply`, `inconsistent_reply`, `pending`, `status_unconfirmed` | 완료 여부를 확인할 수 없다. 로깅을 켜던 중이었다면 `retry_decision=held_unconfirmed`을 기록하고 같은 프로세스를 감시하는 동안 후속 제어 요청을 보류한다. |

구형 정보 클래스는 VM 읽기·쓰기 로깅만 다룬다. 드라이버가 요청 플래그 전체를 돌려줘도 이 클래스의 성공 행에는
`reported_scope=read_write_vm_only`가 표시된다. 모든 행의 `effect_verified` 값은 `false`다.
실제 대상 설정이나 ETW 이벤트 전달 여부는 별도 증거로 확인해야 한다. KMON 해제 요약은 한 백엔드가 성공을 반환하면
성공으로 집계할 수 있다. 다른 백엔드의 결과는 개별 행에서 확인한다. 대상 확인 단계에서 제어를 보류한 사유는
기존 KMON 진단 `coverage.logging`에 남는다.

### 라이브 콜백 제어 결과 확인

`!timeline live start`, `stop`, `clear` 실행 뒤 `!timeline ingest observer`와
`!timeline query /source observer /domain observer_action`으로 요청 결과를 읽는다.
컨트롤러는 라이브 제어 요청 64개를 TI와 별도로 보관하고 복사 전에 밀려난
개수를 표시한다. 대시보드 새로 고침과 `!timeline update`도 이 기록을 복사한다.

상세 응답을 지원하는 드라이버에서는 요청 ID, 장치 연결 세대, Win32 전송 결과,
작업 NTSTATUS, 제어 전후 등록 플래그가 한 행에 담긴다. `call.1`, `call.2` 등의
필드는 프로세스·이미지·스레드 콜백의 등록과 해제 시도, 각 호출을 시작하고
반환한 커널 UTC 시각을 롤백까지 순서대로 보존한다. 예를 들어 스레드 콜백 등록이 실패한 뒤 앞서 등록한 프로세스
콜백의 해제도 실패할 수 있다. 이 경우 두 오류와 남은 등록 비트가 함께
보인다. 다음 중지 요청은 남은 등록만 재시도한다.

명시적으로 시작하면 콜백 등록 전에 이벤트 링을 준비한다. 기존 링을 준비할
때는 대기 중인 이벤트를 지우고 시퀀스와 손실 카운터를 초기화한다. 뒤이어
등록에 실패해도 링은 이미 초기화됐을 수 있다. 진행 중인 수집은
`!timeline live status`로 확인한다.

안내형 타임라인과 `!kmon start`는 먼저 상태를 조회한다. 이미 실행 중이면
그 수집을 이어 쓴다. 중지 상태에서는 남은 콜백 등록, 대기 이벤트, 손실이
모두 0이고 다음 시퀀스가 1일 때만 시작한다. 상태를 읽지 못하거나 응답이
맞지 않아도 시작 요청은 보내지 않는다. 이전 기록이나 정리할 콜백이 있으면
`!timeline live status`로 확인할 수 있다. 같은 컨트롤러에서 장치 핸들을
여러 개 열어도 상태 확인과 조건부 시작 사이에 다른 제어 요청이 끼어들지 않는다.

KMON 시작 실패 시 라이브 수집을 자동으로 되돌리려면 같은 장치 연결에서
콜백을 새로 등록한 상세 기록이 있어야 한다. 그사이 이 컨트롤러가 다른 라이브
제어 요청을 보내거나 다른 KMON·타임라인 호출이 진행 중인 수집을 이어 쓰면
자동 롤백을 건너뛴다. 구형 응답을 받았으면 명시적으로 정리하기 전에
`!timeline live status`로 상태를 확인한다.

구형 ABI 17 드라이버의 응답은 `legacy_acknowledged`로 표시한다. 응답 형식이나
요청 ID가 맞지 않으면 `outcome_unconfirmed`로 기록한다. 두 경우 모두 콜백
상태 필드는 비워 둔다. 전송 실패에는 Win32 코드가 남는다. 등록 플래그는
드라이버가 추적하는 상태이고, 요청·반환 시각은 컨트롤러가 측정한 구간이다.
`effect_verified=false`이면 대상 프로세스에 미친 영향은 별도로 측정하지 않았다.
마지막 핸들이 닫히거나 드라이버가 언로드될 때의 정리는 드라이버 안에서
수행되므로 이 큐에 반환되는 컨트롤러 요청 기록은 없다.
최종 언로드에서 콜백 해제가 계속 실패하면 드라이버는 코드를 보존하고
시간 간격을 두어 남은 등록의 해제를 재시도한다.

## Scenario: Live process/thread/image 추적

```text
!timeline

live callback을 켤지 묻는 질문에 yes로 답한다.

... 대상 프로세스 실행, thread activity 생성, 또는 DLL/driver 로드 ...

!timeline
!timeline dashboard
```

live `dropped` counter가 증가하거나 dashboard에 높은 ring pressure가 보이면
timeline은 부분 evidence로 해석한다. 긴 세션에서는 live callback이 꺼질 때까지
auto-drain이 live record를 계속 timeline store로 복사한다. 명시적인 stop/clear/drain이
필요할 때만 advanced live control을 사용한다.

## Scenario: Snapshot 비교

```text
!snapshot baseline /all /name before-test
!timeline

... 조사 대상 행위 재현 ...

!timeline
!timeline dashboard
```

먼저 dashboard로 확인한다. `!diff baseline`을 실행하면 diff finding도
`snapshot-diff` milestone으로 timeline에 복사되므로, 다음 dashboard에서
live/TI evidence 옆에 같이 볼 수 있다.

```text
!diff baseline /domain drivers /limit 50
!timeline dashboard
```

텍스트 finding이 필요할 때만 advanced reconcile을 사용한다.

```text
!timeline reconcile snapshot /domain process /limit 50
!timeline reconcile snapshot /domain image /limit 50
```

요약에는 스냅샷의 부팅 근거와 대조에 사용한 로컬 이벤트 수가 나온다.
저장한 파일은 로컬 수집 영수증이 검증되고 현재 부팅 GUID가 일치해야 한다.
타임라인에 가져온 스냅샷과 diff는 계속 조회할 수 있으며 `snapshot_events`에
집계된다. 대조에는 로컬 커널 링의 이벤트와 프로세스 생성 시각을 확인한 ETW
헤더를 사용한다.

`same-boot-generation`은 ETW 헤더의 PID와 생성 시각이 같은 부팅의 스냅샷
프로세스와 일치한다는 뜻이다. 종료 시각이 알려진 프로세스에서 그 뒤의 이벤트가
보고되면 충돌로 표시한다. `candidate-only`는 PID나 이미지 이름이
일치하는 후보다. 스냅샷에 한쪽 프로세스의 PID와 이미지가 함께 있으면
한 이벤트의 같은 쪽에서 두 값이 모두 나와야 한다. 이미지 파일명은 경로가
달라도 일치할 수 있다. `snapshot-record-unassessed`는 대조에 필요한 근거가
부족한 경우다. 후보가 없다는 결과는 필터를 통과해 남은 이벤트에만 적용된다.
수집 손실과 타임라인 퇴거 건수, 스냅샷의 도메인별 경고를 함께 확인한다.

### 서로 다른 수집기의 캡처 순서 확인

원본 v2 `.kncase` 파일들과 수집 컨트롤러가 서명한 시계 관측 기록을 준비한다.
`$cases`는 원본 경로 배열이고 `$witness`는 서명 파일의 경로다.

```powershell
$point = (Get-Content -Raw -LiteralPath $controllerPointFile).Trim()
$report = & $exe --offline '!kmon' relate @cases /clock-witness $witness $point /json | ConvertFrom-Json
$report.decisions | Select-Object left, right, witnessed_capture_order
```

`witnessed_capture_order`는 컨트롤러 시계에서 두 캡처의 가능 구간이 떨어져 있을 때
순서와 간격의 하한·상한을 반환한다. 구간이 겹치거나 끝점이 맞닿으면 `unresolved`로
남긴다. 개별 사건의 발생 시각과 대상 동일성은 각각의 원본 근거로 확인한다.
[서명 형식과 측정 절차](ARCHITECTURE.md#witnessed-capture-order)

### 원본 증거 파일이 게시된 순서 확인

KMON 로그의 `cases`에서 원본 2~32개의 경로를 `$cases`에 담는다.
같은 Windows 설치와 사용자 계정에서 원본을 저장했을 때의 영수증을 조회한다.

```powershell
$receipts = Join-Path $logRoot 'case-publication-times'
$report = & $exe --offline '!kmon' relate @cases /publication-times $receipts /json | ConvertFrom-Json
$report.observations | Select-Object source_path, publication_receipt_status, publication_time
$report.decisions | Select-Object left, right, recorded_order, publication_order
```

`bound`는 원본 바이트와 파일 식별자가 일치하고 영수증의 로컬 보호를 검증했다는
뜻이다. `publication_time`은 원본 파일의 최종 이름이 정해진 QPC 구간이다.
영수증이 없거나 복사본의 파일 식별자가 다르면 시각은 `null`이다. 캡처 순서는
`recorded_order`, 같은 게시 프로세스가 파일을 저장한 순서는 `publication_order`에서 확인한다.
[게시 시각의 측정 범위](ARCHITECTURE.md#original-bundle-publication-time)

### 관측이 KMON 인덱스에 도착한 순서 확인

`$cases`에 원본 경로 2~32개를 담고 `$logRoot`에 수집 디렉터리를 지정한다.
수집 당시의 Windows 설치와 사용자 계정에서 실행한다.

```powershell
$arrivals = Join-Path $logRoot 'case-arrival-times'
$report = & $exe --offline '!kmon' relate @cases /arrival-times $arrivals /json | ConvertFrom-Json
$report.observations | Select-Object source_path, arrival_basis, arrival_receipt_status, arrival_sequence
$report.decisions | Select-Object -Property left, right -ExpandProperty arrival_order
```

`local_admission_sample`이면 수집기가 도착 tick을 읽은 QPC 구간을 확인할 수 있다.
영수증이 없는 원본에서도 `supplied_tick`은 호출자가 전달한 값, `index_fallback`은
인덱스가 채운 값을 뜻한다. `!kmon clear` 전후에 같은 순번이 다시 나올 수 있다.
이때 `different_index_clock`은 서로 다른 인덱스 세대에서 발행된 순번임을 알려준다.
[도착 순서와 시계 구간의 판정 기준](ARCHITECTURE.md#kmon-index-arrival-time)

### 실행 페이지의 관측 세대 비교

`$cases`에 원본 `.kncase` 경로 2~32개를 담는다. 수집 디렉터리가 여러 개면
각 파일의 `<원본 이름>.knmapping` 영수증을 이름 그대로 한 디렉터리에 복사하고
그 경로를 `$mappings`에 지정한다. 수집에 사용한 Windows 설치와 사용자 계정에서 실행한다.

```powershell
$mappings = Join-Path $logRoot 'case-mapping-generations'
$report = & $exe --offline '!kmon' relate @cases /mapping-generations $mappings /json | ConvertFrom-Json
$report.observations | Select-Object source_path, mapping_receipt_status, mapping_key_conflict
$report.decisions | Select-Object left, right, mapping_comparison
```

`same_observed_generation`과 `different_observed_generations`는 같은 페이지
범위에 부여한 두 세대를 비교한 결과다. KMON을 다시 시작했다면 두 파일에
세대 1이 기록돼도 `different_catalogs`가 나올 수 있다. 영수증이 없거나
검증에 실패하면 원본은 조회할 수 있고 비교 결과는 `unestablished`로 남는다.
[카탈로그와 영수증의 판정 기준](ARCHITECTURE.md#executable-region-mapping-generations)

### 기록된 페이지의 바이트 차이 확인

위와 같은 원본과 영수증 디렉터리를 지정하고 `/page-content`를 추가한다.
결과에서 비교할 수 있는 쌍의 원본 ID와 바이트 차이를 다음과 같이 확인한다.

```powershell
$report = & $exe --offline '!kmon' relate @cases /mapping-generations $mappings /page-content /json | ConvertFrom-Json
$report.decisions | Where-Object { $null -ne $_.page_content } | Select-Object -Property left, right -ExpandProperty page_content
```

`left_span_pointer`와 `right_span_pointer`는 각 원본에서 비교에 사용한 읽기
기록을 가리킨다. `differing_ranges`의 각 항목은 `range_base`에서 몇 바이트
떨어진 곳부터 몇 바이트가 연속해서 다른지 나타낸다. 페이지가 같으면
`differing_byte_count`는 0이고 목록은 비어 있다. 한 바이트씩 번갈아 다르면
2,048개 구간이 나온다. 두 원본에서 같은 범위의 할당을 확인할 수 없으면
`page_content`는 null이다. 이 결과로 확인할 수 있는 것은 두 번의 읽기에서
반환된 값이다. 누가 언제 썼는지, 그 사이 코드가 실행됐는지는 미확인으로 남는다.

### 관측된 할당 기준 주소 비교

원본이 `one.kncase`라면 `one.kncase.knmapping`과 `one.kncase.knallocation`을
같은 디렉터리에 둔다. 위 예제의 `$cases`와 `$mappings`를 사용해 각 조회가 반환한 영역과 두
관측의 할당 기준 주소를 확인한다.

```powershell
$report = & $exe --offline '!kmon' relate @cases /mapping-generations $mappings /allocation-bases /json | ConvertFrom-Json
$report.allocation_assignment_policy
$report.observations | Select-Object source_path, allocation_receipt_status, reference_allocation_base, allocation_observation
$report.decisions | Select-Object left, right, mapping_comparison, allocation_comparison
```

`allocation_observation`에는 조회 주소, 영역 시작과 길이, 상태, 할당 기준 주소,
호출 전후 시각이 들어 있다. `MEM_FREE`이면 할당 기준 주소는 null이다.
`reference_allocation_base`는 원본에서 읽은 참조의 값이므로 해제 전 주소가
남아 있을 수 있다. 할당 영수증이 없으면 `allocation_comparison`은
`unestablished`다. 양쪽 영수증이 검증되면 기준 주소의 일치·차이 또는
`free_region_observed`를 확인할 수 있다. 두 끝점의 기준 주소가 같아도
중간에 해제 후 같은 주소를 다시 할당했을 가능성은 남는다.

`kn.allocation_read_assignment.v3`에서 원본 참조의 기준 주소가 없으면 값은 null이다.
두 읽기가 같은 세대여도 후속 조회의 기준 주소가 다르면 `different_observed_allocation_bases`가
표시된다. 뒤의 조회에서 주소 변경을 확인하면 그 다음 읽기부터 새 세대를 부여할 수 있다.
같은 카탈로그 세대의 원본 참조 두 건이 서로 다른 기준 주소를 보고했다면, 할당 영수증이
없어도 `mapping_key_conflict`가 표시된다. 조회 값으로 세대의 충돌을 확인하려면 앞선 읽기의 검증이
끝난 뒤 조회가 시작되고, 조회가 끝난 뒤 다음 수집이 시작돼야 한다. 과거 원본에는 수집 당시의 세대 번호가 남는다.
정책을 업그레이드할 때는 `/allocation-bases` 조회를 새로 시작한다.

### 두 페이지 읽기 사이의 매핑 관측 찾기

위 할당 기준 주소 명령을 실행하기 전에 중간에 수집한 `.kncase`도 `$cases`에 넣는다.
각 쌍의 `mapping_history.queries`에서 두 읽기 사이에 확인한 네이티브 조회를 볼 수 있다.

```powershell
foreach ($edge in $report.decisions) {
    $edge.mapping_history.queries | Select-Object @{n='left';e={$edge.left}}, @{n='right';e={$edge.right}},
        observation_id, begin_tick, end_tick, state, overlap_base, overlap_bytes
}
$report.observations | Select-Object id, source_path
```

`observation_id`와 `id`를 맞추면 원본 경로가 나온다. `allocation_receipt_sha256`은 해당
`.knallocation`의 해시이고 `receipt_pointer`는 파일 안의 진술 위치다. 조회 시작은 앞 원본의
수집 종료보다 늦고 조회 종료는 뒤 원본의 수집 시작보다 빨라야 한다. 인접 페이지를 조회했어도
Windows가 반환한 영역이 비교할 페이지 전체를 포함하면 근거로 쓸 수 있다.

`interruption_observed`는 Windows가 중간에 `MEM_RESERVE`(8192) 또는 `MEM_FREE`(65536)를
반환했다는 뜻이다. 두 경우 모두 커밋이 계속됐다는 설명과 모순된다. `MEM_FREE`이면 예약도
한 번 이상 끊겼다. `committed_observed`는 조건을 만족한 조회에서 모두 `MEM_COMMIT`(4096)를
관측했다는 뜻이다. 연속성 관련 값이 `null`이면 연속 여부는 미확정이다. `no_qualifying_query`는
선택한 원본에 조건을 만족하는 조회가 없다는 뜻이고, `endpoint_order_unresolved`는 두 수집 구간이
겹치거나 경계 시각이 같다는 뜻이다. 양 끝점의 세대 번호나 기준 주소가 같아도 중간 해제는 확인될 수 있다.

`endpoints_unqualified`이면 두 원본의 페이지 할당을 비교할 근거가 부족하다. `conflicting_capture_records`는
끝점과 같은 수집 ID에 서로 양립할 수 없는 기록이 있다는 뜻이다. 해당 원본은 관측 목록의
`capture_identity_conflict`로 찾을 수 있다. [Windows 메모리 상태 정의](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-memory_basic_information)

### 참조 관측 시각과 검증 시각 확인

`$exe`에 개발 빌드 경로, `$cases`에 원본 경로 2~32개, `$logRoot`에 수집
디렉터리를 지정한다. 수집 당시의 Windows 설치와 사용자 계정에서 실행한다.

```powershell
$eventTimes = Join-Path $logRoot 'case-event-times'
$report = & $exe --offline '!kmon' relate @cases /event-times $eventTimes /json | ConvertFrom-Json
$report.observations | Select-Object source_path, reference_filetime, event_filetime, event_clock_receipt_status,
    @{Name='reference_origin'; Expression={$_.event_clocks.reference_clock_origin}}
$report.decisions | Select-Object -Property left, right -ExpandProperty event_clock_order
```

실행 참조의 `event_filetime`은 검증 워커가 시계를 읽은 값이다.
`reference_origin`이 `etw_event_header`이면 `reference_filetime`은 원본 ETW
이벤트의 헤더 시각이고, `local_surface_scan_start`이면 스캔 시작 시각이다.
참조가 큐에 들어온 순서와 검증된 순서는 달라질 수 있다.
`left_source_before_right_verifier`가 참이면 왼쪽 이벤트가 수집기에 도착한 뒤
오른쪽 검증 워커가 시계를 읽었다. 값이 비어 있으면 선후를 확정할 근거가 없다.
[시각 출처와 순서 판정 기준](ARCHITECTURE.md#kmon-reference-and-verifier-clocks)

### 같은 ETW 수신 기록에서 나온 참조 찾기

수집 당시의 Windows 설치와 사용자 계정에서 실행한다. `$cases`에는 비교할
원본 경로를, `$logRoot`에는 수집 디렉터리를 지정한다.

```powershell
$eventTimes = Join-Path $logRoot 'case-event-times'
$report = & $exe --offline '!kmon' relate @cases /event-times $eventTimes /etw-deliveries /json | ConvertFrom-Json
$report.observations | Select-Object id, source_path, etw_delivery_receipt_status, etw_delivery_key_conflict
$report.decisions | Select-Object -Property left, right -ExpandProperty etw_delivery_relation
```

`same_ring_record`는 두 참조가 구독자 링에 한 번 들어온 기록에서 나왔다는 뜻이다.
같은 구독 세대에서 서로 다른 순번을 받았으면 `ring_order`에서 수신 순서를 확인한다.
구독자나 세대가 바뀌면 순번 비교를 중단한다. 같은 키에서 서로 다른 헤더가 나오면
`etw_delivery_key_conflict`가 표시된 원본을 함께 확인한다.
[수신 기록 식별과 검증 기준](ARCHITECTURE.md#etw-ring-delivery-identity)

## Advanced Compatibility

스크립트, 텍스트 출력, 명시적 source 제어가 필요할 때만 advanced 명령을 확인한다.

```text
!timeline help advanced
```

advanced surface:

```text
!timeline update [recent|all] [/limit <n>] [/snapshot] [/live]
!timeline status
!timeline clear
!timeline ingest ti [recent|all] [/limit <n>]
!timeline ingest observer
!timeline ingest snapshot [baseline|<path>]
!timeline live on|off|status|start|stop|clear|drain [/capacity <n>] [/limit <n>]
!timeline query [/source <name>] [/domain <name>] [/pid <PID>] [/limit <n>] [/oldest|/newest]
!timeline graph [/source <name>] [/domain <name>] [/pid <PID>] [/image <name>] [/limit <n>] [/oldest|/newest]
!timeline reconcile snapshot [baseline|<path>] [/source <name>] [/domain <name>] [/pid <PID>] [/limit <n>]
!timeline export <path> [/jsonl]
```

특별히 script/report/automation이 advanced text output을 요구하지 않으면 simple
surface를 우선 사용한다.
