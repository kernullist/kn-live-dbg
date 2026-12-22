# MCP 설정

[English](MCP_SETUP.md) · [도구 목록](MCP_TOOL_REFERENCE.md) · [구조](MCP_SERVER_DESIGN.ko.md)

MCP 서버는 분석 대상 PC의 관리자 KnLiveDbg 프로세스 안에서 동작한다.
공유 비밀번호 리스너는 HTTP `/mcp`를 사용하며 기본값은 모든 인터페이스의
**51766** 포트다. 같은 PC에서만 접속하려면 `--loopback`을 사용한다.
현재 `main`에서는 보관 증거를 조회하는 클라이언트마다 별도의 bearer를 배정하고
HTTPS로 연결할 수 있다. [보관 증거를 HTTPS로 조회하기](#보관-증거를-https로-조회하기)
MCP 세션 프로토콜 **2025-06-18**, 서버 버전 **0.1.0**은 프로그램 릴리즈 버전과 별개다.

현재 `main`에서 세션 방식으로 연결할 때는 `initialize`의 `params.protocolVersion`에
`2025-06-18`을 넣고 응답의 버전을 확인한다. 이 응답의 `Mcp-Session-Id`를
보관한 뒤 후속 요청마다 세션 ID와 `MCP-Protocol-Version: 2025-06-18`을
함께 보낸다. 기본 HTTPS 브리지는 클라이언트의 초기화 요청을 전달하고 이후 헤더를 관리한다. 응답 버전을
지원하지 않는 클라이언트는 도구를 호출하기 전에 연결을 종료한다.
[버전 협상과 호환 범위](MCP_SERVER_DESIGN.ko.md#세션-프로토콜-협상)
요청마다 버전을 보낼 때는 [HTTP 직접 연결](#요청별-http로-직접-연결하기) 또는
[2026 stdio 설정](#2026-stdio-어댑터-사용하기)을 참고한다.

## 시작과 종료

EXE·일치하는 드라이버·런타임을 포함한 전체 패키지를 준비하고
[실행 조건](BUILD_AND_RELEASE.md)을 확인한다. 관리자 콘솔의 `knkd>`에서:

```text
mcp on --loopback
```

다른 lab PC에서 접속할 때는 기본 `mcp on`으로 모든 어댑터에 바인딩하고,
출력된 주소 중 클라이언트가 접근할 수 있는 IP를 선택한다.

```text
mcp on [port] [--observe [--tls [--oauth <issuer> <rsa-n> | --oauth-jwks <issuer> <url>] [--oauth-introspect <url>]] [--principal <fingerprint> <source> | --principal-target <fingerprint> ti <boot-id> <pid> <create-filetime>]... [--principal-access <fingerprint> <evidence|operations|both>]... [--target-ttl <seconds>] [--journal <directory>] | --allow-write] [--loopback] [--bind <addr>]
mcp status
mcp off
```

`--bind=<addr>`도 지원한다. 포트는 10진수 1–65535이며, 중복·충돌 옵션과
누락 값은 비밀번호 입력 전에 거부한다. `remote on`과 동시에 실행할 수 없다.

공유 비밀번호 모드에서는 임시 비밀번호를 두 번 입력한다. MCP 엔진 루프의 로컬 콘솔에서는 **`off`**와
**`status`**를 입력한다. `off` 뒤에 일반 REPL로 돌아온다. 공유 모드로 다시 켜면
비밀번호를 다시 입력한다. 활성 endpoint/bridge 파일에는 세션 자격 증명이 포함될
수 있으며 현재 사용자만 접근하도록 보호한다. 이 파일을 배포하지 않는다.

## 클라이언트 연결

현재 세션에서 출력한 URL과 헤더를 사용한다.

```text
URL: http://<target-ip>:51766/mcp
Authorization: Bearer <session-password>
```

클라이언트의 기본 HTTP 연결을 우선 사용한다. 지원 클라이언트용 설정 조각은
`%LOCALAPPDATA%\kn-live-dbg\clients\`에 생성된다. 엔진 루프가 실행되는 동안
별도 셸에서 사용한다. 일반 REPL의 `mcp client-setup`은 저장된 설정을 출력하며,
지원 selector는 도움말에서 확인한다.

같은 PC의 stdio 전용 클라이언트에는 `tools/mcp-bridge.ps1`을 사용한다.
생성된 `mcp-load-env.ps1`은 활성 endpoint를 읽어 `KNLIVEDBG_TOKEN`을 설정한다.
서버를 재시작하면 URL·비밀번호·세션을 다시 확인한다. 클라이언트별 설정 형식은
외부에서 바뀔 수 있으므로 오래된 설정 예제를 복제해 유지하지 않는다.

공유 비밀번호 리스너는 비밀번호와 메모리를 **평문 HTTP**로 전송한다. 격리된 lab 경로를 사용하고
필요한 방화벽 규칙은 해당 클라이언트로 제한한다. 같은 PC에는 loopback이면 충분하다.

### 보관 증거를 HTTPS로 조회하기

서버의 IPv4 주소와 포트에 HTTP.sys 인증서를 바인딩하고 해당 바인딩의
`disablelegacytls`를 활성화한다. 서버 인증서의 SAN에 같은 IP가 있어야 한다.
`netsh http show sslcert ipport=<IPv4>:<포트>`로 확인할 수 있다. 인증서,
URL 예약과 방화벽은 운영자가 관리한다. [Windows HTTP 서비스 설정](https://learn.microsoft.com/en-us/windows-server/networking/technologies/netsh/netsh-http)

아래 문서용 주소를 실제 서버 주소로 바꾸고 클라이언트의 bearer 지문을 입력한다.

```text
mcp on 51766 --observe --tls --bind 192.0.2.10 --principal <지문> ti --principal-access <지문> evidence
```

클라이언트의 `KNLIVEDBG_TOKEN`에 배정된 bearer를 설정한다. Python 3.8 이상과
SSL을 지원하는 환경에서 다음 명령을 stdio 브리지로 등록한다. 사설 CA는
`KNLIVEDBG_TLS_CA`에 PEM 인증서 경로를 지정한다. 생략하면 기본 신뢰 저장소를 사용한다.

```powershell
& .\tools\mcp-bridge.ps1 -TlsEndpoint 'https://192.0.2.10:51766/mcp'
```

브리지는 서버 인증서와 IP 주소를 확인한 뒤 bearer를 전달하며 리디렉션을 거절한다.
위 예제의 `evidence` 권한으로는 `timeline.query`를 호출할 수 있다. 결과에서 작업 ID는
생략되고 `operations.get`은 거부된다. HTTPS에서도 출처, 대상 세션과 조회 한도가 적용된다.

클라이언트가 증거와 영수증을 모두 읽어야 한다면 `both`를 부여하고 처음 실행할 때부터
전용 저널을 연다. 다음 예제는 루프백 주소에 바인딩한 인증서를 사용한다.

```text
mcp on 51766 --observe --tls --bind 127.0.0.1 --principal <지문> ti --principal-access <지문> both --journal "case operations"
```

`timeline.query`가 반환한 작업 ID를 보관한다. 재시작한 뒤 같은 Windows 계정, 잠금 해제
비밀번호, 출처 권한으로 같은 HTTPS 저널을 연다. 클라이언트는 원래 bearer로 접속해
`operations.get`에 보관한 ID를 전달한다. 영수증만 조회할 때는 운영자가 해당 주체의
권한을 `operations`로 지정할 수 있다. 같은 출처를 배정받은 다른 주체는 자신의 영수증만
조회할 수 있다. [클라이언트별 권한](MCP_SERVER_DESIGN.ko.md#증거와-작업-기록의-조회-권한)

### OAuth로 보관 증거 조회하기

현재 `main`에서는 [권한별 HTTPS 리스너](#보관-증거를-https로-조회하기)에 OAuth를 적용할 수 있다.
[토큰 형식](MCP_SERVER_DESIGN.ko.md#oauth-보호-리소스)에 맞는 외부 발급자와 직접 연결하는 HTTP
클라이언트를 사용한다. 같은 HTTP.sys 주소와 포트에 `/mcp/`와
`/.well-known/oauth-protected-resource/mcp/` 두 경로의 등록 권한이 필요하다.
클라이언트가 토큰을 요청할 때 리소스 URL의 포트와 마지막 슬래시를 그대로 사용한다.

1. 신뢰하는 발급자의 등록 기록에서 발급자 HTTPS 주소, 서명 검증용 RSA 공개키,
   승인된 `client_id`와 `sub`를 확인한다. JWK의 지수는 `AQAB`여야 한다.
   리스너에 전달하는 키 정보는 공개 모듈러스 `n`뿐이다.
2. [지문 계산 도구](../tools/mcp-oauth-principal.py)의 표준 입력으로 승인된 식별자를 전달한다.
   예제는 합성 식별자와 문서용 주소를 쓴다. 두 명령 모두 실제 등록값으로 바꾼다.

```powershell
'{"client_id":"retained-client","sub":"reviewer"}' | python -I -B tools/mcp-oauth-principal.py https://issuer.example/retained https://192.0.2.10:51766/mcp/
```

3. 출력된 지문과 패딩 없는 base64url 형식의 공개 모듈러스를 지정한다.
   다음 예제에서는 TI 증거만 읽을 수 있다.

```text
mcp on 51766 --observe --tls --bind 192.0.2.10 --oauth https://issuer.example/retained <rsa-n> --principal <fingerprint> ti --principal-access <fingerprint> evidence
```

4. 클라이언트는 `mcp:evidence` 권한을 요청하고 매 POST의 Authorization 헤더에
   Bearer 방식으로 액세스 토큰을 전달한다. 401 응답 헤더가 공개 메타데이터 주소를
   안내한다. [요청별 방식](#요청별-http로-직접-연결하기)과 세션 방식 모두 요청마다 인증한다.
   패키지 브리지와 `KNLIVEDBG_TOKEN`은 고정 bearer용이다. 개인키와 토큰은 명령줄이나
   접속 정보 파일에 넣지 않는다.

#### 발급자에게 토큰 상태 확인하기

현재 `main`에서 JWT 만료 전에 권한 철회를 확인하려면 두 OAuth 리스너 방식 중 하나에
`--oauth-introspect`를 추가한다. 로컬 검사를 통과한 요청마다 발급자에게 접근 토큰을
전송한다. 먼저 발급자의 HTTPS 상태 조회 주소와 Windows 인증서 신뢰 설정,
[필수 응답 필드](MCP_SERVER_DESIGN.ko.md#oauth-토큰-상태-조회)를 확인한다.
발급자가 `active`만 반환하면 접근을 허용할 수 없다.

```text
mcp on 51766 --observe --tls --bind 192.0.2.10 --oauth https://issuer.example/retained <rsa-n> --oauth-introspect https://issuer.example/retained/status --principal <fingerprint> ti --principal-access <fingerprint> evidence
```

콘솔에 숨김 입력 안내가 나오면 발급자가 상태 조회용으로 발급한 전용 자격 증명을
`Bearer ` 접두어 없이 입력한다. 저널 암호는 별도로 정한다. 두 값 모두 명령 인수,
환경 설정 파일과 클라이언트 설정에 넣지 않는다. 자격 증명을 바꿀 때는 리스너를 다시 시작한다.

이미 폐기됐거나 응답 정보가 다른 토큰에는 HTTP 401을 반환한다. HTTP 503이면 발급자 주소,
인증서 신뢰와 리스너의 조회 자격을 확인한다. 스트림은 마지막 프레임 없이 끝날 수도 있다.
재실행을 결정하기 전에 원래 작업 ID로 처리 상태를 확인한다. 발급자가 변경을 반영하기까지
걸리는 시간 외에 같은 요청이나 스트림에서 최대 5초 동안 이전 확인 결과를 사용할 수 있다.

#### 서명 검증용 공개키 자동 교체 설정하기

현재 `main`에서는 발급자가 RSA 서명용 공개키 목록을 따로 제공하면 리스너를 재시작하지
않고 키를 교체할 수 있다. 신뢰하는 발급자 메타데이터에서 HTTPS `jwks_uri`를 확인한다.
[키 형식과 제한](MCP_SERVER_DESIGN.ko.md#서명-검증용-공개키-자동-교체)을 확인하고
접근 토큰에 해당 키의 `kid`가 있는지 점검한다. 고정 키와 같은 지문과 권한을 사용한다.

```text
mcp on 51766 --observe --tls --bind 192.0.2.10 --oauth-jwks https://issuer.example/retained https://issuer.example/retained/keys --principal <fingerprint> ti --principal-access <fingerprint> evidence
```

두 키를 함께 게시하고 리스너가 새 키로 서명한 시험 토큰을 허용하는지 확인한 뒤
발급 키를 전환한다. 긴급 폐기가 필요하지 않다면 이전 토큰의 기한이 끝날 때까지
기존 키를 유지한다. 리스너가 목록을 가져오면 변경 사항이 적용된다. 갱신에 실패하면
유효한 목록을 받을 때까지 요청을 거부한다. 모든 클라이언트가 HTTP 401을 받으면
발급자 연결과 Windows 인증서 신뢰 설정, 공개키 목록을 확인한다.

### Windows stdio 클라이언트에서 로그인하기

현재 `main`의 [OAuth 실행 도구](../tools/mcp-oauth-client.py)를 MCP 클라이언트가 실행되는 PC에서 사용한다.
SSL을 지원하는 Python 3.8 이상, 데스크톱 브라우저와 사전 등록한 공개 네이티브 클라이언트가 필요하다.
발급자에 `http://127.0.0.1:<포트>/oauth/callback`을 등록하고 임시 포트를 허용한다.
발급자 메타데이터에는 인가 코드, S256 PKCE와 토큰 엔드포인트 인증 방식 `none`이 있어야 한다.
로그인과 토큰 교환 주소는 발급자와 HTTPS 호스트 및 포트가 같아야 한다.

MCP 호스트가 `tools` 디렉터리의 상위 폴더에서 다음 명령을 실행하도록 설정한다.
문서용 주소와 발급자, 클라이언트 ID를 위에서 권한을 등록할 때 사용한 값으로 바꾼다.
리소스 주소의 포트와 마지막 슬래시를 유지한다.

```powershell
python -I -B tools/mcp-oauth-client.py --endpoint https://192.0.2.10:51766/mcp/ --issuer https://issuer.example/retained --client-id retained-client --access evidence --stdio-protocol 2026-07-28
```

1. 첫 stdio 응답을 기다릴 때 로그인 시간을 고려한다. 기본 브라우저에서 3분 안에 동의를 마친다.
   발급자와 신뢰 설정은 운영자가 지정한다. MCP 요청으로 발급자를 바꿀 수 없다.
2. 사설 CA는 리소스에 `--ca-file`, 발급자 검색과 토큰 교환에 `--issuer-ca-file`로 각각 지정한다.
   브라우저는 자체 신뢰 설정을 사용한다. `KNLIVEDBG_TLS_CA`는 리소스 연결에만 적용한다.
3. stdio 기본 버전은 `2025-06-18`이다. `--access`는 `evidence`가 기본이며 `operations`나
   `both`를 선택할 수 있다. 작업 ID를 예약하려면 `both`를 요청하고 운영자가 두 권한과 저널을 활성화해야 한다.
4. 기본 설정에서는 기한이 지나면 도구를 다시 실행해 로그인한다.
   [토큰 갱신](MCP_SERVER_DESIGN.ko.md#oauth-토큰-갱신)을 사용하려면 위 명령에 `--refresh`를 추가한다.
   발급자가 매번 새 갱신 토큰을 발급하도록 공개 클라이언트에 `refresh_token` 방식을 등록한다.
   발급자가 이 방식을 메타데이터에 표시하고 갱신 토큰과 `expires_in`을 모두 줘야 갱신할 수 있다.
   하나라도 빠지면 접근 종료 후 다시 로그인한다.
5. HTTP 401을 받거나 갱신에 실패하면 도구를 다시 실행해 로그인한다.
   HTTP 403이면 요청 권한과 운영자가 부여한 범위를 확인한다.
6. 구독이 끝났다면 접근이 가능해진 뒤 저장한 작업 ID로 `tasks/get`을 호출한다.
   작업 기한이 지났거나 조회 응답을 받지 못했다면 같은 ID로 `operations.get`을 호출한다.
   구독 취소 알림만으로는 조회가 끝났는지 알 수 없다.
7. [종료 시 토큰 폐기](MCP_SERVER_DESIGN.ko.md#종료-시-oauth-토큰-폐기)를 요청하려면
   `--revoke-on-exit`을 추가한다. 옵션 이름은 줄이지 않는다. `--refresh`와 별도로 선택할 수 있다.
   발급자가 별도 HTTPS `revocation_endpoint`와 `revocation_endpoint_auth_methods_supported`의
   `none`을 명시해야 한다. 폐기 요청은 발급자용 CA를 사용한다. 표준 입력을 닫고 도구가
   종료될 때까지 기다린다.

종료 코드 3은 폐기 여부를 확인할 수 없다는 뜻이다. 이때나 프로세스를 강제로 종료한 경우에는
발급자에게 권한 상태를 확인한다. 폐기 요청이 성공해도 [상태 조회](#발급자에게-토큰-상태-확인하기)를
사용하지 않는 리스너에서는 기한까지 서명된 토큰이 유효할 수 있다. 이 옵션을 켜기 전에
발급자가 같은 권한으로 발급한 다른 토큰도 함께 폐기하는지 확인한다.

[요청 중 OAuth 만료](MCP_SERVER_DESIGN.ko.md#요청-중-oauth-만료)에서 요청 종류별 알림과 오류를 확인한다.

도구는 토큰을 메모리에만 보관한다. 갱신은 로컬 만료 후 다음 보호 요청이 들어올 때만 시도한다.
이전 조회를 재전송하거나 구독을 자동 재개하지 않는다. `KNLIVEDBG_TOKEN`과 접속 정보 파일은 읽지 않는다.
[로그인 흐름](MCP_SERVER_DESIGN.ko.md#대화형-oauth-클라이언트)에서 발급자 검색 순서와 시험 범위를 확인할 수 있다.

### 요청별 HTTP로 직접 연결하기

현재 `main`에서 개별 권한을 받은 클라이언트는 설정한 `/mcp/`에 POST마다 JSON 요청
한 건을 보낼 수 있다. 원격에서는 HTTPS를 사용한다. 매번 Authorization 헤더에
배정된 bearer를 넣는다. 아래 예제에는 비밀값을 생략했다. Origin을 보내지 않는
비브라우저 클라이언트를 사용하고 `initialize`와 `Mcp-Session-Id`를 생략한다.

```http
Content-Type: application/json
Accept: application/json, text/event-stream
MCP-Protocol-Version: 2026-07-28
Mcp-Method: resources/read
Mcp-Name: kn://capabilities

{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"kn://capabilities","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}
```

`Mcp-Method`는 메서드와 일치시킨다. `Mcp-Name`은 리소스 읽기에는 URI, 도구 호출에는
이름, 작업 제어에는 작업 ID를 넣는다. 매 요청에 버전과 클라이언트 기능을 보낸다.
대상 권한이면 두 도구에 `target_session`을 전달하고 만료 시 위 리소스를 다시 읽는다.
응답을 받지 못하면 재조회에 앞서 예약한 작업 ID로 처리 상태를 확인한다.
[HTTP 오류와 공유 상태](MCP_SERVER_DESIGN.ko.md#요청별-http)

### 2026 stdio 어댑터 사용하기

현재 `main`에서 요청별 메타데이터를 사용하는 클라이언트는 위의 bearer와 CA 설정을
유지하고 브리지를 시작할 때 버전을 지정한다. 주소는 권한별 HTTPS 리스너에 맞춘다.

```powershell
& .\tools\mcp-bridge.ps1 -StdioProtocol 2026-07-28 -TlsEndpoint 'https://192.0.2.10:51766/mcp'
```

Python으로 직접 실행할 때는 `--stdio-protocol 2026-07-28`을 추가한다. stdio 쪽에서는
`initialize`를 생략한다. 아래 두 메타데이터 필드는 **매 요청**에 넣는다. 다음 검색
요청은 선택 사항이며 한 줄로 보낸다.

```json
{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}
```

`tools/list`와 `resources/list`로 현재 권한을 확인한다. 대상이 지정됐다면
`kn://capabilities`에서 `target_session`을 읽어 도구 인자로 전달한다. 브리지는 Tasks를 선언한 요청과
진행 토큰을 넣은 타임라인 조회를 요청별 HTTPS로 전달한다. 나머지 서버 요청에는 세션을 연다.
같은 bearer로 다른 세션을 열면 대상
핸들과 미사용 예약이 무효가 될 수 있다. RPC가 `complete`를 반환해도 `isError`와
작업 영수증을 확인한다. [세션과 재시도 처리](MCP_SERVER_DESIGN.ko.md#요청별-stdio-어댑터)

### 폼에서 조회 건수 고르기

현재 `main`의 `2026-07-28` stdio나 요청별 HTTP에서 사용할 수 있다. 아래 예제는 출처별
증거 읽기 권한으로 예약 없이 한 번 조회한다. HTTP는 두 요청에 모두 인증과 버전 헤더,
`Mcp-Method: tools/call`, `Mcp-Name: timeline.query`를 보낸다. 대상별 권한이면
두 요청의 `arguments`에 현재 `target_session`을 추가한다. 작업 ID를 예약했다면
두 요청에 같은 `operation_id`를 넣는다.

```json
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"timeline.query","arguments":{"limit":"ask"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"elicitation":{"form":{}}}}}}
```

`resultType`이 `input_required`이면 클라이언트가 `inputRequests.window`의 폼을 표시한다.
사용자가 7건을 선택했다면 새 RPC ID로 다음 요청을 보낸다.

```json
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"timeline.query","arguments":{"limit":"ask"},"inputResponses":{"window":{"action":"accept","content":{"limit":7}}},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"elicitation":{"form":{}}}}}}
```

거절하거나 닫을 때는 `window`에 각각 `{"action":"decline"}` 또는 `{"action":"cancel"}`만
보낸다. 제출 후 응답을 받지 못하면 사용한 ID로 `operations.get`을 조회한다. 예약하지 않았다면
중복 실행 위험이 있으므로 같은 답을 자동으로 다시 보내지 않는다.
[폼과 접수 처리](MCP_SERVER_DESIGN.ko.md#타임라인-조회-건수-선택)

### 타임라인 조회 상태 확인하기

현재 `main`에서 비공개 작업 원장과 두 읽기 권한이 있는 `2026-07-28` 권한별
리스너에 연결한다. OAuth 클라이언트는 `--access both`를 쓴다. 검색과 ID 예약을
포함한 각 요청에 Tasks를 선언한다. 이 경우 stdio 브리지는 서버 세션을 열지 않고
요청별 HTTPS를 사용한다. 다음 예제는 출처별 권한으로 한 건을 조회한다.
대상별 권한이면 `arguments`에 `target_session`을 추가한다. 최초 응답 유실에
대비하려면 예약해 둔 `operation_id`도 같은 위치에 넣는다.

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"timeline.query","arguments":{"limit":"1"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"extensions":{"io.modelcontextprotocol/tasks":{}}}}}}
```

`resultType`이 `complete`이면 도구 응답을 바로 확인한다. `task`이면 반환된 `taskId`를
저장한 뒤 아래 `TASK_ID`에 대입한다. HTTP로 직접 보낼 때 `Mcp-Method`는 각 메서드와
일치시킨다. `Mcp-Name`에는 생성 시 `timeline.query`를, 제어 시 실제 작업 ID를 넣는다.

```json
{"jsonrpc":"2.0","id":2,"method":"tasks/get","params":{"taskId":"TASK_ID","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"extensions":{"io.modelcontextprotocol/tasks":{}}}}}}
```

`working`이면 `pollIntervalMs`만큼 기다린 뒤 다시 조회한다. 취소하려면 다음 조회 대신
아래 요청을 보낸다.

```json
{"jsonrpc":"2.0","id":3,"method":"tasks/cancel","params":{"taskId":"TASK_ID","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"extensions":{"io.modelcontextprotocol/tasks":{}}}}}}
```

새 RPC ID로 상태를 다시 조회한다. `working`이면 조회가 끝날 수 있다. `cancelled`이면
`operations.get`에서 `cancelled_before_execution`과 `cancelled_after_dispatch`를
구분한다. 중단한 조회에는 결과 본문이 없다.
`completed`이면 `result.result.isError`와 내부 영수증을 확인한다. 만료되거나
재시작한 뒤에는 저장한 ID로 `operations.get`을 호출한다.
[작업 수명과 복구](MCP_SERVER_DESIGN.ko.md#타임라인-조회-작업)

### 세션 조회 진행 확인하기

공유 관찰 리스너 또는 쓰기를 잠근 디버거 리스너에서 `2025-06-18` 세션을 초기화한다.
직접 HTTP로 요청할 때 인증 정보와 `Mcp-Session-Id`, `MCP-Protocol-Version: 2025-06-18`,
`Content-Type: application/json`, `Accept: application/json, text/event-stream`을 보낸다.

```json
{"jsonrpc":"2.0","id":"scan-1","method":"tools/call","params":{"name":"graph.query","arguments":{"limit":"2"},"_meta":{"progressToken":"graph-1"}}}
```

JSON 응답을 읽거나 SSE에서 진행 알림을 확인한다. 1은 접수, 2는 실행 승인이다.
진행 중인 조회를 중단하려면 같은 헤더를 사용해 별도 POST에 **요청 ID**를 보낸다.

```json
{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"scan-1"}}
```

이 세션에서는 연결을 닫아도 작업이 계속된다. 알림에 대한 HTTP 202로는 중단 결과를 확인할 수 없다.
작업 ID와 권한이 있다면 `operations.get`으로 결과를 확인한다. 요청 ID만으로 영수증을 복구할 수 없다.
소스·대상별 권한을 사용하는 경우에는 허용된 필터와 핸들로 `timeline.query`를 호출한다.
[적용 범위](MCP_SERVER_DESIGN.ko.md#세션-조회-진행-알림)

디버거 리스너에서는 같은 방식으로 `timeline.status`와 `timeline.query`도 요청할 수 있다.
쓰기를 허용하면 세 도구 모두 진행 알림을 사용할 수 없다. 작업 ID를 받으면 보관한다.
디버거 영수증은 보관 한도를 넘겨 밀려나거나 서버를 다시 시작하면 사라진다.
이미 실행을 승인한 조회는 응답 기한이 지난 뒤에도 완료될 수 있다.

공유 관찰 리스너에서 TI 통계를 보려면 `ti.subscribe`의 `action`을 `status`로 지정하거나 생략한다.
위와 같은 헤더에 새 요청 ID와 진행 토큰을 사용한다. 조회를 취소해도 구독 상태는 바뀌지 않는다.
잠금 획득을 다시 시도하기 전에 취소를 확인한다. 이미 시작한 Windows 조회는 반환 후에
취소를 확인한다. 마지막 확인이 끝났다면 성공으로 기록될 수 있다.

#### stdio로 세션 조회 진행 확인하기

현재 `main`에서 소스·대상별 HTTPS 브리지나 OAuth 실행 도구를 기본 `2025-06-18`
방식으로 초기화한다. 소스의 증거 읽기 권한이 있으면 표준 입력에 다음 한 줄을 보낸다.
특정 대상을 조회할 때는 `arguments`에 유효한 `target_session` 핸들을 추가한다.

```json
{"jsonrpc":"2.0","id":"scan-2","method":"tools/call","params":{"name":"timeline.query","arguments":{"limit":"2"},"_meta":{"progressToken":"timeline-2"}}}
```

표준 출력에서 `timeline-2`가 담긴 `notifications/progress`를 확인한다.
빠른 조회는 `scan-2`에 대한 결과만 올 수 있다. 조회가 끝나기 전에 중단하려면
같은 표준 입력에 다음 한 줄을 보낸다.

```json
{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"scan-2"}}
```

브리지는 해당 요청의 응답 전송을 멈춘다. 취소 알림에 대한 응답은 없다.
표준 입력을 닫으면 남은 조회의 응답을 기다린다. 취소하거나 응답을 잃은 뒤에
결과를 확인하려면 조회 전에 [작업 ID를 예약](#결과시간-초과감사)하고 저장해 두었다가 `operations.get`으로
확인한다. 예약과 확인에는 작업 기록 읽기 권한이 필요하다. 조회는 자동 재전송하지 않는다.

### 동기 조회 진행 확인하기

`2026-07-28` 요청에 고유한 `progressToken`을 넣고 Tasks 선언은 생략한다.
직접 HTTP로 연결하면 인증한 POST에 `Mcp-Method: tools/call`, `Mcp-Name: timeline.query`,
`Accept: application/json, text/event-stream`을 넣는다. stdio에서 취소 알림을 보내려면
표준 입력을 열어 둔다.

```json
{"jsonrpc":"2.0","id":"query-1","method":"tools/call","params":{"name":"timeline.query","arguments":{"limit":"1"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"progressToken":"timeline-1"}}}
```

`notifications/progress` 중 `params.progressToken`이 `timeline-1`인 알림을 찾는다.
`params.progress`가 1이면 접수, 2이면 실행 승인을 뜻한다. 빠른 조회는 중간 단계를
건너뛸 수 있다. 알림이 없어도 ID가 `query-1`인 응답을 읽고 `isError`와 영수증에서
엔진이 실제로 끝났는지 확인한다.

취소하려면 HTTP 응답을 닫는다. stdio에서는 **요청 ID**를 보낸다.

```json
{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"query-1"}}
```

연결 종료가 감지되기 전에 실행이 승인될 수 있다. 복구가 필요하면 호출 전에 작업 ID를 예약해
`arguments.operation_id`에 넣는다. 응답이 끊기면 `operations.get`으로 확인한다.
승인된 조회는 다음 확인 지점에서 멈추거나 연결 종료를 감지하기 전에 완료될 수 있다.
[영수증 확인 방법](MCP_SERVER_DESIGN.ko.md#실행-승인-후-조회-중단)

### 작업 상태 알림 받기

작업을 만든 `2026-07-28` 클라이언트와 같은 자격을 쓴다. 아래 `TASK_ID`를 실제 작업 ID로
바꾼다. HTTP POST에서는 `Mcp-Method: subscriptions/listen`과
`Accept: application/json, text/event-stream`을 보내고 `Mcp-Name`과 세션 헤더는 생략한다.
stdio에서는 표준 입력을 열어 둔다.

```json
{"jsonrpc":"2.0","id":"watch-1","method":"subscriptions/listen","params":{"notifications":{"taskIds":["TASK_ID"]},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"extensions":{"io.modelcontextprotocol/tasks":{}}}}}}
```

`notifications/subscriptions/acknowledged`에서 승인된 작업 목록을 먼저 확인한다.
`notifications/tasks`의 `params._meta["io.modelcontextprotocol/subscriptionId"]`가
`watch-1`인 알림을 찾는다. 같은 작업을 여러 번 구독할 수 있다. 작업이 끝나면
`params.result.isError`와 내부 영수증을 확인한다. 구독이 정상 종료되면
`id`가 `watch-1`인 최종 응답이 온다.

먼저 알림 수신을 끝내려면 HTTP 응답을 닫거나 **stdio에서만** 아래 알림을 보낸다.
여기에는 구독 요청 ID를 넣는다.

```json
{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"watch-1"}}
```

원래 조회는 계속 실행될 수 있다. `tasks/get`으로 상태를 확인한다.
[구독 한도와 복구](MCP_SERVER_DESIGN.ko.md#작업-상태-구독)

## 쓰기 권한

현재 `main`에서 보관 중인 타임라인과 상태만 로컬 클라이언트에 제공하려면
`mcp on --observe`를 입력한다. 루프백 주소가 자동 선택된다.
`mcp status`의 `scope=observe` 또는 `kn://capabilities`에서 범위를 확인한다.
최근 10건을 읽으려면 `timeline.query`에 `{"limit":"10","order":"newest"}`를 전달한다.
권한을 바꾸려면 현재 리스너를 종료하고 새로 시작한다. `kn://capabilities`의
`observe_budget`에서 남은 요청 수, 이벤트 수와 결과 바이트를 확인한다.
[조회 세션의 누적 한도](MCP_SERVER_DESIGN.ko.md#조회-세션의-누적-한도)

재시작 뒤에도 작업을 조회하려면 기존 로컬 상위 폴더에서
`mcp on --observe --journal "case operations"`로 시작한다. 처음에는 새
디렉터리를 지정하고 반환된 작업 ID를 보관한다. 같은 Windows 계정과 MCP
비밀번호로 같은 디렉터리를 다시 열면 된다. [작업 기록 복구](MCP_SERVER_DESIGN.ko.md#작업-기록-복구)

클라이언트별로 출처를 제한하려면 각 클라이언트의 PowerShell에서 난수 32바이트로
bearer를 만들고 환경 변수 `KNLIVEDBG_TOKEN`에 보관한다. 운영자에게 전달하는 값은
64자리 소문자 16진수 bearer의 **ASCII 문자열**로 계산한 SHA-256 지문이다.
PowerShell 예제는 지문만 출력한다. 같은 클라이언트를 재시작하려면 비밀 저장소에서
기존 bearer를 복원한다. [자격 증명 생성 예제](MCP_SETUP.md#give-each-client-one-retained-source)

운영자는 예를 들어 `mcp on --observe --principal <첫째-지문> ti --principal <둘째-지문> snapshot`을
입력한다. 최대 16개 지문에 각각 하나의 `TimelineEvent.Source`를 지정할 수 있다.
출처는 영문자 또는 숫자로 시작하는 1~64자이며 영문자, 숫자, 점, 밑줄, 하이픈을 허용한다.
대소문자를 구분하므로 현재 저장된 출처 표기를 사용한다. 각 클라이언트가 루프백으로
접속해 `kn://capabilities`에서 `evidence_source`와 남은 예산을 확인한다.
`timeline.query`에서 출처를 생략하면 허가된 출처를 조회한다. 저널을 함께 쓸 때는
별도의 운영자 암호를 입력한다. 복구 후에도 기존 bearer와 출처가 일치해야 자신의
영수증을 읽을 수 있다. [출처별 조회 권한](MCP_SERVER_DESIGN.ko.md#출처별-조회-권한)

기본 MCP 모드는 쓰기 도구를 노출하지 않고 엔진 진입 시 커널 write gate도 끈다.
`mcp on --allow-write`는 typed 쓰기 도구와 gate를 활성화한다.
`ti.subscribe start/stop`도 이 모드가 필요하다. 외부 콜백 포인터 변경은 여전히
지원하지 않으며, 콜백 제어는 소유한 협력형 fixture의 CREATE 본체에만 적용된다.

개별 쓰기 확인창과 `mcp write-confirm` 명령은 없다. 지원되는 쓰기는 dispatcher의
사전 읽기·백업·검증·감사를 사용하지만 전체 transaction이나 복구를 보장하지 않는다.
현재 main은 `off` 뒤 **write-off**를 요청하고 REPL로 복귀한다. 전환 실패 시
상태 미확인으로 보고한다. 실험 변경에는 명시적으로 `write on`을 실행한다.

### 증거 또는 작업 기록 허용하기

`--principal`이나 `--principal-target`으로 등록한 지문에 `--principal-access`를 지정한다.
아래 예시에서 첫 클라이언트는 보관된 TI 행을 조회한다. 두 번째 클라이언트는 운영자가 같은 암호로
다시 연 저널에서 본인의 과거 작업 영수증을 ID로 읽을 수 있다.

```text
mcp on --observe --journal "case operations" --principal <reader-fingerprint> ti --principal <reviewer-fingerprint> ti --principal-access <reader-fingerprint> evidence --principal-access <reviewer-fingerprint> operations
```

클라이언트는 `kn://capabilities`의 `observe_access`에서 권한을 확인한다. 기본값 `both`는 두 도구를 허용한다.
작업 전용 클라이언트에도 원래 출처가 필요하고, 대상이 지정된 경우 같은 프로세스 수명과 새 대상 핸들이 필요하다.
운영자는 로컬 요청 감사 기록에서 작업 ID를 확인할 수 있다. [권한 모델](MCP_SERVER_DESIGN.ko.md#증거와-작업-기록의-조회-권한)

### 한 프로세스의 기록만 허용하기

디버거에서 `!timeline targets ti <pid>`를 입력하면 보관된 TI 이벤트 헤더에서 검증한
프로세스 수명을 한 번에 최대 64개까지 볼 수 있다. `more`가 참이면 마지막 항목의
값으로 `after <boot-id> <create-filetime>`을 덧붙여 다음 페이지를 읽는다. 원하는 항목의 `boot_id`, `pid`,
10진수 `create_filetime`을 사용한다.

```text
mcp on --observe --principal-target <fingerprint> ti <boot-id> <pid> <create-filetime> --target-ttl 300
```

세션 방식으로 연결한 클라이언트는 `initialize` 후 `kn://capabilities`에서 `target_session`을 읽는다.
`timeline.query`와 `operations.get`을 호출할 때마다 이 값을 문자열 인자로 전달하고
HTTP 헤더에는 `Mcp-Session-Id`를 보낸다. 유효 기간은 기본 300초로,
`--target-ttl`에서 1~3600초를 지정할 수 있다. 만료되면 리소스에 표시되는 값이
`null`로 바뀐다. 다시 초기화해도 남은 예산은 유지된다. 조회 결과가 비어 있으면
현재 저장된 행 중 일치하는 행이 없다는 뜻이다. [대상별 권한](MCP_SERVER_DESIGN.ko.md#프로세스-수명별-조회-권한)

## 목록을 페이지별로 읽기

현재 `main`의 리스너에서 `2025-06-18` 세션을 초기화한 뒤 같은 세션 ID와
인증 헤더로 다음 요청을 보낸다.

```json
{"jsonrpc":"2.0","id":84,"method":"tools/list","params":{"_meta":{"knlivedbg/paginate":true}}}
```

`result.nextCursor`가 있으면 새 요청 ID를 사용하고 같은 메서드의 `params.cursor`에
그 문자열을 그대로 넣는다. `nextCursor` 필드가 사라질 때까지 반복한다.
`2026-07-28`에서는 매 요청에 필수 버전과 기능 정보를 넣고 폼과 Tasks 설정을 유지한다.
커서 오류 `-32602`를 받으면 모아 둔 페이지를 버리고 목록을 처음부터 다시 읽는다.
이 옵션은 [목록 조회](MCP_SERVER_DESIGN.ko.md#목록-페이지-처리)에 적용한다.
`timeline.query`의 다음 행을 읽거나 새 작업 ID를 예약하지 않는다.

## 결과·시간 초과·감사

`tools/list`, `resources/list`, `prompts/list`로 활성 목록을 확인한다.
인자 이름·형식·필수 값은 [도구 목록](MCP_TOOL_REFERENCE.md)을 참고한다.
일부 결과는 JSON, 일부는 텍스트다. 빈 결과를 해석하기 전에 오류와 coverage를 확인한다.

현재 `main`의 쓰기 잠금 목록에서는 [디버거 도구의 출력 스키마](MCP_SERVER_DESIGN.ko.md#디버거-도구의-출력-스키마)를
사용한다. `structuredContent.schema`가 `kn.mcp_text.v1`이면 빈 문자열도
`content[0].text`에서 읽는다. `isError`를 확인하고 `unknown_outcome`이면
재시도에 앞서 영수증을 조회한다.

[쓰기 결과](MCP_SERVER_DESIGN.ko.md#쓰기-결과의-출력-스키마)의 `effect_unverified`는
엔진은 반환했지만 변경 여부를 확인하지 못했다는 뜻이다. 실패한 요청도 일부 영향을
남겼을 수 있으므로 자동으로 재시도하지 않는다.

관찰 세션에서는 내 권한에 해당하는 [관찰 도구의 출력 스키마](MCP_SERVER_DESIGN.ko.md#관찰-도구의-출력-스키마)로
`structuredContent`를 검증하고 `isError`를 별도로 확인한다. 이전에 오류 메시지만 제공하던
응답은 `content[0].text`에 기존 문구를 유지하고 두 번째 텍스트에 구조화된 상태를 담는다.
`result_unavailable`은 결과를 전달할 수 없다는 뜻이고 `unknown_outcome`은 최종 결과가
미확정이라는 뜻이다. 두 경우 모두 자동 재시도하지 않는다.

엔진은 최대 8개의 대기 작업과 30초 응답 대기를 사용한다. 실행 전 큐에서 취소된
작업은 뒤늦게 실행되지 않는다. 이미 dispatch된 작업의 시간 초과는 실행 중단이나
rollback이 아니다. 결과가 불명확한 쓰기를 다시 보내기 전에 현재 상태를 확인한다.
실행 중단은 보관된 타임라인을 읽는 Tasks 작업과 진행 알림을 요청한 일부 동기 조회에서 지원한다.
공유 관찰 세션의 TI 상태 조회와 쓰기를 잠근 디버거 세션의 보관 자료 조회 세 가지도 포함된다.

현재 `main`에서 첫 응답이 유실될 경우에 대비하려면 `kn://capabilities`에
`timeline_query_reservation`이 있는지 확인한다. 있으면 `kn://operations/next`를 한 번 읽고
`contents[0].text`의 JSON에서 `operation_id`를 꺼내 비공개로 보관한다.
`timeline.query` 인자에 이 ID와 필요한 대상 핸들을 함께 넣는다.
연결이 끊기거나 `reservation_unavailable`이 반환되면 재전송을 피하고
`operations.get`으로 해당 ID를 조회한다. [예약의 유효 범위](MCP_SERVER_DESIGN.ko.md#조회-전에-작업-id-예약하기)

영수증이 포함된 응답에서는 `_meta["knlivedbg/operation"].operation_id`를 보관하고 그 문자열로
`operations.get`을 호출하면 원래 요청을 반복하지 않고 엔진의 후속 상태를 조회한다.
도구 응답은 같은 메타데이터를 추가 텍스트로도 제공한다. 엔진이 실행 중이어도
조회할 수 있지만 직렬 리스너의 현재 응답 대기가 먼저 끝나야 한다.
기본 메모리 기록은 최대 256개이며 종료된 오래된 기록부터 교체하고 서버 재시작 때 지운다.
조회 저널을 지정하면 최근 승인 256건을 재시작 후에도 조회할 수 있다.
`not_retained`는 성공/실패 판정이 아니다. 결과 본문, 부작용 검증, 롤백 또는
반복 변경의 멱등성을 제공하지 않는다. 자세한 내용은
[작업 상태 계약](MCP_SERVER_DESIGN.ko.md#실행-경계)을 참고한다.

자동 요청 감사는 `ai audit`과 별개로
`<exe-dir>\.kn-live-dbg\mcp-audit-<port>.jsonl`에 저장한다.
기존 모드는 판정·결과·길이가 제한된 인자를 기록한다. 조회 세션은 판정과
작업 메타데이터를 남기고 인자 값과 프로토콜 세션 ID는 기록에서 제외한다.

## 확인과 문제 해결

1. 현재 URL·비밀번호·네트워크 경로를 확인한다. HTTP 401은 인증 오류이며
   새 서버 세션에서는 새 비밀번호가 필요하다.
2. 초기화 후 `Mcp-Session-Id`를 후속 요청에 유지한다.
3. 조회 세션은 `kn://capabilities`와 `timeline.status`로 확인한다.
   기존 모드는 `kn://session/info`, `kn://session/symbols`, `process.find` 등으로 확인한다.
   드라이버·심벌 공백을 정상적인 빈 검사로 처리하지 않는다.
4. 쓰기 차단·인자 검증·큐·불확실한 결과와 감사 로그를 구분한다.
   읽기 실패 때문에 자동으로 쓰기 권한을 켜지 않는다.
5. `--self-test mcp-tools`는 드라이버 없이 실행한다. 별도 `mcp-http` 검사는
   HTTP.sys 등록 권한이 필요하다. [시험 체크리스트](MANUAL_TEST_CHECKLIST.md)를 참고한다.
