# MCP setup

[한국어](MCP_SETUP.ko.md) · [Tool catalog](MCP_TOOL_REFERENCE.md) · [Design](MCP_SERVER_DESIGN.md)

KnLiveDbg hosts MCP inside the elevated controller on the analysis target.
The shared-password listener uses HTTP `/mcp` and defaults to all interfaces on
port **51766**. Use `--loopback` for a local connection. On current main,
clients that read retained evidence can use HTTPS and individual bearers.
[Scoped HTTPS setup](#connect-a-retained-evidence-client-over-https)
The session protocol is **2025-06-18** and the server version is **0.1.0**.
These are independent of the application release version.

For a session on current main, send `initialize` with `params.protocolVersion` set to
`2025-06-18`. Check the returned version and keep the `Mcp-Session-Id`
from that response. Send both the session ID and
`MCP-Protocol-Version: 2025-06-18` on subsequent requests. In its default mode,
the HTTPS bridge forwards the client's handshake and manages the headers.
If the client cannot use the returned version,
stop before calling any tools.
[Negotiation and compatibility](MCP_SERVER_DESIGN.md#session-protocol-negotiation)
For per-request metadata use [direct HTTP](#direct-per-request-http) or
[2026 stdio](#use-the-2026-stdio-adapter).

## Start and stop

Keep the complete release bundle on the target, with a loadable matching driver
and runtime DLLs. See [build/start prerequisites](BUILD_AND_RELEASE.md).
Run the console elevated and enter:

```text
mcp on --loopback
```

For a separate lab client, `mcp on` binds all adapters; select a reachable target
IP from the startup output. The grammar is:

```text
mcp on [port] [--observe [--tls [--oauth <issuer> <rsa-n> | --oauth-jwks <issuer> <url>] [--oauth-introspect <url>]] [--principal <fingerprint> <source> | --principal-target <fingerprint> ti <boot-id> <pid> <create-filetime>]... [--principal-access <fingerprint> <evidence|operations|both>]... [--target-ttl <seconds>] [--journal <directory>] | --allow-write] [--loopback] [--bind <addr>]
mcp status
mcp off
```

`--bind=<addr>` is also accepted. Ports are decimal 1–65535. Duplicate/conflicting
options and missing values are rejected before the password prompt. MCP and
`remote on` cannot listen simultaneously.

When a shared-password listener starts, type the temporary password twice.
During the MCP engine loop the local prompt accepts **`off`** and **`status`**.
The full REPL resumes after `off`. Active shared-mode endpoint files can contain
session credentials and have access restricted to the current user.

## Connect a client

Use the URL and header printed by the current session:

```text
URL: http://<target-ip>:51766/mcp
Authorization: Bearer <session-password>
```

Prefer a client's native HTTP transport. KnLiveDbg generates client snippets
under `%LOCALAPPDATA%\kn-live-dbg\clients\` for supported clients. Use those from
a separate shell while the engine loop runs. `mcp client-setup` prints saved
setup outside that loop; its supported selectors are shown by help.

For same-machine stdio-only clients, `tools/mcp-bridge.ps1` is a compatibility
bridge. The generated `mcp-load-env.ps1` helper reads the active endpoint and
sets `KNLIVEDBG_TOKEN`. Renew the endpoint/password after restarting the server.
Client configuration formats can change; the live URL, bearer header and MCP
handshake are the server contract. Old client-specific configuration examples
are not maintained as a second copy of each client's documentation.

The shared-password listener uses cleartext HTTP, including credentials and returned memory.
Use an isolated lab path and scope any required inbound firewall rule to the
intended client. Loopback is sufficient for a same-machine client. For retained evidence
across hosts, configure the scoped HTTPS listener below.

## Give each client one retained source

In the PowerShell process that will launch each client, generate its bearer and
print the SHA-256 fingerprint for the operator. Keep that process open. To reuse
the same grant after restarting the client, restore its bearer from the client's
secret store into `KNLIVEDBG_TOKEN`.

```powershell
$clientBytes = New-Object byte[] 32
$clientRng = [Security.Cryptography.RandomNumberGenerator]::Create()
$clientHash = [Security.Cryptography.SHA256]::Create()
try {
    $clientRng.GetBytes($clientBytes)
    $env:KNLIVEDBG_TOKEN = [BitConverter]::ToString($clientBytes).Replace('-', '').ToLowerInvariant()
    $clientAscii = [Text.Encoding]::ASCII.GetBytes($env:KNLIVEDBG_TOKEN)
    [BitConverter]::ToString($clientHash.ComputeHash($clientAscii)).Replace('-', '').ToLowerInvariant()
} finally {
    $clientHash.Dispose()
    $clientRng.Dispose()
}
```

The operator enters the printed fingerprints at the debugger prompt. For
example, `mcp on --observe --principal <first-fingerprint> ti --principal <second-fingerprint> snapshot`
grants each bearer the corresponding case-sensitive `TimelineEvent.Source`.
Up to 16 distinct fingerprints can each receive one source. Labels start with
an ASCII letter or digit and accept letters, digits, dots, underscores and
hyphens up to 64 characters. Use labels from the retained timeline on this controller.

Connect on loopback with the client's bearer. For an evidence reader, read `evidence_source` and
`observe_budget` from `kn://capabilities`, then call `timeline.query`.
Omitting `source` selects the granted label. The local endpoint descriptor
contains connection details and empty credential fields. The bridge and native
client setup read the bearer from the client process environment.

For recovery, add `--journal <directory>` and enter a separate operator unlock
password. Reopen that directory in source-scoped mode with the same Windows
account and unlock password. A client needs its original bearer and source
grant to read its receipts. [Source-scoped observation](MCP_SERVER_DESIGN.md#source-scoped-observation)

### Connect a retained-evidence client over HTTPS

Provision an HTTP.sys SSL certificate binding for the exact local IPv4 address and port.
The certificate must cover that IP in its Subject Alternative Name. The client must trust
the issuing CA. Check the binding with `netsh http show sslcert ipport=<ipv4>:<port>`
and enable `disablelegacytls` on that binding. KnLiveDbg reads this configuration
at startup. Certificate installation, URL permissions and inbound firewall access
remain under the operator's control. [Windows HTTP service configuration](https://learn.microsoft.com/en-us/windows-server/networking/technologies/netsh/netsh-http)

On the controller, select the address and the principal's existing evidence grant.
This example uses a documentation address.

```text
mcp on 51766 --observe --tls --bind 192.0.2.10 --principal <fingerprint> ti --principal-access <fingerprint> evidence
```

On the client, set `KNLIVEDBG_TOKEN` to its assigned bearer. Launch the packaged
stdio bridge with an explicit HTTPS URL. The bridge uses Python 3.8+ with SSL support.
For a private CA, point `KNLIVEDBG_TLS_CA` at its PEM certificate. Otherwise the
bridge uses the platform trust roots.

```powershell
& .\tools\mcp-bridge.ps1 -TlsEndpoint 'https://192.0.2.10:51766/mcp'
```

The bridge verifies the certificate and IP before sending the bearer. It refuses redirects.
In the example, `evidence` permits `timeline.query`. Its result omits the operation
ID and that client cannot call `operations.get`. The source grant, target handle
and query budget also apply over HTTPS.

For a client that needs both the evidence and its receipt, select `both` and open
a dedicated journal on the first run. This example uses a certificate bound to
the loopback address.

```text
mcp on 51766 --observe --tls --bind 127.0.0.1 --principal <fingerprint> ti --principal-access <fingerprint> both --journal "case operations"
```

Keep the operation ID returned by `timeline.query`. To recover it after a
restart, reopen the HTTPS journal under the same Windows account with the
same unlock password and source grant. The client uses its original bearer
and calls `operations.get` with the saved ID. For receipt lookup alone the
operator can assign `operations` to that same principal. A second principal
granted the same source can read only its own receipts.
[Permission details](MCP_SERVER_DESIGN.md#evidence-and-operation-permissions)

### Set up an OAuth client for retained reads

On current main, an operator can select OAuth on the [scoped HTTPS listener](#connect-a-retained-evidence-client-over-https).
Use a direct HTTP client and an external issuer that supports the
[access token profile](MCP_SERVER_DESIGN.md#oauth-protected-resource).
Provision both `/mcp/` and `/.well-known/oauth-protected-resource/mcp/`
on the same HTTP.sys address and port. Use the exact resource URL with
its port and trailing slash when requesting a token.

1. Obtain the HTTPS issuer, the public RSA signing key and the approved
   `client_id` and `sub` from trusted issuer records. Check that the JWK
   exponent is `AQAB`. The listener needs only the public modulus `n`.
2. Calculate the grant fingerprint with the [helper](../tools/mcp-oauth-principal.py).
   Pass the approved identifiers on stdin. These examples use synthetic
   values and a documentation address. Use your actual configuration for both commands.

```powershell
'{"client_id":"retained-client","sub":"reviewer"}' | python -I -B tools/mcp-oauth-principal.py https://issuer.example/retained https://192.0.2.10:51766/mcp/
```

3. Start the listener with the returned fingerprint and the unpadded
   base64url public modulus. This example permits only TI evidence.

```text
mcp on 51766 --observe --tls --bind 192.0.2.10 --oauth https://issuer.example/retained <rsa-n> --principal <fingerprint> ti --principal-access <fingerprint> evidence
```

4. Have the client request `mcp:evidence` and send the access token in
   the Authorization header using the Bearer scheme on each POST.
   The 401 challenge points to the public discovery document. The
   [per-request protocol](#direct-per-request-http) and the session protocol
   both authenticate every request. The packaged bridge and `KNLIVEDBG_TOKEN`
   remain for static bearers. Keep private keys and access tokens out of
   commands and endpoint files.

#### Check token status with the issuer

On current main, add `--oauth-introspect` to either OAuth listener mode
when you need to detect revocation before JWT expiry. Each locally authorized
request sends the access token to the configured issuer. Confirm the exact
HTTPS status URL, Windows certificate trust and [required response fields](MCP_SERVER_DESIGN.md#oauth-token-introspection)
with the issuer first. A status service that returns only `active` cannot
authorize this profile.

```text
mcp on 51766 --observe --tls --bind 192.0.2.10 --oauth https://issuer.example/retained <rsa-n> --oauth-introspect https://issuer.example/retained/status --principal <fingerprint> ti --principal-access <fingerprint> evidence
```

At the hidden console prompt, enter a dedicated issuer credential for
introspection without the `Bearer ` prefix. Use a different secret for the
journal. Keep both out of command arguments, environment files and client
settings. Restart the listener to replace the credential.

An inactive or mismatched token yields HTTP 401. For HTTP 503, check the
issuer endpoint, trust and listener credential. A stream can also close
without a final frame. Recover the original operation by ID before considering
another query. A positive check can last up to five seconds within the same
request or stream, plus any delay before the issuer reports a change.

#### Enable automatic signing key rotation

On current main, an issuer that publishes a dedicated set of public RSA
signing keys can rotate them without restarting the listener. Confirm the
issuer's HTTPS `jwks_uri` using its trusted metadata. Check the
[key format and limits](MCP_SERVER_DESIGN.md#automatic-signing-key-rotation)
and confirm that issued access tokens include the matching `kid`.
Use the same fingerprint and permissions as for a fixed key.

```text
mcp on 51766 --observe --tls --bind 192.0.2.10 --oauth-jwks https://issuer.example/retained https://issuer.example/retained/keys --principal <fingerprint> ti --principal-access <fingerprint> evidence
```

Publish both keys and verify that the listener accepts a token with the new
key before switching issuance. Keep the old key available until outstanding
tokens expire unless it needs immediate removal. Changes take effect when
the listener fetches the set. A failed refresh denies requests until a valid
set arrives. Check issuer availability, Windows certificate trust and the
published set if all clients receive HTTP 401.

### Sign in from a Windows stdio client

On current main, use the [OAuth launcher](../tools/mcp-oauth-client.py)
on the machine running the MCP client. Python 3.8+ with SSL support,
a desktop browser and a pre-registered public native client are required.
Register `http://127.0.0.1:<port>/oauth/callback` with support for a
variable loopback port. The issuer must advertise authorization code,
S256 PKCE and the token endpoint authentication method `none`. Its browser
and token endpoints must use the same HTTPS origin as the issuer.

Configure your MCP host to run the following command from the directory
containing `tools`. Replace the example address, issuer and client ID with
the values used for the grant above. Keep the port and final slash.

```powershell
python -I -B tools/mcp-oauth-client.py --endpoint https://192.0.2.10:51766/mcp/ --issuer https://issuer.example/retained --client-id retained-client --access evidence --stdio-protocol 2026-07-28
```

1. Allow time for sign-in before the first stdio reply. Complete consent
   in the default browser within three minutes. The pin and CA settings
   belong to the operator. An MCP request cannot select a different issuer.
2. For private CAs use `--ca-file` for the resource and `--issuer-ca-file`
   for discovery and token exchange. The browser uses its own trust settings.
   `KNLIVEDBG_TLS_CA` applies only to the resource.
3. The default stdio protocol is `2025-06-18`. Choose `evidence` (default),
   `operations` or `both` for `--access`. To reserve a query ID, request
   `both` and have the operator enable a journal and both permissions.
4. By default, restart the launcher and sign in again on expiry. For
   [on-demand renewal](MCP_SERVER_DESIGN.md#oauth-token-rotation), add `--refresh`
   to the command above. Register the public client for `refresh_token` grants
   with an issuer that rotates them on every exchange. The issuer must
   advertise this grant and supply a refresh token and `expires_in`.
   Otherwise sign in again when access ends.
5. On HTTP 401 or failed renewal, restart and sign in again. For HTTP 403,
   check the requested scopes and the operator's grant.
6. If a subscription ends, check `tasks/get` with the saved task ID once
   access is available. If the task has expired or a query response is missing, use
   `operations.get` with the saved ID. A cancelled subscription alone says
   nothing about whether a query finished.
7. To [request token revocation on exit](MCP_SERVER_DESIGN.md#oauth-revocation-on-exit),
   add `--revoke-on-exit`. Use full option names. This works with or without
   `--refresh`. The issuer must advertise a separate HTTPS `revocation_endpoint`
   with `none` in `revocation_endpoint_auth_methods_supported`. It uses the
   issuer CA. Close stdin and allow the launcher to exit.

An otherwise normal exit with code 3 means revocation is unconfirmed. Check
the grant with the issuer. Do the same after a forced stop. Even a successful
response can leave a signed token usable until expiry if the listener
does not [check status with the issuer](#check-token-status-with-the-issuer).
Check whether the issuer also withdraws other access under the same grant
before enabling this option.

See [expiry during a request](MCP_SERVER_DESIGN.md#oauth-expiry-during-a-request)
for the notification or error to expect on each type of request.

The launcher keeps tokens in memory only. It renews on the next protected
request after local expiry and never replays a query or resumes a subscription.
It never obtains a token from `KNLIVEDBG_TOKEN` or an endpoint descriptor. The
[authorization flow](MCP_SERVER_DESIGN.md#interactive-oauth-client)
describes discovery and the limits of the local tests.

### Direct per-request HTTP

On current main a scoped client can send a single JSON request per POST
to the configured `/mcp/` endpoint. Use HTTPS for remote clients. Send the
assigned bearer in the Authorization header on each POST. The example
omits that secret. Use a non-browser client without an Origin header.
Skip `initialize` and omit `Mcp-Session-Id`.

```http
Content-Type: application/json
Accept: application/json, text/event-stream
MCP-Protocol-Version: 2026-07-28
Mcp-Method: resources/read
Mcp-Name: kn://capabilities

{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"kn://capabilities","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}
```

Set `Mcp-Method` to the exact method. Use `Mcp-Name` for resource reads
(URI), tool calls (name) and task controls (task ID). Keep the revision and
client capabilities in every request. For a target grant, pass the returned
`target_session` to both tools. Read the manifest again after expiry.
For a lost response, look up the reserved operation ID before considering
another query. [HTTP errors and shared state](MCP_SERVER_DESIGN.md#per-request-http)

### Use the 2026 stdio adapter

For clients using per-request metadata, keep the bearer and CA settings
above. On current main, select the revision when starting the bridge.
Supply the address from your scoped HTTPS listener.

```powershell
& .\tools\mcp-bridge.ps1 -StdioProtocol 2026-07-28 -TlsEndpoint 'https://192.0.2.10:51766/mcp'
```

The Python entry point accepts `--stdio-protocol 2026-07-28`. Skip
`initialize` on stdio. Include both metadata fields below on **every**
request. This optional discovery request fits on one line.

```json
{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}
```

Call `tools/list` and `resources/list` for the current grant. If scoped to a
target, read `kn://capabilities` and pass `target_session` as a tool argument.
The bridge uses per-request HTTPS for Tasks and for a query with a progress
token. Otherwise it opens a session for upstream calls. Starting another with the
same bearer can invalidate the handle and an unused reservation. Check
`isError` and the operation receipt even when the RPC returns `complete`.
[Session and retry behavior](MCP_SERVER_DESIGN.md#per-request-stdio-adapter)

### Choose the event limit in a form

On current main, use `2026-07-28` stdio or per-request HTTP. These messages
use a source-scoped evidence grant without a reservation. For HTTP, include
authentication and version headers plus `Mcp-Method: tools/call` and
`Mcp-Name: timeline.query` on both requests. For a target grant, include the
current `target_session` in both argument objects. If you reserved an operation,
include the same `operation_id` in both.

```json
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"timeline.query","arguments":{"limit":"ask"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"elicitation":{"form":{}}}}}}
```

When `resultType` is `input_required`, present the form in `inputRequests.window`.
If the user chooses seven events, submit the following request with a new RPC ID.

```json
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"timeline.query","arguments":{"limit":"ask"},"inputResponses":{"window":{"action":"accept","content":{"limit":7}}},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"elicitation":{"form":{}}}}}}
```

To decline or dismiss the form, send only `{"action":"decline"}` or
`{"action":"cancel"}` as the `window` value. If the reply to a submission is
lost, check a saved operation ID with `operations.get`. Never automatically
resubmit an unreserved query. It could run twice.
[Form and admission behavior](MCP_SERVER_DESIGN.md#choosing-a-timeline-limit)

### Poll a timeline query

On current main, use the scoped `2026-07-28` endpoint with a private
operation journal and both read permissions (OAuth client `--access both`).
Declare Tasks on each request, including discovery and any reservation.
The stdio bridge then uses per-request HTTPS without opening a session.
This example requests one event from a source grant. For a target grant,
add `target_session` to `arguments`. Add a reserved `operation_id` there
to support recovery if the first reply is lost.

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"timeline.query","arguments":{"limit":"1"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"extensions":{"io.modelcontextprotocol/tasks":{}}}}}}
```

For `resultType: "complete"`, inspect the tool result directly. For
`"task"`, save the returned `taskId`. Substitute it for `TASK_ID` below.
On direct HTTP use `Mcp-Method` matching each method and set `Mcp-Name`
to `timeline.query` for creation and to the actual ID for task controls.

```json
{"jsonrpc":"2.0","id":2,"method":"tasks/get","params":{"taskId":"TASK_ID","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"extensions":{"io.modelcontextprotocol/tasks":{}}}}}}
```

While `working`, wait `pollIntervalMs` before polling again. To request
cancellation, send the following instead of the next poll.

```json
{"jsonrpc":"2.0","id":3,"method":"tasks/cancel","params":{"taskId":"TASK_ID","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"extensions":{"io.modelcontextprotocol/tasks":{}}}}}}
```

Read the status again with a new RPC ID. While the task is `working`, the
engine can still finish. For `cancelled`, use `operations.get` to distinguish
`cancelled_before_execution` from `cancelled_after_dispatch`. A stopped scan
has no result body. For `completed`, inspect `result.result.isError`
and the nested receipt. After expiry or restart use `operations.get` with
the saved ID. [Task lifetime and recovery](MCP_SERVER_DESIGN.md#timeline-query-tasks)

### Follow a session scan

Initialize a `2025-06-18` session on a shared observe listener or a
debugger listener with writes locked. Send this POST directly over HTTP using the current
authorization and `Mcp-Session-Id`, `MCP-Protocol-Version: 2025-06-18`,
`Content-Type: application/json` and `Accept: application/json, text/event-stream`.

```json
{"jsonrpc":"2.0","id":"scan-1","method":"tools/call","params":{"name":"graph.query","arguments":{"limit":"2"},"_meta":{"progressToken":"graph-1"}}}
```

Read the JSON reply or follow the SSE response. Stage 1 means admitted and
2 means dispatch authorized. To stop an active stream, send a second POST
using the same headers and the **request ID**.

```json
{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"scan-1"}}
```

Closing this response alone does not request cancellation. A 202 for the
notification does not confirm the outcome. Check `operations.get` if you
have the operation ID and permission. The request ID cannot recover a lost
receipt. For scoped sources or targets, use `timeline.query` with the
approved filters and handle. [Supported scans](MCP_SERVER_DESIGN.md#session-scan-progress)

On the debugger listener the same steps work for `timeline.status` and
`timeline.query`. Enabling writes disables all three progress streams.
Keep the operation ID if available. Debugger receipts expire on eviction
or restart. A dispatched read can finish after a timeout.

For TI counters on the shared observe listener, use `ti.subscribe` with `action`
set to `status` or omit `action`. Use the same headers and a fresh request ID
and progress token. Cancelling this read leaves the subscription running if
it was active. The reader checks for cancellation between lock attempts.
An in-flight Windows query can still finish before the reader sees the
stop. A cancellation after the last check can leave a successful receipt.

#### Follow a session query over stdio

On current main, initialize the scoped HTTPS bridge or OAuth launcher in
its default `2025-06-18` mode. With evidence access to a source, send this
line on stdin. For a target, include its current `target_session` handle.

```json
{"jsonrpc":"2.0","id":"scan-2","method":"tools/call","params":{"name":"timeline.query","arguments":{"limit":"2"},"_meta":{"progressToken":"timeline-2"}}}
```

Read stdout for `notifications/progress` carrying `timeline-2`. A fast
query may return only the result for `scan-2`. To stop a pending query,
send this line on the same pipe while the request is active.

```json
{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"scan-2"}}
```

The bridge stops forwarding the reply. It sends no cancellation result.
Closing stdin lets pending replies drain. To check the outcome after a
stop or lost reply, [reserve an operation ID](#results-timeout-and-audit) before
the query and keep it for `operations.get`. Both steps require access to
operation records. The bridge never replays the query.

### Follow a synchronous query

To follow a single `2026-07-28` request, give it a unique `progressToken` and
omit Tasks. For direct HTTP use `Mcp-Method: tools/call`, `Mcp-Name: timeline.query`
and `Accept: application/json, text/event-stream` with the usual authenticated POST.
For stdio keep the input pipe open to send a cancellation.

```json
{"jsonrpc":"2.0","id":"query-1","method":"tools/call","params":{"name":"timeline.query","arguments":{"limit":"1"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"progressToken":"timeline-1"}}}
```

Watch for `notifications/progress` with `params.progressToken` equal to
`timeline-1`. A value of 1 means admitted and 2 means dispatch authorized.
A fast query may skip either step. Read the reply with ID `query-1` even if
there were no notifications. Check `isError` and the receipt before deciding
whether the engine finished.

Close the HTTP response to cancel. On stdio send the **request ID**.

```json
{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"query-1"}}
```

Cancellation can race with dispatch. For recovery, reserve an operation ID
before the call and include it in `arguments.operation_id`. Use `operations.get`
if the stream breaks. A dispatched query can stop at the next check or finish
before the server detects the disconnect. [How to read the receipt](MCP_SERVER_DESIGN.md#stopping-a-dispatched-query)

### Watch task status

Use the same `2026-07-28` client and credentials that created the task.
Replace `TASK_ID` with its returned ID. For direct HTTP, POST with
`Mcp-Method: subscriptions/listen` and `Accept: application/json, text/event-stream`.
Omit `Mcp-Name` and the session header. On stdio, keep stdin open.

```json
{"jsonrpc":"2.0","id":"watch-1","method":"subscriptions/listen","params":{"notifications":{"taskIds":["TASK_ID"]},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"extensions":{"io.modelcontextprotocol/tasks":{}}}}}}
```

Check `notifications/subscriptions/acknowledged` for the agreed IDs before
handling `notifications/tasks`. Match `params._meta["io.modelcontextprotocol/subscriptionId"]`
to `watch-1`. Several subscriptions can report the same task. On completion,
inspect `params.result.isError` and the enclosed receipt. A final response
with `id: "watch-1"` closes the subscription.

To stop listening earlier, close the HTTP response or send this **stdio only**
notification. The request ID here identifies the subscription.

```json
{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"watch-1"}}
```

The original task can still finish. Use `tasks/get` to check it.
[Limits and recovery](MCP_SERVER_DESIGN.md#task-status-subscriptions)

### Choose evidence or operation access

Configure each client's fingerprint with `--principal` or `--principal-target`.
Add `--principal-access` for a client that should read only evidence or only
operation receipts. For example, this configuration lets one client query
retained TI rows. A returning second client can recover its own receipts by
ID from a journal the operator reopens with the same unlock password.

```text
mcp on --observe --journal "case operations" --principal <reader-fingerprint> ti --principal <reviewer-fingerprint> ti --principal-access <reader-fingerprint> evidence --principal-access <reviewer-fingerprint> operations
```

Clients read `observe_access` in `kn://capabilities`. The default `both`
permits both tools. A client with `operations` needs its original source and,
where applicable, the same process-lifetime grant and a fresh target handle.
The operator can find admitted IDs in the local request audit. [Permission details](MCP_SERVER_DESIGN.md#evidence-and-operation-permissions)

### Grant access to one process lifetime

At the debugger prompt, run `!timeline targets ti <pid>`. It lists up to 64
retained TI header-process lifetimes for that PID. When `more` is true,
append `after <boot-id> <create-filetime>` with the last entry's values to
read the next page. Use an entry's `boot_id`,
`pid` and decimal `create_filetime` in the listener command.

```text
mcp on --observe --principal-target <fingerprint> ti <boot-id> <pid> <create-filetime> --target-ttl 300
```

The session client calls `initialize` and reads `target_session` from
`kn://capabilities`. Send the value as a string argument to each
`timeline.query` and `operations.get` call, together with the usual
`Mcp-Session-Id` HTTP header. The handle expires after 300 seconds by default.
`--target-ttl` accepts 1 through 3600 seconds. After expiry the capability
value is `null`. Initialize again to get fresh handles and keep the same
remaining budget. An empty timeline result means the store currently holds
no matching rows. [Process-lifetime observation](MCP_SERVER_DESIGN.md#process-lifetime-observation)

## Write policy

On current main, enter `mcp on --observe` to share retained timeline queries
and status with a local client. The server selects loopback and checks the
scope before admitting work. Confirm `scope=observe` in `mcp status` or read
`kn://capabilities`. A client can call `timeline.query` with
`{"limit":"10","order":"newest"}`. Changing scope requires stopping the listener.
Read `observe_budget` in `kn://capabilities` for the remaining calls, records
and payload bytes. Reinitializing a client keeps the same budget.
[Observe listener budget](MCP_SERVER_DESIGN.md#observe-listener-budget)

To keep operation receipts across restarts, enter
`mcp on --observe --journal "case operations"` under an existing local parent.
Use a new directory the first time. Keep the returned operation ID, then reopen
the same directory with the same Windows account and listener password to query
it after a restart. [Private operation recovery](MCP_SERVER_DESIGN.md#private-operation-recovery)

Default MCP mode omits write tools and disarms the kernel write gate on engine
entry. `mcp on --allow-write` exposes the typed write tools and enables the gate.
`ti.subscribe start/stop` also requires that mode. It does not make unsupported
external callback mutation available; callback controls only manage the owned
cooperative fixture's supported CREATE bodies.

There is no per-write confirmation dialog or `mcp write-confirm` command.
Recognized writes use the dispatcher's preflight/backup/verification path and
audit; this is not a transaction or universal rollback guarantee. After `off`,
current main requests **write-off** before returning to the REPL. A failed
transition is reported as unconfirmed. Use `write on` explicitly for lab changes.

## Read a catalog in pages

After initializing a `2025-06-18` session, send this request to a current
main listener with the same session ID and authentication headers.

```json
{"jsonrpc":"2.0","id":84,"method":"tools/list","params":{"_meta":{"knlivedbg/paginate":true}}}
```

If `result.nextCursor` is present, use a new request ID and copy that
string into `params.cursor` for the same method. Keep following cursors
until the field is absent. For `2026-07-28`, include the required version
and capability metadata on every request and keep the same form and Tasks
settings. On `-32602` for an invalid cursor, discard the partial catalog
and start a fresh list. The option applies to
[catalogs](MCP_SERVER_DESIGN.md#catalog-pagination). It does not advance
`timeline.query` or reserve a new operation ID.

## Results, timeout and audit

Fetch `tools/list`, `resources/list` and `prompts/list` rather than assuming a
catalog from an older release. Argument names/types and required fields are in
the [tool reference](MCP_TOOL_REFERENCE.md). Some tools return JSON and others
text. Inspect error and coverage fields before interpreting an empty result.

On current main, use the [debugger output schema](MCP_SERVER_DESIGN.md#debugger-output-schemas)
for the tools in the write-locked catalog. If `structuredContent.schema`
is `kn.mcp_text.v1`, read `content[0].text` even when it is empty.
Check `isError`. An `unknown_outcome` calls for a receipt lookup before retrying.

For [write results](MCP_SERVER_DESIGN.md#write-result-schemas), treat
`effect_unverified` as an engine return without proof of the change.
Even a failed call may have had a partial effect. Do not retry automatically.

In an observe session, read the [observe output schema](MCP_SERVER_DESIGN.md#observe-tool-output-schemas)
for your grant and validate `structuredContent`. Check `isError` separately.
If the original response contained only an error message, it stays in
`content[0].text` and the structured status follows in a second text block.
`result_unavailable` means no result was delivered. `unknown_outcome`
means the final outcome is uncertain. Neither authorizes an automatic retry.

The engine admits at most eight pending jobs and waits up to 30 seconds for a
response. A queued timeout can cancel before execution. A timeout after dispatch
means the operation may continue and its outcome is unknown to the client.
Inspect state before retrying a mutation. Cooperative interruption covers
retained timeline tasks and eligible reads with a progress stream, including
TI status in shared observe sessions and the three retained reads in debugger
sessions with writes locked.

To recover a missing first reply on current main, check `kn://capabilities`
for `timeline_query_reservation`. If present, read `kn://operations/next` once.
Save the `operation_id` from the JSON in `contents[0].text` privately before
sending it as an argument to `timeline.query`. Keep any required target
handle. On disconnect or `reservation_unavailable`, look up that ID with
`operations.get` and avoid sending the query again.
[Reservation lifetime and permissions](MCP_SERVER_DESIGN.md#reserve-an-operation-id-before-querying)

For calls that return an operation receipt, retain
`_meta["knlivedbg/operation"].operation_id` (also supplied
as an additional tool text item). Call `operations.get` with that string to
query the engine's eventual state without repeating the original request.
Lookup works while the engine is busy, subject to the serial listener finishing
its current response wait. Only the newest retained metadata is available:
256 records, finished records evicted first in memory. The default ledger
clears on restart. An explicitly opened observe journal retains the last 256 admissions.
`not_retained` does not imply success or failure. This API retains no result
payload and does not prove target effects, provide rollback or make repeated
mutations idempotent. See the [operation contract](MCP_SERVER_DESIGN.md#execution-boundary).

When upgrading, keep the same Windows account, private directory, unlock
password and journal mode. Stop the previous writer before reopening the
directory. Use the same owner and scope with operation access for scoped
lookups. A recovered `dispatch_authorized` receipt without an engine return
leaves the outcome unknown. Check independent evidence before deciding what
to do next. [Recovery after an upgrade](MCP_SERVER_DESIGN.md#upgrade-a-private-journal)

The automatic request audit is independent of `ai audit` and is written under
`<exe-dir>\.kn-live-dbg\mcp-audit-<port>.jsonl`. It records decisions, results and
bounded argument text in legacy sessions. Observe audit entries contain
decision and operation metadata and omit argument values and protocol session IDs.

## Verify and troubleshoot

1. Confirm the correct current URL/password and network path. HTTP 401 indicates
   authentication failure; a new start needs a new session.
2. Initialize the protocol and retain `Mcp-Session-Id` for subsequent requests.
3. In observe scope, read `kn://capabilities` and call `timeline.status`.
   In legacy scope, read `kn://session/info` and `kn://session/symbols`, then call a simple read
   such as `process.find`. Missing driver/symbol coverage is not a healthy empty scan.
4. Check `writes-disabled`, argument-validation errors, queue/outcome messages
   and the audit separately. Do not fix a read failure by automatically enabling writes.
5. Run `--self-test mcp-tools` without a driver. The separate `--self-test mcp-http`
   requires HTTP.sys registration rights; see the [test checklist](MANUAL_TEST_CHECKLIST.md).
