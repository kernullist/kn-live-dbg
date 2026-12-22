# MCP implementation

[한국어](MCP_SERVER_DESIGN.ko.md) · [Setup](MCP_SETUP.md) · [Catalog](MCP_TOOL_REFERENCE.md)

This describes the current in-process implementation, not the original phased
proposal. `user/McpServer.cpp` owns HTTP.sys, authentication, JSON-RPC framing,
catalogs and a job queue. `RunMcpEngineLoop` / `DispatchMcpRequest` in
`user/main.cpp` own kernel/symbol execution and result construction.

## Execution boundary

```text
HTTP request -> bounded body / auth / session / JSON validation
             -> typed catalog validation -> FIFO -> main engine
             -> result promise -> HTTP response
```

The listener does not call DeviceClient or DbgHelp directly. The engine serializes
work and owns stream capture. While active, the console is control-only (`off`,
`status`). MCP and remote have distinct queues and cannot listen together; there
is no shared priority EngineQueue.

The queue admits at most eight pending jobs. A 30-second response wait can end
before execution, removing the queued job, or after dispatch, reporting unknown
outcome. Running calls are not rolled back. Stop cancels queued work and joins
the listener through the control/engine lifecycle. Only an active
[session scan](#session-scan-progress) accepts an HTTP cancellation notification.

Each admitted engine job receives a random 128-bit `operation_id`, independent
of the JSON-RPC request ID. The private `kn.mcp_operation.v1` metadata travels
in tool result `_meta["knlivedbg/operation"]` and an additional text content
item; the original `structuredContent` and first text item are preserved.
Live resource responses carry the same `_meta`; resource errors put the metadata
in `error.data`. The request audit also records the response-time snapshot.
`operations.get {"operation_id":"<returned ID>"}` reads the ledger on the
listener, without waiting for the engine or submitting another job.

States are `queued`, `running`, `cancelled_before_execution`, `cancelled_after_dispatch`,
`succeeded`, `failed` and `unknown_outcome`. Timeout after dispatch keeps the record active
until the engine returns. An unhandled engine exception ends the operation
with `unknown_outcome`. `operation_finished` includes pre-dispatch cancellation;
`engine_finished` requires an actual dispatch. `succeeded`/`failed` describe
the engine's returned error flag, not independently verified target effects.
Timestamps are decimal-string collector boot ticks, not wall time or target time.

The ledger retains at most 256 metadata records, evicts the oldest finished
record first, and rejects admission if every slot is active. It does not retain
result payloads. By default, restart clears the ledger. Reinitializing a client
on the running server preserves it. Shared-password listeners share receipt access.
Source-scoped listeners check receipt ownership. `not_retained` establishes no outcome.
The JSON-RPC request ID cannot recover a lost operation ID. A journaled
timeline reader can [reserve one before sending](#reserve-an-operation-id-before-querying).
There is no automatic retry, idempotent resubmission or rollback.
[Timeline tasks](#timeline-query-tasks) support queued cancellation and
[cooperative stops during a scan](#stopping-a-dispatched-query).
The separate remote protocol has no operation lookup adapter yet.

### Private operation recovery

An operator can start `mcp on --observe --journal <directory>` on loopback.
Choose a new directory under an existing local parent on first use. The
controller creates and pins a private root with the operator's Windows ACL
and takes its exclusive writer lease. For recovery, reopen that directory
with the same Windows account and MCP password. A busy, missing, damaged
or inaccessible journal in an existing root prevents listener startup.
The option applies only to observe mode.

Keep the reserved ID or the ID returned by the original call. After restart,
use a fresh session or a new authenticated per-request call. For a target
grant, obtain a new handle first. `operations.get` returns the last recorded state with
`journal.recovered=true`. It spends no engine allowance. The journal
retains the latest 256 admissions in admission order across listener and
controller restarts. A new listener starts with its full query budget.

| Last recorded phase | Recovered outcome |
| --- | --- |
| `admitted` | The request never obtained dispatch authorization. It recovers as `cancelled_before_execution` with zero scan and payload charges. The time of interruption stays unknown. |
| `dispatch_authorized` | The handler could have run. Its return, effects and final charges remain unknown. |
| `cancelled` or `engine_returned` | The receipt preserves the recorded cancellation, return or exception, together with the settled charges. |

The controller flushes and replaces its encrypted metadata file before
dispatch authorization and before reporting a recorded return. If a required
write fails, the listener reports `journal_unavailable` and stops admitting
work. Reopen the store to read the last committed phase. Recovery performs
a lookup and never replays the original operation.

The shared-password receipt includes an opaque ID for the journal's principal, a
random generation for the controller process that owned the retained view,
the approved observe scope and a keyed SHA-256 hash of the request kind,
catalog name and UTF-8 argument object. The fields `admitted_utc`,
`dispatched_utc` and `engine_returned_utc` use Windows FILETIME units.
`effect_verified_utc` stays null. The ordinary request audit records the
operation ID and state. The request fingerprint and principal and controller
identifiers stay out of that log. The private journal contains recovery metadata only.
The controller protects it with user-scoped DPAPI and binds decryption to
the MCP password and the private directory identity. [Windows Data Protection API](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)

All clients using the shared observe password share its journal principal.
Keep the Windows account, private directory and password available for
recovery. Without a reservation, losing the first reply can leave the caller
without a lookup ID. An operator who controls the store can
remove it or restore an older valid copy. An interrupted file write can leave
an encrypted temporary file, which recovery ignores. Journal writes run
synchronously, so disk latency can delay dispatch and response publication.

### Reserve an operation ID before querying

On current main, a client that needs to recover from a lost first reply can
use this sequence when `kn://capabilities` advertises `timeline_query_reservation`.
It requires an observe journal and access to both evidence and operations.

1. Read `kn://operations/next` once with `resources/read`. Decode the JSON
   in `contents[0].text` and keep its `operation_id` private. The server
   supplies 32 lowercase hexadecimal digits. The reply says `admitted=false`.
   Reserving an ID creates no receipt, journal entry or evidence charge.
2. Pass it as the optional string `operation_id` in the next `timeline.query`
   arguments. Include the current `target_session` for a process grant.
   Omitting the ID requests a separate operation with a server-assigned ID.
3. If the reply is lost, use `operations.get` with the saved ID and the same
   authority. After restart refresh any target handle and initialize only
   if using the session protocol.
   A lookup can wait behind the original request. A miss (`not_retained`)
   cannot tell you whether the query ran. Never replay it automatically.

Each principal has one unused ID. Another read replaces it. Initializing
that principal or restarting the listener discards its unused ID. Clients
sharing a password share this slot and should coordinate reads. An expired
target session cannot reserve or admit a query. The server consumes the
ID at the start of admission, including when journaling then fails.
An invalid argument fails validation. A well-formed ID that is no longer
available to the caller returns `reservation_unavailable` with
`automatic_retry=false` when the other admission checks allow the call.
Neither error starts a replacement query. An admitted operation follows the
ordinary receipt ownership, retention and charge rules above.

## Transport and permissions

### Session protocol negotiation

Current main supports **2025-06-18** on the shared and scoped listeners.
This section covers the session protocol. Scoped principals can also use
[per-request HTTP](#per-request-http) directly.
The MCP revision is independent of the executable version. The listener
checks framing after authentication and before it opens a session,
replaces a reservation, reads a receipt or admits an engine job.

| Client input | Listener behavior |
| --- | --- |
| `initialize` with a request ID and a valid `params.protocolVersion` date | Replies with the supported revision and a fresh `Mcp-Session-Id`. If the proposed revision differs, the client must decide whether to continue with the returned version. |
| Empty or omitted initialization parameters | Keeps the earlier short handshake and returns the same explicit revision. |
| Missing version in nonempty parameters, malformed date or non-string offer | Returns JSON-RPC `-32602` without replacing the session. |
| Missing or null initialization ID, conflicting header and offer, unsupported or repeated version header | Returns HTTP 400 without a session header. |
| `server/discover`, `Mcp-Method`, `Mcp-Name` or per-request metadata on a shared-password listener or with a session ID | Returns HTTP 400 before applying session-based semantics. |

Use a calendar date from 1601 through 9999 in `YYYY-MM-DD` format.
Send exactly one
`MCP-Protocol-Version: 2025-06-18` header on subsequent requests, including
notifications. The listener can identify its single negotiated version
from the session if a legacy client omits the header. Only successful
initialization returns a session header. Follow the
[initialization exchange][mcp-handshake] and [HTTP version rules][mcp-wire].

The listener reserves the `io.modelcontextprotocol/` keys `protocolVersion`,
`clientInfo` and `clientCapabilities` inside `params._meta` for per-request
calls. Repeated session headers are rejected, including a combined list.
Observe sessions and debugger sessions with writes locked can
[request progress](#session-scan-progress) for selected reads.

By default the HTTPS stdio bridge supplies the supported offer for an empty handshake.
It forwards an explicit valid offer, then requires the supported revision
and a valid session ID from the endpoint. A failed exchange leaves no
usable session in the bridge. It rejects duplicate JSON keys and sends the
negotiated version and session together on each subsequent POST.

[mcp-handshake]: https://modelcontextprotocol.io/specification/2025-06-18/basic/lifecycle
[mcp-wire]: https://modelcontextprotocol.io/specification/2025-06-18/basic/transports
[mcp-modern]: https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http

### Per-request HTTP

Current main accepts [2026-07-28 HTTP][mcp-modern] POST requests on the
existing scoped observation listener. It authenticates the bearer on each
call. Access stays limited to the principal's retained timeline, receipts
and discovery resources. The shared-password listener still requires the
session protocol. The direct client skips `initialize` and sends no
`Mcp-Session-Id`. The server sends no session header. Task subscriptions and
[query progress](#query-progress) use SSE. Other calls return one JSON reply.
Use [these client headers](MCP_SETUP.md#direct-per-request-http).

| Authenticated request | Result |
| --- | --- |
| `server/discover` | Lists both revisions, tools, resources and eligible extensions. Optional before other calls. |
| Missing, repeated or mismatched routing headers | HTTP 400 with `-32020`. Field names are case insensitive. Method and name values are case sensitive. Encoded names must match the UTF-8 body value after Base64 decoding. |
| Missing or malformed required metadata | HTTP 400 with `-32602`. Client identity and capabilities confer no authority. |
| Matching offer of an unknown revision | HTTP 400 with `-32022`, the requested revision and both supported versions. |
| Unsupported RPC method | HTTP 404 with `-32601`. An unsupported notification has no JSON reply. |
| Session ID mixed with per-request routing | HTTP 400. The server leaves any existing session in place. |

The server validates routing before reading a receipt, granting a handle,
reserving an ID or admitting work. The two protocols share the principal's
budget, target handle, single reservation and operation ledger. A direct
read of `kn://capabilities` creates a handle for a target grant if missing
or expired. Repeated reads keep the original deadline. Replacing an expired
handle discards its unused reservation. A session `initialize` still rotates
the handle and clears the principal's reservation. Coordinate use of a
shared credential across clients.

The final tool reply preserves `isError` and any permitted operation metadata alongside
`resultType: "complete"`. An `unknown_outcome` can still settle later.
An [event limit form](#choosing-a-timeline-limit) may precede admission.
The listener supports [timeline tasks](#timeline-query-tasks) and [status subscriptions](#task-status-subscriptions).
[Native loopback verification](VALIDATION.md#mcp-per-request-http-on-2026-12-21)

### Per-request stdio adapter

On current main, select [2026-07-28 stdio][mcp-stdio] explicitly for one
scoped HTTPS endpoint. The bridge can keep two subscriptions open while serving other calls.
Every request supplies the revision and a client capabilities object in
[`params._meta`][mcp-meta]. Invalid metadata returns `-32602`. For a
different revision, `-32022` lists the supported and requested versions.
The adapter handles `ping` and the empty template list locally.
Optional [discovery][mcp-discover] describes the adapter locally unless the
request declares Tasks. Use `tools/list` and `resources/list` for the current grant.

A request declaring Tasks uses per-request HTTPS, including for discovery.
The bridge sends only its own client info, the revision and the Tasks declaration.
It checks response types, task IDs and nested receipts. It never falls back to
a session after an unsuccessful POST. Keep the declaration on related calls.

A synchronous timeline query with a progress token also uses per-request HTTPS.
For other calls without Tasks the bridge opens a **2025-06-18** session. It
checks the negotiated revision, the session ID and the HTTP 202 response
to `notifications/initialized`. It uses its own upstream IDs and drops
caller metadata. Restarting this bridge or initializing another client
with the same bearer can replace the target handle and any unused reservation.
Pass the current `target_session` and any reserved `operation_id` explicitly
in tool arguments. The listener enforces grants and budgets.

The bridge checks the returned catalog, resource or tool envelope before
adding `resultType: "complete"` and server identity. A completed RPC can
still contain `isError: true` and an `unknown_outcome` receipt. Check the
saved ID with `operations.get` when authorized. The bridge never retries
the query. It handles the event limit form locally. A cancellation notification
for an active subscription closes only its upstream stream.
[Setup](MCP_SETUP.md#use-the-2026-stdio-adapter) and
[loopback tests](VALIDATION.md#mcp-stdio-adapter-on-2026-12-21)

[mcp-stdio]: https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio
[mcp-meta]: https://modelcontextprotocol.io/specification/2026-07-28/basic
[mcp-discover]: https://modelcontextprotocol.io/specification/2026-07-28/server/discover

### Choosing a timeline limit

The `2026-07-28` HTTP and stdio bindings support a
[multi round-trip request](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr)
for `timeline.query`. Declare [form elicitation](https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation)
on each request. With `elicitation.form: {}` or the compatible `elicitation: {}`,
`tools/list` and the catalog in `kn://capabilities` include `ask` as a limit option.
An omitted limit still selects 50 events. Explicit decimal strings from `"1"`
through `"64"` retain their meaning.

| Input | Effect |
| --- | --- |
| `limit: "ask"` without a `window` answer | Return `input_required` with one form. The question contains no filter, target or credential. |
| `accept` with a single integer `content.limit` from 1 through 64 | Replace only the limit. Apply the same authorization, handle, reservation and budget checks as for a numeric query. |
| `decline` or `cancel` without content | Return a completed tool error with `input_declined` or `input_cancelled`. Neither action cancels an earlier operation. |
| Malformed answer, missing form support, unexpected `requestState` or an answer to a numeric query | Reject with `-32602`. Session clients must omit both MRTR fields. |

Each submission stands alone. The server issues no `requestState` and retains
no pending form. An answer alone cannot grant access. The stdio adapter can
ask locally before the first HTTPS POST. It sends only the resolved arguments
to the listener and checks the rewritten manifest for an echoed bearer token.
The prompt and stop actions leave the reservation, budget and journal intact.
For protection against duplicate submissions, reserve an ID before asking and
keep it across both requests. An unreserved submission can run as a new query
each time. [Wire example](MCP_SETUP.md#choose-the-event-limit-in-a-form)
and [loopback checks](VALIDATION.md#mcp-timeline-forms-on-2026-12-21)

### Timeline query tasks

The [Tasks extension](https://tasks.extensions.modelcontextprotocol.io/specification/2026-07-28/tasks)
lets an authorized reader collect a retained `timeline.query` later. The scoped
listener advertises it through `server/discover` when the private journal is
enabled and the caller can read both evidence and operations. For OAuth the
registered grant and the current token must allow both. Only requests declaring
`io.modelcontextprotocol/tasks` in `clientCapabilities.extensions` can create or
control tasks. The server chooses the response type. A tool error before
admission can still be a synchronous result.

1. Resolve any limit form first. After recording admission and charging the
   query once, the listener publishes a `working` task. Its `taskId` is the
   operation ID. Reserve the ID before the call if a lost reply must be recoverable.
2. Use `tasks/get` with that ID. Wait at least the suggested 1,000 ms between
   polls. A `completed` task contains the original tool result, including
   `isError` and its operation receipt. Inspect both before drawing a conclusion.
3. `tasks/cancel` acknowledges the request. If the job is still queued, the
   controller records `cancelled_before_execution` and removes the job. After
   dispatch authorization, the controller signals this query. Poll for the outcome.
   `tasks/update` acknowledges an input map but has no outstanding form to
   change. Neither request starts another query.

Task bodies are readable only on this listener for up to five minutes from creation,
bounded by the original target lease. The admission and result size limits
also bound retained work. Another principal, a rotated target handle, expiry
or a new listener makes the ID unavailable to task controls (`-32602`).
Missing Tasks capability returns `-32021`. After a disconnect or restart, use
`operations.get` with the saved ID and a current handle where required.
The private journal retains the receipt without the evidence body. An
`unknown_outcome` is not permission to retry.
[Client examples](MCP_SETUP.md#poll-a-timeline-query) ·
[Validation](VALIDATION.md#mcp-timeline-tasks-on-2026-12-21)

### Session scan progress

On current main, a direct `2025-06-18` session POST can request
[progress](https://modelcontextprotocol.io/specification/2025-06-18/basic/utilities/progress).
Send the negotiated version and session ID, accept both JSON and SSE, and
include `params._meta.progressToken`. Without this combination the session
keeps its single JSON reply. The existing catalog still controls access.

| Session | Eligible tools |
| --- | --- |
| Debugger with writes locked | `timeline.status`, `timeline.query` and `graph.query` |
| Shared observe | `timeline.status`, `timeline.query`, `graph.query` and `ti.subscribe` with `action` omitted or set to `status` |
| Observe by source or target with evidence access | `timeline.query` only, with the usual target handle when required |

The original POST can carry stages 1 and 2 [as below](#query-progress), then
the session result with its original ID. Fast reads may skip notifications.
The final result retains the session envelope and any authorized receipt.
Session and per-request calls share the two streams per principal and eight
per listener. Use distinct request IDs and progress tokens. Each accepts a
string up to 256 UTF-16 code units or an integer up to 256 digits. The
listener compares decoded strings and keeps numbers distinct from strings.
An active duplicate within the same session returns `-32602` before admission.

For [cancellation](https://modelcontextprotocol.io/specification/2025-06-18/basic/utilities/cancellation)
send `notifications/cancelled` on another POST with the original session,
effective grant and request ID. A 202 acknowledges the notification. It
reveals nothing about a matching operation. A queued job leaves the queue.
A dispatched job can stop at a checkpoint, including during graph
construction. The listener suppresses the cancelled reply. A late stop can
still leave a successful receipt. A failed journal write leaves the last
published phase authoritative.

The debugger reads retained events through the same single-step plan as
the JSON call. Enabling writes disables progress for the entire debugger
session. The engine checks for cancellation while scanning, building the
graph and printing rows. A synchronous call such as JSON encoding can run
until the next check. Partial results stay off the wire. Text already
printed locally remains visible. A streamed `timeline.query` takes
`totalStored` under the same lock as the events it returns.

Debugger sessions keep their usual limits and bounded in-memory receipts.
They have no observe charges, journal or ID reservations. Text errors and
timeouts keep the `kn.mcp_text.v1` descriptor. After a dispatched timeout,
look up the same operation ID again to resolve `unknown_outcome`. The
debugger audit records the session at admission and up to 512 UTF-16 code
units of arguments, even if another client initializes a new session.
[Debugger checks](VALIDATION.md#mcp-debugger-session-scans-on-2026-12-22)

For `ti.subscribe` the engine checks for cancellation before and after each
snapshot attempt and after encoding the result. With progress enabled it
tries the state, trace and ring locks in that order. If a lock is busy it
discards the sample, releases all locks and checks for cancellation. It
waits 5 ms before retrying. Scheduling can extend that interval.

Only a complete sample can refresh the Windows session loss counters.
The state lock pins the subscription generation during that call. A native
query already in progress must return before the engine can see a stop.
Ordinary JSON reads still wait for the locks.
The subscription stays unchanged. The read costs one admission and zero
requested or examined events.
An observed stop costs zero payload bytes. A completed read still incurs its
payload charge if a late stop suppresses delivery.
[TI status checks](VALIDATION.md#mcp-ti-status-progress-on-2026-12-22) ·
[Lock contention](VALIDATION.md#mcp-ti-lock-contention-on-2026-12-22)

Following the [session transport rules][mcp-wire], losing the SSE connection
alone leaves the job pending. The client can still request cancellation
before the 30-second wait ends. Reinitializing a session withholds further
frames for the previous session. The new session cannot cancel the old RPC.
Ordinary timeouts and target expiry still apply. Only eligible observe
sessions can reserve an ID for `timeline.query` to recover a lost first reply.
[Client example](MCP_SETUP.md#follow-a-session-scan) ·
[Checks](VALIDATION.md#mcp-session-scans-on-2026-12-22)

#### Session queries over HTTPS stdio

On current main the default stdio bridge and OAuth launcher use the
negotiated `2025-06-18` session for `timeline.query`. A `progressToken`
opts into a stream. The bridge accepts up to two outstanding streams,
assigns a fresh upstream ID and token to each, and restores their local
values on stdout. It forwards the tool name and arguments. Other client
metadata stays local. A repeated active ID returns `-32600` with a null ID,
a repeated progress token returns `-32602` and a third stream or an attempt
to reinitialize during a stream returns `-32000`.

An explicit stop suppresses further output for the local ID. If the POST
has started, the bridge waits for SSE headers before sending cancellation
so the second connection cannot overtake the first. It uses the original
session and access token without forwarding the reason or renewing access.
Cancellation is best effort. After a terminal reply or stream failure, the
bridge ignores further stops for that request. A missing or invalid reply
returns `-32603`. Use a saved operation ID to check the outcome.
[Example](MCP_SETUP.md#follow-a-session-query-over-stdio) ·
[Checks](VALIDATION.md#mcp-session-bridge-on-2026-12-22)

### Query progress

For a synchronous `timeline.query`, put a [progress token](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/progress)
in `params._meta.progressToken` and accept SSE. The scoped `2026-07-28` listener
reports progress on the original POST. A Tasks declaration takes precedence.
Tasks and status subscriptions never carry these notifications. A form prompt
or a denial before admission still returns one JSON response.

Use a distinct string of up to 256 UTF-16 code units or an integer of up to
256 digits per active query. Each principal can run two progress streams
within a listener limit of eight, separately from subscriptions. A duplicate
token returns `-32602`. A full set returns HTTP 429. Neither spends a reservation.
The stdio bridge uses a fresh upstream token and restores the caller's token
only for matching, strictly increasing stages.

| `params.progress` | What the server observed |
| --- | --- |
| 1 | Admission and the associated budget charge |
| 2 | Dispatch authorized in the operation ledger |

These values describe stages. Neither proves that the engine returned. A fast
call can skip a stage or send only the final response. The bridge verifies the
response ID and any nested receipt. It never retries a broken stream.
The server checks the target lease, credential deadline and journal health
before submitting each frame. Closing the HTTP response or cancelling the
request by ID over stdio ends the wait once the server observes disconnection.
Detection can lag behind dispatch. A queued query is cancelled. After dispatch,
the controller asks the engine to stop. The outcome can remain unknown until
the engine returns. Check the saved ID
with `operations.get` when authorized.
[Example](MCP_SETUP.md#follow-a-synchronous-query) ·
[Validation](VALIDATION.md#mcp-query-progress-on-2026-12-21)

### Stopping a dispatched query

For `2026-07-28`, `tasks/cancel` from the owner or a detected disconnect on a
synchronous progress stream signals only that retained `timeline.query`.
The engine checks before opening the scan, before charging each visit and
while building the result. A task stays `working` until the engine returns
and the journal accepts the outcome. Polling and subscriptions then agree.

| What happened | What the client can verify |
| --- | --- |
| The engine observed the signal | A `cancelled` task has no result. The receipt says `cancelled_after_dispatch` with `engine_finished` true and phase `engine_returned`. Admission and actual visits remain charged. The payload charge is zero. |
| The signal arrived after the last check | The original engine outcome stands. A completed task still carries the tool result. |
| Only dispatch was saved before exit or a failed final write | Recovery reports `unknown_outcome`. Final visit and payload counts remain unknown. |

The response deadline alone allows a late return. Closing a subscription
only stops its notifications. These per-request rules apply to observe
queries. Debugger reads use the session rules above.
[Local checks](VALIDATION.md#mcp-query-interruption-on-2026-12-21)

### Task status subscriptions

[Subscriptions](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/subscriptions)
let clients watch one to eight distinct timeline tasks on the scoped
`2026-07-28` listener. The client declares Tasks, supplies both read permissions
and sends a single `subscriptions/listen` request. The request ID identifies
the stream. The task IDs identify the work. A filter containing any unknown,
expired or inaccessible task is rejected as a whole with `-32602`. The server
ignores other notification categories and acknowledges only `taskIds`.

The HTTP response uses `text/event-stream` and `Cache-Control: no-store`.
The first event acknowledges the filter. Each task then has a current snapshot
and, if still working, a terminal update. A `notifications/tasks` message
contains the same task state and nested result as polling. Each message carries
the original subscription ID in its metadata. Idle comment lines have no
application meaning. After the last terminal update the listener sends a
correlated completion response and ends the stream.

The listener allows eight streams, at most two per principal. A full set
returns HTTP 429. Each stream owns one worker and at most one pending write.
A three-second write timeout cancels and drains the pending I/O. The listener
joins the workers before releasing the request queue. Each data submission
checks the original target lease, task lifetime, journal health and, for OAuth,
the authorization expiry. If access lapses, the stream can end abruptly.

[Cancel the subscription](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/cancellation)
by closing its HTTP response or referencing its request ID on stdio.
This leaves the task running. Use `tasks/cancel` separately to request
cancellation of the work. Neither polling nor subscribing charges another
query. The bridge never reconnects or replays the query. If a stream drops,
check `tasks/get` or recover the operation receipt with the saved task ID.
[Wire example](MCP_SETUP.md#watch-task-status) ·
[Local verification](VALIDATION.md#mcp-task-subscriptions-on-2026-12-21)

### Observe sessions on current main

An operator can enter `mcp on --observe` in a running controller. The default
observe transport registers loopback prefixes. Before handling credentials or reading a body,
the listener verifies both connection addresses are loopback. The host,
origin, bearer password and initialized session checks still apply.
The scope lasts until the listener stops. `mcp status` and the endpoint descriptor
report the listener scope. `kn://capabilities` reports the caller's scope, including
`observe_target` for a grant tied to a process lifetime.

| Shared observe interface | Accepted requests |
| --- | --- |
| Tools | `operations.get`, `timeline.status`, `timeline.query`, `graph.query` and `ti.subscribe` with no action or the exact string `status` |
| Resources | `kn://capabilities`, `kn://session/info`, `kn://drivers/status`, `kn://ti/stats` and, with a journal, `kn://operations/next` |
| Prompts | Empty list |

The listener rejects out-of-scope requests before allocating an operation ID
or signalling the queue. The engine repeats the check immediately before
dispatch. Timeline and graph handlers read the retained store directly. Each
selects up to 64 matching events, with a default of 50. Finding matches
consumes the scan allowance below. Session and driver status may query the
existing device or service. The existing write-off confirmation also runs on
entry to the engine.

The request audit records the scope, decision and admitted operation metadata.
In observe sessions it omits argument values, hidden or unknown identifiers,
the protocol session ID and result bodies. Timeline responses can contain the
original event fields. All clients with the session credential share access to
those fields. An operator can restrict clients to a source projection as described below. The separate
one-shot CLI uses its own entry point and policy.

### OAuth protected resource

On current main, `--oauth <issuer> <rsa-n>` and `--oauth-jwks <issuer> <url>`
are mutually exclusive ways to select the
[MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
profile for scoped HTTPS observation. The operator pins one external HTTPS
issuer and either a public key or a [key set URL](#automatic-signing-key-rotation).
Every POST requires an access token,
including requests on an initialized session. This mode disables static
bearer and password authentication. A journal still uses a separate
local unlock password. The endpoint descriptor records `token_source`
as `oauth` and leaves its credentials empty.

A public GET on `/.well-known/oauth-protected-resource/mcp/` returns
[resource metadata](https://www.rfc-editor.org/rfc/rfc9728.html) with
the exact `https://<IPv4>:<port>/mcp/` resource, issuer, header transport
and supported scopes. Both URL registrations must succeed before opening
a journal. The listener checks TLS, local address, Host, path, query and
Origin on the metadata route too. It derives neither URL from request headers.

The [JWT access token](https://www.rfc-editor.org/rfc/rfc9068.html)
profile accepts a compact RS256 signature with `typ` of `at+jwt` or
`application/at+jwt`. The only other allowed protected header is `kid`.
Windows CNG verifies the original signing input using a 2048, 3072 or
4096 bit RSA modulus and exponent 65537. With `--oauth` the `kid` is
optional and switching keys requires a restart with the new public modulus.

- Match `iss` exactly. The only audience must equal the resource, either as a
  string or a one-element array. The port and trailing slash identify the
  registered HTTP.sys endpoint.
- Require `client_id`, `sub` and `jti` of 1–512 visible ASCII characters.
  Require integer Unix seconds for `iat`, `exp` and optional `nbf`. Check
  time at request authentication with no clock allowance. Reject `cnf`,
  duplicate keys, invalid UTF-8 and tokens longer than 8192 bytes.
- Hash the ASCII lines `kn.mcp_oauth.v1`, issuer, resource, client ID and
  subject with SHA-256. Use one LF between lines and no final LF. Register
  the lowercase hex digest using the [setup procedure](MCP_SETUP.md#set-up-an-oauth-client-for-retained-reads).
  A new token for this identity shares the same source, target lease,
  usage counters and receipt ownership. Another identity cannot inherit
  those records by requesting the same scopes.

| Request | Required token scopes within the operator grant |
| --- | --- |
| `timeline.query` without a reservation | `mcp:evidence` |
| `operations.get` | `mcp:operations` |
| `kn://operations/next` or a reserved query | Both scopes and an open journal |

The visible catalog follows the intersection of the grant and token scopes.
At least one permission must remain. An evidence-only response omits
receipts. An operations-only response omits source and usage details.
Missing or invalid tokens receive HTTP 401 and a Bearer challenge with
`resource_metadata`. HTTP 403 with `insufficient_scope` lists the scopes
needed for the requested operation. A local policy denial gives no
scope upgrade hint. OAuth responses use `Cache-Control: no-store`.

[Validation](VALIDATION.md#mcp-oauth-resource-on-2026-12-21) covers this
resource profile. The operator and issuer manage registration, token issuance,
renewal, revocation and signing keys.

#### OAuth token introspection

The listener can [check access tokens with the issuer](MCP_SETUP.md#check-token-status-with-the-issuer)
using `--oauth-introspect <url>` with either key mode. This opt-in
[RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html) profile keeps all
local JWT checks. Only a token with a valid signature, a registered identity
and at least one permitted scope reaches the issuer. An active response can
never expand the local grant. The client option `--revoke-on-exit` is independent.

Configure an HTTPS path with exactly the issuer's host and port spelling.
The listener rejects query strings, fragments, user information, encoded
paths, the JWKS endpoint, `/mcp` and `/.well-known` routes. The issuer
credential must contain at least 16 ASCII letters, digits or characters from
`-._~+/`, with optional trailing `=` padding and at most 2048 characters in
total. The listener reads it from the hidden console prompt, keeps it apart
from the journal password and releases it after the workers stop.

WinHTTP checks Windows trust, disables redirects, cookies, proxies and
automatic authentication, and sends the dedicated credential as a Bearer
header. A form POST carries `token` and `token_type_hint=access_token`.
Only HTTP 200 with uncompressed `application/json` up to 16 KiB qualifies.

| Issuer result | Listener decision |
| --- | --- |
| `active: true` | Require the signed `iss`, sole `aud`, `sub`, `client_id`, `jti`, `exp` and complete `scope` set. If supplied, `iat` must match, `nbf` must have passed and `token_type` must be Bearer. Reject `cnf`. |
| Inactive or inconsistent grant | HTTP 401 with `invalid_token`. |
| Transport failure, timeout, invalid JSON, missing or nonboolean `active` | Empty HTTP 503 without a challenge or session ID. |

Each new eligible POST starts its own lookup. A positive answer lasts less
than five seconds from the start of that lookup, including network time.
The handler checks again after reading the request and before sending a
response. Stream workers check before each send, including heartbeats and
the last frame. Network waits occur outside the queue lock. Expiry and key
retirement still apply at submission. Failure ends the current delivery.
It cannot retract data already sent or undo an admitted operation. Issuer
propagation time also affects when revocation takes effect.
[Status checks](VALIDATION.md#mcp-oauth-introspection-on-2026-12-21)

#### Automatic signing key rotation

With `--oauth-jwks`, the operator supplies the issuer's HTTPS `jwks_uri`
(RFC 8414). The authority must match the issuer exactly. The listener
never selects a URL from a JWT. It fetches the public set before opening
the journal and repeats the GET 60 seconds after each attempt. A separate
worker uses direct WinHTTP with Windows certificate validation, no
redirects, cookies or automatic authentication and a ten-second deadline.
Stopping the listener interrupts the worker's wait.

The endpoint must return HTTP 200 and `application/jwk-set+json` or
`application/json` without content encoding. The UTF-8 response can contain
up to 65,536 bytes. Its sole field `keys` holds 1 to 16 RSA verification
keys. Each requires a unique case-sensitive `kid` of 1 to 512 visible
ASCII characters, `kty=RSA`, `e=AQAB` and a supported `n`. If present,
`alg` must be `RS256`, `use` must be `sig` and `key_ops` must be
`["verify"]`. Certificate hints `x5c`, `x5t` and `x5t#S256` do not select
keys. The parser rejects any other field, including private key parameters.

All keys must pass validation before publication. An unknown or absent
JWT `kid` produces HTTP 401 without causing a fetch. An overlapping set
keeps an existing stream authorized only while its original key ID and
modulus remain present and its token is valid. Removing a key or changing
its modulus ends that authorization permanently. Reintroducing a key can
authorize new requests. Each request still maps to the same issuer,
resource, client and subject for permissions and accounting.

Initial fetch failure prevents startup. A later failed refresh clears all
keys until a successful fetch. Each set also expires after 120 seconds
without renewal. The listener checks authorization again after reading the
request body, before handing an ordinary response to HTTP.sys and before
each stream send, including the terminal frame. Bytes already submitted
can still arrive. [Rotation checks](VALIDATION.md#mcp-signing-key-rotation-on-2026-12-21)

### Interactive OAuth client

On current main, the [Windows launcher](MCP_SETUP.md#sign-in-from-a-windows-stdio-client)
authenticates the HTTPS connection before it starts processing stdio.
The operator supplies the resource, issuer and pre-registered public client
ID. The controller's endpoint descriptor cannot launch sign-in. The
static bridge continues to reject OAuth descriptors.

1. Send an empty unauthenticated POST to the resource to obtain a 401
   challenge. Follow the advertised metadata URL only at the selected
   resource's well-known path or its origin's well-known root. If the
   challenge omits the URL, try these two paths in order.
2. Verify the exact resource and issuer, header method and requested
   scopes. Follow the [MCP discovery order](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery)
   for authorization server metadata and OpenID configuration. Only a
   missing document (404) advances to the next path. The issuer must match
   exactly. This client requires explicit public-client support. When
   authentication methods are omitted, [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414.html)
   specifies a secret-based default.
3. Start an exclusive IPv4 loopback listener and open the default browser.
   Send the exact resource, requested scopes, a fresh state value and an
   S256 [PKCE](https://www.rfc-editor.org/rfc/rfc7636.html) challenge.
   The [native client callback](https://www.rfc-editor.org/rfc/rfc8252.html)
   must match the host, port, path and state. Compare a returned `iss`
   with the recorded issuer even when unadvertised. Require it if advertised.
4. Close the callback listener before exchanging the code. Include the
   same client ID, redirect URI, resource and the original verifier. Require
   a Bearer response and reject any explicit change to the requested scope
   set. The server verifies the signed token and assigns the effective grant.
   By default the launcher discards any refresh token. It writes no credential file.

The two HTTPS connections use separate trust settings. The operator
supplies canonical URLs with no query, user information or fragment.
The HTTP client follows no redirects. The browser handles user consent
and returns to the loopback address. The callback window is 180 seconds.
Both local revisions use the same credential. See [client validation](VALIDATION.md#mcp-oauth-client-on-2026-12-21).

#### OAuth expiry during a request

On current main the launcher measures `expires_in` with a monotonic clock
starting just before the token exchange. It accepts an integer from 1 through
2,147,483,647 seconds. If the field is absent, the resource enforces the
token lifetime. The client never infers a deadline from unverified claims.

Expiry or HTTP 401 invalidates the current access token and wakes blocked
reads on established HTTPS connections. HTTP 401 always ends the session.
On local expiry only an [eligible grant](#oauth-token-rotation) can keep the
session for a new request. The client checks access after encoding each
protected stdio response, immediately before starting the write. Bytes already
handed to the output pipe can still reach the caller. HTTP 403 denies one
request and leaves other authorized streams open.

| State when access ends | Local response |
| --- | --- |
| Subscription acknowledged on stdio | `notifications/cancelled` for that subscription ID |
| No acknowledgement yet, or a query with progress | JSON-RPC error `-32603` for the request |
| Pending poll or regular HTTPS call | JSON-RPC error `-32000` without the protected body |

Closing a subscription leaves the task running. A disconnected `2026-07-28`
progress request can [stop its own scan](#stopping-a-dispatched-query).
A `2025-06-18` session requires explicit cancellation. The launcher
never retries the query or asks for broader access.
[Recovery steps](MCP_SETUP.md#sign-in-from-a-windows-stdio-client) ·
[Expiry checks](VALIDATION.md#mcp-oauth-expiry-on-2026-12-21)

#### OAuth token rotation

On current main the Windows launcher accepts `--refresh` on either stdio
revision. The issuer must advertise `refresh_token` in `grant_types_supported`
and return both a refresh token and `expires_in` at sign-in. If any is
absent, the client uses the original access token until access ends.
The launcher never requests `offline_access`. It supports issuers that
invalidate each spent refresh token and bind its replacement to the same
client, resource and scopes (RFC 9700 section 4.14).

Only the stdio reader can start an exchange, when a new protected request
arrives after local expiry. It uses the original issuer's HTTPS token URL
and trust settings. An issuer sharing the resource origin must keep both
endpoints outside `/mcp/`. The form carries `grant_type=refresh_token`,
the refresh token, client ID, exact resource URL and original scope set.
Each response must supply a fresh Bearer access token, a positive lifetime
and a replacement refresh token. This client accepts 16 or more letters,
digits or `._~+/-` with optional trailing `=` padding, up to 8,192 ASCII
characters in total for the refresh token. Any explicit scope must match.

The client keeps an established session ID across renewal to preserve the
target handle and unused reservations. Each stream stays bound to the token
under which it started. Renewal cannot restart it or release a late reply.
The launcher checks replies for current and retired credentials. It keeps
only four leading characters, a length and a digest for each retired value
in memory. It withholds replies that exceed the comparison budget.

HTTP 401, a reflected credential or a failed exchange ends access. A
redirect, incomplete response or repeated token gets no retry. Restart the
launcher to sign in again. [Rotation checks](VALIDATION.md#mcp-oauth-rotation-on-2026-12-21)

#### OAuth revocation on exit

On current main both stdio revisions support `--revoke-on-exit` after sign-in.
It is off by default. The launcher checks the issuer metadata before opening
the browser. The HTTPS `revocation_endpoint` must have the same authority
as the issuer and a separate path from authorization, token exchange and
discovery. On a shared origin it must also stay outside `/mcp/`. The issuer
must explicitly advertise `none` in `revocation_endpoint_auth_methods_supported`
for this public client (RFC 8414 section 2).

The launcher retains the latest accepted access token and any refresh token
in memory for sign-out, even after local expiry or HTTP 401. The same refresh
token format limits apply with renewal disabled. Only `--refresh` permits
renewal. If an earlier request receives HTTP 401 during renewal, a valid
replacement pair is kept for sign-out and cannot authorize new requests.

When stdio processing ends, the launcher closes local access before sending
one form POST per token, refresh first, then access. Each form includes
`token`, `token_type_hint` and `client_id`. Both requests use issuer TLS
trust. Each has a five-second deadline. OS name resolution or connection
setup may take longer. There are no redirects or retries. Failure of one
request still allows the other.

Only HTTP 200 counts as acknowledgement. RFC 7009 section 2.2 permits this
response for an invalid token too. The client ignores the response body.
An unconfirmed request or lost renewal response gives exit code 3 on an
otherwise successful run. An existing failure keeps its exit status.
Forced termination can skip sign-out. The issuer controls grant-wide effects.
Local signature verification can still accept an unexpired JWT after the
issuer has removed it. [Token introspection](#oauth-token-introspection)
lets the listener check issuer state. [Revocation tests](VALIDATION.md#mcp-oauth-revocation-on-2026-12-21)

### HTTPS for scoped observation

`--observe --tls` requires at least one source or process-target grant. HTTP.sys
registers the MCP path and any OAuth metadata path on one canonical unicast IPv4 address. The
default is `127.0.0.1`. Startup checks the exact certificate binding and its
legacy TLS disable flag before opening a journal or accepting application requests.
The request handler checks HTTP.sys TLS metadata, the local address and port,
the Host authority and the MCP path before bearer authentication. A browser
Origin header is rejected. A TLS startup or handshake failure has no HTTP retry.

The client bridge uses a fixed `/mcp/` POST over TLS 1.2 or later, with certificate
and IP verification. It sends only MCP discovery, initialization, ping,
`kn://capabilities`, `kn://operations/next` and the two retained-read tools.
The listener enforces the caller's grants. The bridge ignores proxy settings
and refuses redirects. Generated stdio registrations store the selected HTTPS URL.
HTTPS journals use a distinct DPAPI entropy domain and record `https_observe_source`
or `https_observe_target` at admission. A loopback journal requires its original
transport to unlock, even with the same Windows user, password and source grant.
[Client setup](MCP_SETUP.md#connect-a-retained-evidence-client-over-https)

Run `tools/test-mcp-observe-tls.py --exe <KnLiveDbg.exe> --openssl <openssl.exe>`
with Python 3.10+ for the temporary-CA bridge tests, native journal recovery and
missing-binding check. To exercise a provisioned native listener, add
`--native-port <port> --ca-file <ca.pem>` for an available `127.0.0.1` binding.
That run opens the product listener, checks a retained query and receipt ownership,
stops it and looks up the receipt after restart.

### Source-scoped observation

`mcp on --observe --principal <fingerprint> <source>` starts a loopback
listener with scope `observe_source`. Each configured SHA-256 fingerprint
authenticates one bearer and grants one exact retained source label. Each
bearer has its own protocol session. Reinitializing it replaces only that
session. The controller accepts up to 16 grants and divides each cumulative
listener allowance equally among clients authorized to read evidence, rounding
down. Reinitialization preserves the balance shown in `kn://capabilities`.

By default the catalog contains `timeline.query`, `operations.get` and the
capabilities resource. A journal adds `kn://operations/next` for clients with
both permissions. Admission and dispatch check the grant attached by the transport.
The store indexes events by case-sensitive source. Traversal, `total_stored`
and scan charges use the selected index, including after eviction or clear.
`kn.mcp_source_timeline.v1` returns timestamp in FILETIME units, domain,
action, PID, TID and target PID. A domain or action longer than 128 UTF-16
code units is returned as `null`. Global event IDs, enriched raw evidence,
aggregate status and cross-source graph edges are outside this projection.
The operator trusts ingestion to assign the source label. The label carries
no proof of producer identity. Clients share retention capacity in the host store.

A live receipt belongs to its admitted bearer. Durable owners are keyed
hashes of the fingerprint and source under the private journal key. A
different fingerprint or source cannot recover the original owner's receipt.
An unknown ID and another owner's ID yield the same `not_retained` response.
Separate DPAPI entropy domains prevent a shared-password listener from
opening a source-scoped journal and vice versa. The operator unlock password
stays separate from client authentication. The 256-record retention limit
applies to the whole journal. [Client provisioning](MCP_SETUP.md#give-each-client-one-retained-source)

### Evidence and operation permissions

`--principal-access <fingerprint> <evidence|operations|both>` sets the
resources a configured bearer can read. Its position on the command line is
independent of the source or target grant. A duplicate assignment or a
fingerprint without a grant prevents listener startup. Existing grants
default to `both`. The authenticated capabilities resource reports the
effective `observe_access` and the same tool catalog as `tools/list`.

| Access | Tool calls | Response and accounting |
| --- | --- | --- |
| `evidence` | `timeline.query` | Returns authorized rows and charges the caller's evidence budget. The wire envelope omits the operation ID, receipt text and operation metadata on success, timeout and journal failure. The operator's audit can still correlate admitted reads. |
| `operations` | `operations.get` | Reads the caller's retained receipts by known operation ID. Discovery omits the evidence source label and budget. The lookup returns operation metadata and consumes no evidence allocation. |
| `both` | Both tools | An admitted query can return its operation receipt, and the owner can look it up later. |

The operator can reopen a private journal and give the same principal
permission to inspect previous operations. Ownership still requires the
original fingerprint, source and, for a target grant, process lifetime.
The current permission governs lookup. On new scoped admissions,
`journal.approved_access` records the permission at the time of the request.
Historical scoped records without this field predate the option and were
admitted under both permissions. Restarting a volatile listener starts an
empty operation history. [Client configuration](MCP_SETUP.md#choose-evidence-or-operation-access)

### Upgrade a private journal

Opening an existing journal reads the saved receipts without rewriting them.
For every retained row, a later admission must preserve the historical
permission field, including its absence. An interrupted admission with no
dispatch authorization is reported as cancelled before execution. An
authorized dispatch without a recorded return has an unknown outcome.
Neither case invents a finish tick.
An engine that returned an unknown outcome has a recorded finish and a
settled charge. The last phase distinguishes these cases across restarts.

The [cross-version test](VALIDATION.md#private-mcp-journal-upgrades-on-2026-12-21)
checks these distinctions through the product ledger, journal and file
publisher. It holds the old writer open, interrupts it after a persistence
barrier and blocks replacement on the first new admission. A later process
must still be able to open the original image and admit a new operation.

### Replace the controller directory

Keep the private journal in its original location outside the installation.
Record outstanding operation IDs, stop the listener and close the controller.
Check the incoming package in a separate directory. When replacing the
directory, retain the old binaries until you have checked the new reader.
If promotion fails, restore the previous directory before restarting.
Two renames leave a gap. An unexpected shutdown may require manual recovery.

Open the same journal with the original account, unlock password, transport
and principal policy. Initialize fresh sessions and target handles. Unused
reservations expire with the old listener. Read receipts by their original IDs.
Keep an unknown outcome unresolved and never automatically reissue the request.
Before reverting binaries after writes, [test both readers](BUILD_AND_RELEASE.md#rehearse-an-mcp-package-upgrade)
with the specific builds. Restoring a stale journal copy could hide new receipts.
[Replacement checks](VALIDATION.md#mcp-package-replacement-on-2026-12-21)

### Recover after an interrupted journal write

Use the journal in its original private directory. Reopen it with the
same account, credential and storage mode, then look up the known
operation ID with the applicable grant. Keep any leftover temporary
file private. A complete temporary file can contain a later phase than
the one the publisher installed. Recovery reads only the installed file
and refuses an existing store that has lost it.

The [interruption test](VALIDATION.md#mcp-journal-publication-on-2026-12-21)
stops a writer on either side of replacement. For example, an engine
return saved only in the temporary file leaves dispatch as the last
known phase. Once the replacement succeeds, the stored return and its
charges survive process termination, even before the ledger acknowledges
the write. Use `journal.last_recorded_phase` and `engine_finished` to
distinguish an unfinished dispatch from a returned `unknown_outcome`.
Never retry on the basis of either result alone.

### Process-lifetime observation

A local operator can bind a client to retained TI records from one process
lifetime. The subscriber checks the TI provider GUID and event header PID, validates the process
creation FILETIME and image through the same process handle, and records the
boot ID. The store indexes qualifying rows by source, boot ID, PID and creation
time. Counts and scan charges cover only that index. A reused PID, a PID found
in the event payload, and a process identity claimed by an imported row each
fall outside the grant. An imported row and a verified row with identical
displayed fields occupy separate deduplication entries. A source-wide reader
can see both. Evicting the final verified row removes the corresponding lifetime index.

The client initializes a session when required and reads an opaque
`target_session` from `kn://capabilities`. Both `timeline.query` and
`operations.get` require that additional argument. Reinitializing rotates
both handles for this client and preserves its allowance. The listener checks
the target handle at admission, dequeue, dispatch and publication. An expired
wait releases the HTTP listener even if the engine has not returned. The
engine accounts for rows examined and charges zero output bytes when the
handle has already expired at settlement. HTTP checks again after serialization
and can withhold a previously settled payload and its operation ID. The owner
can look up a known ID after renewal.
`kn.mcp_target_timeline.v1` returns the event timestamp, domain, action,
header PID and header TID.

For target-scoped journal entries, `target_generation` is a keyed digest of
the process lifetime. `controller_generation` identifies the controller that
admitted the request. Recovery requires the original fingerprint, source and
process lifetime plus a fresh handle. Existing source-only and shared receipts
keep their original format. With journaling disabled, the receipt expires
when the listener stops. [Client setup](MCP_SETUP.md#grant-access-to-one-process-lifetime)

### Observe listener budget

Read `observe_budget` in `kn://capabilities` or enter `mcp status` to see
the limits, usage and remaining allowance. Every client of one shared-password observe listener
shares the counters. Repeating `initialize`, changing the JSON-RPC ID or
retrying a call keeps the same balance. An operator stop and fresh start opens
a new allowance and a fresh in-memory ledger. An explicitly reopened private
journal supplies historical operation receipts.

| Meter | Limit for one listener | When it is charged |
| --- | ---: | --- |
| `admitted_calls` | 128 | One for each engine tool call or resource read the queue accepts. |
| `requested_events` | 1,024 | The requested limit for each admitted timeline or graph query, including the default 50. |
| `examined_events` | 65,536 | One for each retained event visited by timeline status, timeline query or graph query. Each job can inspect up to 4,096 events. Nonmatches and graph lookahead count. |
| `payload_utf8_bytes` | 1 MiB | The UTF-8 sizes of the engine's text and structured JSON, each counted once when a result passes publication. One result can contain up to 64 KiB. |

Policy denials, busy queues and ledger admission failures spend no allowance.
A cancelled queued request keeps its admission charges. A stopped scan also
keeps the charges for events already examined. A dispatched request
can finish after its waiter times out. Its accepted result is charged once,
including when the waiter has already left. Jobs carry their listener generation.
A late completion from a retired listener cannot debit the new one.

Budget denials report `budget_exhausted`, `dimension` and `stage`. Admission
denials return no receipt and do not claim a reserved ID. If a scan reaches its limit before coverage is
known, the engine withholds the partial page or histogram. An oversized result
is also withheld. An admitted read carries an operation receipt when the
client has operation access. A resource error
uses `error.data` for an admission denial and adds `budget_denial` to the
operation data for an admitted job. The audit retains the typed reason.
Discovery and `kn://capabilities` remain available when the engine allowance
is exhausted. Clients with operation access can still use `operations.get`.

Each observe receipt has an `observe_charge` field. The admission charges
are available immediately. The examined count and payload bytes are `null`
until the operation finishes. Queued cancellation settles both at zero.
`operations.get` retains the settled amounts and the dimension and stage
of a budget denial, including after the original HTTP wait ends.

The meters cover engine admissions, retained-event visits and logical result
data. Protocol framing, repeated JSON representations on the wire, control
traffic, temporary allocations, elapsed CPU time and kernel or collector I/O
have separate costs.

### Legacy sessions

- HTTP `/mcp`, default all-interface port 51766, optional loopback/concrete bind.
  No TLS. MCP protocol 2025-06-18; server identity knlivedbg/0.1.0.
- Session password as a bearer credential, followed by `Mcp-Session-Id` after
  initialization. Secret-bearing helper files use a protected current-user DACL
  and atomic replacement. They are session artifacts, not reusable credentials.
- Read-only mode hides write tools and disarms the kernel gate. `--allow-write`
  enables typed mutations. `ti.subscribe start/stop` also requires it despite
  being an action on a read-catalog entry. A rejected start or failed cleanup
  returns a tool error. A session name collision preserves the existing logger.
- No raw console/kd tool. Callback mutation remains limited to the cooperative
  fixture; arbitrary PID process-protection control is a separate write tool.
- Current main requires a confirmed kernel write-mode transition before engine
  dispatch. Returning to the local REPL requests write-off; failures report an
  unconfirmed state and never automatically enable writes.

## Parsing and results

Request bodies are capped at 1 MiB. Failed/incomplete bodies return HTTP 400 and
oversized bodies HTTP 413, with JSON-RPC parse errors. Malformed JSON can return
HTTP 200 with a JSON-RPC error. Parsing rejects trailing content, duplicate
decoded keys, invalid UTF-8 and nesting beyond 64. Envelopes and argument schemas
are validated before dispatch; numeric values remain strings where advertised.

Transport errors and tool-result errors are distinct. Some tools return
structured content, others text. In legacy sessions eight resources and seven prompts supplement
the tool catalog. The automatic request audit is separate from write auditing.

### Debugger output schemas

On current main, the 68 tools in the write-locked catalog publish an
`outputSchema` in both `tools/list` and `kn://capabilities`. Use the
schema from the current listener. Its authority errors identify the
listener's scope. Always check `isError` as well as `structuredContent`.

* For native reports, the first text block still contains the serialized
  object. Most scanner schemas require the report version and a typed
  field and allow more evidence. A match alone says nothing about how
  much of the target was examined. `vad.list` and `threads.list` carry
  the version inside each item of `processes`. `ti.query` can return
  either events or subscription statistics.
* The debugger's `timeline.query` and `graph.query` accept limits from
  1 through 5,000. Observe sessions keep their 64-event ceiling.
* For captured text, including empty JSONL, `kn.mcp_text.v1` points to
  `content[0].text` with `content_index: 0`. The second text block holds
  that descriptor as JSON. Its `status` is `text`, `error` or
  `unknown_outcome`. A failure before a report was built can also
  return this descriptor. `automatic_retry` is always false.
* A receipt, when present, remains the last text block and is also in
  `_meta["knlivedbg/operation"]`. Use `operations.get` to check for late
  completion. A JSON-RPC error has no tool result to validate.

The [contract tests](VALIDATION.md#mcp-debugger-output-schemas-on-2026-12-22)
use synthetic data.

### Write result schemas

On current main, the 12 additional tools visible to an authorized write
session share an output schema. The normal `kn.mcp_write_result.v1`
descriptor points to the original `content[0].text`. Its JSON copy
follows in the next text block. A receipt, when present, stays last
and also appears in `_meta["knlivedbg/operation"]`.

| `status` | Interpretation |
| --- | --- |
| `effect_unverified` | The engine returned without reporting an error. A `succeeded` receipt still leaves the effect unverified. |
| `error` | The call failed or could not start. Check the receipt for dispatch and completion. An error alone cannot rule out a partial effect. |
| `unknown_outcome` | The caller cannot establish the outcome. A deadline can expire before the engine returns. Query the operation ID if available. |

`effects_verified`, `rollback_performed` and `automatic_retry` are always
false in this descriptor. Check `isError` separately. Policy and argument
refusals can return `kn.mcp_authority.v1` with the session scope instead.
The locked catalog omits these 12 entries. A direct refusal in that mode
retains its original text. No permission or approval follows from a
schema or a receipt. See the [offline validation](VALIDATION.md#mcp-write-result-schemas-on-2026-12-22).

### Observe tool output schemas

On current main, `tools/list` and the tool catalog in `kn://capabilities`
publish the same `outputSchema` for each visible observe tool. Read the
catalog under the grant that will make the call. The shared loopback
catalog has five tools. A source or target grant can expose `timeline.query`,
`operations.get` or both.

| Tool | Structured result on success |
| --- | --- |
| `timeline.query` | The shared timeline, a source projection or a process-lifetime projection |
| `timeline.status` | Stored, dropped and per-source counts with recent TI ring coverage |
| `graph.query` | Match counts, truncation, nodes and edges |
| `ti.subscribe` | TI status and loss counters. Only the status action is available |
| `operations.get` | Operation state, timing, retention and any recorded charges or journal metadata |

The [session](https://modelcontextprotocol.io/specification/2025-06-18/server/tools)
and [per-request](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)
catalogs describe `structuredContent`. Each schema is a self-contained
object schema. Validate that field on a complete tool result, including
the result inside a completed task. A progress notification, form prompt,
JSON-RPC error or receipt in `_meta` has a separate format.

Check `isError` even when the body validates. A denial or `not_retained`
can match the schema. A target row omits `target_pid` and the result names
`event_header_process` as its subject. Both scoped projections can use
`null` for an unavailable action or domain. They exclude the shared event's
summary and evidence map.

The bridge keeps older catalogs without output schemas usable. When
translating a retained catalog to `2026-07-28` stdio it checks the object
type of each supplied schema. The full schema check runs in the
[validation suite](VALIDATION.md#mcp-observe-output-schemas-on-2026-12-22).
Progress for other operations
and per-write elicitation remain open. See [FEATURE_PLAN.md](FEATURE_PLAN.md).

### Catalog pagination

On current main, list requests still return the complete catalog by default.
Set `params._meta["knlivedbg/paginate"]` to `true` to request the first
page. This is a KnLiveDbg option. The continuation uses the standard
[session](https://modelcontextprotocol.io/specification/2025-06-18/server/utilities/pagination)
or [per-request](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/pagination)
fields. Pass `nextCursor` unchanged as `params.cursor` with the same method
and credentials. Stop when `nextCursor` is absent. An empty string is still
a cursor. The server chooses the page size.

| Catalog | Session | Per-request |
| --- | --- | --- |
| `tools/list` and `resources/list` | Debugger and observe | Scoped observe |
| `prompts/list` | Debugger prompts or an empty observe list | Unsupported |
| `resources/templates/list` | Empty list | Empty list |

The listener filters by the caller's current permissions before counting
entries. It remembers one random cursor per boundary and catalog view.
The view includes the effective grant, method, session or per-request
protocol and the form capability for tool schemas. A new session retires
its predecessor's cursors. A listener restart retires all cursors.
Repeating a page request in the same view returns the same page.
`kn://capabilities` always embeds the complete authorized tool list.
Listing pages neither admits a query nor spends or replaces a reservation.

The `2026-07-28` stdio adapter checks that a continuation came from its
own upstream route and matches the form setting. It forwards only the
recognized paging flag and the opaque cursor in addition to normal
protocol fields. It rejects unsolicited cursors, repeated entries and
pages that exceed the two-tool or two-resource scope. See the
[request example](MCP_SETUP.md#read-a-catalog-in-pages).

## Validation

Run the [debugger schema test](../tools/test-mcp-debug-output.py) with
`--exe` and a Python environment with `jsonschema` installed. It uses
`--self-test mcp-http --output-samples` on loopback port 51768.
The listener keeps writes locked. The write result examples use
in-memory serialization only. Pass `--previous-exe` with the controller
from `a97aa4e` to compare the locked responses.

Run the [pagination test](../tools/test-mcp-catalog-pages.py) with `--exe`
and `--openssl`. Add `--previous-exe` with the controller from `9f4bda0` to
compare the original unpaged listings.

Run the [output schema test](../tools/test-mcp-output-schema.py) with
`--exe` and `--openssl` in a Python environment with `jsonschema` installed.
Use `--previous-exe` with a controller predating the output schemas, such
as `a0ea541`, to compare the original catalog fields.

Run the [session bridge test](../tools/test-mcp-session-bridge.py) with
`--exe` and `--openssl` to check the HTTPS and OAuth launchers, cancellation
and the saved receipts on loopback.

Run the [TI lock test](../tools/test-mcp-ti-locks.py) with `--exe` pointing
to the current controller. Add `--previous-exe` with a build such as
`9990b5d` to compare ordinary reads and reopen the seven receipts. The
separate `--self-test ti-ownership` checks private ETW session loss.

Run the [debugger session test](../tools/test-mcp-debugger-scans.py) with
`--exe` pointing to the current controller. It uses five synthetic events
and waits through the 30-second response deadline.

Run the [session scan test](../tools/test-mcp-session-scans.py) with `--exe`
pointing to the current controller. Use `--previous-exe` with a build before
session scan progress and `--previous-status-exe` with a build that supports
the TI status fixture before TI progress. Each comparison checks the plain
JSON response and reopens the corresponding receipts.

Run the [per-request HTTP test](../tools/test-mcp-request-http.py) with
`--exe` pointing to the controller. It starts a private loopback fixture
and exercises both request formats against the same principal.

Run the [session version test](../tools/test-mcp-session-version.py) with
`--exe` pointing to the current controller. It checks rejected requests
against two existing reservations, a target handle and the on-disk journal.

The [reservation test](../tools/test-mcp-query-reservation.py) closes the
client connection before reading a reply, interrupts the controller and
checks the saved ID against both the reopened journal and the listener.
Run it with `--exe` pointing to the current product executable.

`--self-test mcp-tools` checks catalog/validation/dispatch contracts without
loading a driver. `tools/validate-mcp-operation.ps1 -Sanitize` checks ledger
retention and timeout/completion races with an independent JSON oracle.
`--self-test mcp-observe` checks the restricted catalog and admission decisions
over loopback, executes a retained query and inspects the resulting audit.
`--self-test mcp-http` separately exercises the loopback
transport and requires HTTP.sys registration rights. Run network fixtures
sequentially; the synthetic operation test deliberately waits for the 30-second
response timeout, then queries while its fake engine is blocked and after its
late completion. Live tool behavior, write verification and host cleanup require
the [manual checklist](MANUAL_TEST_CHECKLIST.md); parser checks do not establish
live kernel compatibility.
