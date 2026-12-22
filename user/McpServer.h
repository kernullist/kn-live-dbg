#pragma once

// In-process MCP (Model Context Protocol) server for KnLiveDbg. Transport is
// Streamable HTTP (http.sys). Default listen is all interfaces (0.0.0.0 / "+")
// so multi-adapter hosts do not bind the wrong NIC. Shared sessions use an
// operator password. Local observe can authenticate individual source grants.
// The server owns the HTTP listener thread,
// authentication, JSON-RPC framing, the static tool/resource/prompt catalog,
// and a serialized job queue. It NEVER touches the kernel engine directly:
// each tool/resource call is pushed onto the queue and executed on the single
// engine thread (which owns DeviceClient and DbgHelp/DIA) via the dispatch
// callback the engine drains.
//
// See docs/MCP_SERVER_DESIGN.md for the full design and security rationale.

#include <Windows.h>
#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>
#include "McpOperation.h"
#include "McpObserveGrant.h"
#include "McpOAuth.h"

enum class McpRequestKind
{
    ToolCall,
    ResourceRead
};

// A unit of work to run on the engine thread. For ToolCall, Name is the tool
// id (e.g. "callbacks.list") and ArgumentsJson is the raw JSON object the
// client supplied. For ResourceRead, Name is the resource URI.
struct McpEngineRequest
{
    McpRequestKind Kind;
    std::wstring Name;
    std::wstring ArgumentsJson;
    McpObserveGrant Grant{};
    std::wstring TargetSession{};
    std::wstring ReservedOperationId{}; // Optional timeline.query argument, checked against the caller's slot.
};

struct McpObserveUsage
{
    static constexpr uint32_t MaxCalls = 128;
    static constexpr uint32_t MaxRequestedEvents = 1024;
    static constexpr uint32_t MaxExaminedEvents = 65536;
    static constexpr uint32_t MaxQueryExaminedEvents = 4096;
    static constexpr uint32_t MaxPayloadBytes = 1024 * 1024;
    static constexpr uint32_t MaxResultPayloadBytes = 64 * 1024;

    explicit McpObserveUsage(uint32_t shares = 1)
        : CallLimit(MaxCalls / shares), RequestLimit(MaxRequestedEvents / shares),
          ExaminedLimit(MaxExaminedEvents / shares), PayloadLimit(MaxPayloadBytes / shares), RemainingScan(ExaminedLimit) {}
    const uint32_t CallLimit, RequestLimit, ExaminedLimit, PayloadLimit;
    uint32_t AdmittedCalls = 0;
    uint32_t RequestedEvents = 0;
    uint32_t PayloadBytes = 0;
    std::atomic<uint32_t> RemainingScan;
    std::wstring NextQueryId; // One unused ID per authenticated reader, guarded by queueMutex_.
};

// Result produced by the engine-thread dispatch. Text is the primary human/
// model-readable content (already redacted by the engine). StructuredJson, if
// non-empty, is a serialized JSON object surfaced as MCP structuredContent.
struct McpEngineResult
{
    bool IsError = false;
    std::wstring Text;
    std::wstring StructuredJson;
    bool OutcomeUnknown = false;
    std::wstring OperationJson;
    McpBudgetLimit BudgetLimit = McpBudgetLimit::None;
};

struct McpQueryTask;

struct McpJob
{
    McpJob(const McpEngineRequest& request, std::wstring id) : Request(request), OperationId(std::move(id)) {}
    const McpEngineRequest Request;
    const std::wstring OperationId;

private:
    friend class McpServer;
    const class McpServer* Owner = nullptr;
    uint64_t Generation = 0;
    std::shared_ptr<McpObserveUsage> Observe;
    std::shared_ptr<McpQueryTask> Task;
    // Shared only by this admitted task or request and its engine invocation.
    std::shared_ptr<std::atomic<bool>> Cancellation;
    bool ReadyToDispatch = false;
    std::promise<McpEngineResult> ResultPromise;
};

// Invoked ON the engine thread for each dequeued job. Implemented in main.cpp
// so it can reach the file-static capability/command/write machinery.
class TimelineScanBudget;
using McpEngineDispatchFn = std::function<McpEngineResult(const McpEngineRequest&, TimelineScanBudget*)>;

struct McpListenAddress
{
    std::wstring Ip;
    std::wstring AdapterName;
    bool Loopback = false;
    bool LinkLocal = false;
};

struct McpServerConfig
{
    uint16_t Port = 51766;
    bool AllowWrite = false;
    // Append-only JSONL forensic log of every MCP request. Set by the caller
    // at "mcp on"; logging is always on while the server runs (independent of
    // the operator's `ai audit` setting).
    std::wstring AuditPath;
    // Default "0.0.0.0" listens on every adapter (http.sys strong wildcard
    // "+"). "loopback" / "127.0.0.1" stays local-only. A concrete IP pins one
    // address in addition to loopback. Do not pick an adapter by default:
    // multi-NIC hosts otherwise bind the wrong interface.
    std::wstring BindAddress = L"0.0.0.0";
    // Session password set when the operator enables MCP. Not persisted across
    // process restarts. Clients send it as `Authorization: Bearer <password>`.
    std::wstring Password;
    bool ObserveOnly = false;
    bool Tls = false;
    std::wstring OperationJournalDirectory;
    std::vector<McpObserveGrant> Principals;
    uint32_t TargetSessionSeconds = 300;
    McpOAuthConfig OAuth;
};

class TimelineStore;
struct TiSubscriberStats;
bool IsMcpRetainedTimelineRead(const std::wstring& name);
bool ValidateMcpObservationConfig(const McpServerConfig& config, std::wstring* error);
bool IsMcpTlsClientUrl(const std::wstring& url);
McpEngineResult ReadMcpObservedTimeline(const McpEngineRequest& request, const TimelineStore& timeline, TimelineScanBudget& scan);
McpEngineResult ReadMcpObservedTiStats(TimelineScanBudget& scan, const std::function<std::optional<TiSubscriberStats>()>& snapshot);

bool SanitizeMcpPassword(
    const std::wstring& raw,
    std::wstring* password,
    std::wstring* error);
bool IsMcpWildcardBind(const std::wstring& bindAddress);
bool IsMcpLoopbackBind(const std::wstring& bindAddress);
bool IsMcpConcreteIpv4Bind(const std::wstring& bindAddress);
std::wstring NormalizeMcpBindAddress(const std::wstring& bindAddress);
void CollectMcpListenAddresses(std::vector<McpListenAddress>* addresses);
bool McpAuthorizationMatchesPassword(
    const std::string& authorization,
    const std::wstring& password);

class EvidencePrivacyGuard;
// Flush then replace a private MCP file. The default DACL grants the current
// user access. A caller writing under its pinned private directory may instead
// inherit that directory's ACL and verify the temporary file against its policy.
bool WriteMcpSensitiveFile(
    const std::wstring& path,
    const std::string& bytes,
    std::wstring* error,
    const EvidencePrivacyGuard* privateDirectory = nullptr);

struct McpToolCatalogEntry
{
    std::wstring Name;
    bool ReadOnly = true;
    std::vector<std::wstring> Arguments;
};

std::vector<McpToolCatalogEntry> BuildMcpToolCatalogSnapshot();
bool FindMcpToolCatalogEntry(const std::wstring& name, McpToolCatalogEntry* entry);
bool McpRequestBodySelfTest();
bool McpObserveAddressSelfTest();
bool McpObserveTlsSelfTest();
bool McpOperationWireSelfTest();
bool McpWriteResultSelfTest(bool emitSamples);
bool ValidateMcpToolArguments(const std::wstring& name, const std::wstring& json, std::wstring* error, bool targetBound = false);

class McpServer
{
public:
    McpServer();
    ~McpServer();

    McpServer(const McpServer&) = delete;
    McpServer& operator=(const McpServer&) = delete;

    // Starts the http.sys listener. Default bind is all interfaces
    // (http://+:<port>/mcp/). Plaintext observe requires loopback. Invalid
    // credentials, policy or transport initialization fail startup.
    bool Start(const McpServerConfig& config, std::wstring* error, std::wstring_view statusCredential = {});

    // Stops the listener, cancels queued jobs, and joins the listener thread.
    void Stop();

    // Lightweight stop request for use from inside the engine loop's control
    // path: signals the listener and flips running_ without joining/closing
    // (the engine thread performs the full Stop() after it exits the loop).
    void RequestStop();

    bool IsRunning() const;
    bool AllowWrite() const;
    bool ObserveOnly() const { return config_.ObserveOnly; }
    bool UsesTls() const { return config_.Tls; }
    const wchar_t* ScopeName() const;
    // True if name is an advertised non-read-only (write) tool. The kTools table
    // is the single source of truth for write-ness; the engine routes by this.
    bool IsWriteTool(const std::wstring& name) const;
    uint16_t Port() const;
    std::wstring BindAddress() const;
    bool IsLoopbackOnly() const;
    bool WildcardBound() const;
    bool IsNetworkExposed() const;
    std::vector<std::wstring> RegisteredHosts() const;
    std::wstring Token() const;
    std::wstring Password() const;
    std::wstring TokenSource() const;
    std::wstring AuditPath() const;

    // Engine-thread interface. The engine waits on JobReadyEvent(), then drains
    // pending jobs with TryPopJob(). DispatchJob claims and publishes the job once.
    HANDLE JobReadyEvent() const;
    std::shared_ptr<McpJob> TryPopJob();
    McpEngineResult OperationStatus(const std::wstring& operationId, const McpObserveGrant& grant = {}, const std::wstring& targetSession = {}) const;
    std::wstring ObserveBudgetJson(const McpObserveGrant& grant = {}) const;
    // A debugger timeline stream uses its own reader. The ordinary dispatch
    // callback still receives a scan budget only for observe requests.
    bool DispatchJob(const std::shared_ptr<McpJob>& job, const McpEngineDispatchFn& dispatch,
        const McpEngineDispatchFn& debuggerTimeline = {});

private:
    friend int RunMcpToolCatalogSelfTest();
    friend int RunMcpDebuggerTimelineFixture(uint16_t, const McpEngineDispatchFn&);
    friend int RunMcpJournalFixture(const wchar_t*, uint16_t, const std::vector<McpObserveGrant>&, uint32_t, bool, const McpOAuthConfig&);
    friend int RunMcpOAuthFixture(const McpServerConfig&);
    // Listener-side (transport) helpers.
    struct HttpIo;
    struct PendingReply;
    struct ResponseStream;
    void ProcessHttpRequest(HttpIo& io, bool oversized = false);
    void ListenerThreadMain();
    void RefreshIssuerKeys();
    void StopLocked();
    void CompleteJob(const std::shared_ptr<McpJob>& job, McpEngineResult result, uint32_t examinedEvents = 0,
        bool interrupted = false);
    bool AuthorizeEngineRequest(const McpEngineRequest& request, McpEngineResult* result, uint32_t* requestedEvents = nullptr) const;
    void ResetObserveUsageLocked();
    std::shared_ptr<McpObserveUsage> UsageForGrantLocked(const McpObserveGrant& grant) const;
    std::wstring ReserveQueryId(const McpObserveGrant& grant);
    bool TargetSessionAllowedLocked(const McpObserveGrant& grant, const std::wstring& handle, uint64_t* expires = nullptr) const;
    bool EnqueueAndWait(const McpEngineRequest& request, uint32_t timeoutMs, McpEngineResult* result,
        std::shared_ptr<McpQueryTask>* task = nullptr, PendingReply* pending = nullptr);
    McpEngineResult AwaitReply(PendingReply& pending, const std::function<bool()>& poll = {});
    McpEngineResult AbandonReply(PendingReply& pending, bool cancelScan = false);
    int ReadOrCancelTask(const McpObserveGrant& grant, const std::wstring& method, const std::wstring& id,
        std::wstring& result, std::wstring& target, uint64_t& expires);
    void ExpireTasksLocked(uint64_t now);
    void AppendAuditLine(const std::wstring& line);
    bool AddUrlPrefix(void* urlGroup, const std::wstring& host, std::wstring* error);

    std::mutex auditMutex_;

    McpServerConfig config_;
    mcpoauth::KeySet issuerKeys_;
    mcpoauth::Lookup issuerLookup_;
    std::thread keyWorker_;
    std::wstring token_;
    std::wstring tokenSource_;
    std::wstring sessionId_;
    std::vector<std::wstring> registeredHosts_;
    bool wildcardBound_ = false;

    // http.sys handles.
    void* serverSessionId_ = nullptr;  // HTTP_SERVER_SESSION_ID (HTTP_OPAQUE_ID)
    void* urlGroupId_ = nullptr;       // HTTP_URL_GROUP_ID
    HANDLE requestQueue_ = nullptr;
    bool httpInitialized_ = false;

    std::thread listener_;
    HANDLE stopEvent_ = nullptr;
    std::atomic<bool> running_{ false };
    std::atomic<bool> stopRequested_{ false };
    std::mutex lifecycleMutex_;

    // Serialized job queue drained by the single engine thread.
    mutable std::mutex queueMutex_;
    uint64_t listenerGeneration_ = 0;
    std::shared_ptr<McpObserveUsage> observeUsage_;
    std::vector<std::shared_ptr<McpObserveUsage>> principalUsage_;
    struct TargetLease { std::wstring Handle; uint64_t ExpiresTick = 0; };
    std::vector<TargetLease> targetLeases_; // indexed by authenticated grant, protected by queueMutex_
    std::deque<std::shared_ptr<McpJob>> queue_;
    // Same lock and listener lifetime as the queue. Only admitted reads get a slot.
    std::vector<std::shared_ptr<McpQueryTask>> tasks_;
    HANDLE jobReadyEvent_ = nullptr;
    size_t maxPending_ = 8;
    McpOperationLedger operations_;
    std::unique_ptr<class McpOperationJournal> journal_;
};
