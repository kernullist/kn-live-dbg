#include "RemoteServer.h"
#include "RemoteFirewall.h"

#include "CompletionHints.h"
#include "McpJson.h"

#include <algorithm>
#include <iostream>
#include <string>
#include <thread>

namespace
{
    struct Ctx
    {
        uint32_t Passed = 0;
        uint32_t Failed = 0;
    };

    void Check(Ctx* ctx, bool condition, const wchar_t* name)
    {
        if (ctx == nullptr)
        {
            return;
        }
        if (condition)
        {
            ++ctx->Passed;
            std::wcout << L"[remote.selftest] PASS " << name << L"\n";
        }
        else
        {
            ++ctx->Failed;
            std::wcerr << L"[remote.selftest] FAIL " << name << L"\n";
        }
    }

    SOCKET ConnectLoopback(uint16_t port)
    {
        SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (sock == INVALID_SOCKET)
        {
            return INVALID_SOCKET;
        }
        knremote::EnableTcpNoDelay(sock);
        sockaddr_in addr = {};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        if (inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1)
        {
            closesocket(sock);
            return INVALID_SOCKET;
        }
        if (connect(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0)
        {
            closesocket(sock);
            return INVALID_SOCKET;
        }
        return sock;
    }

    bool SendTestJson(SOCKET sock, const std::wstring& json)
    {
        std::string bytes;
        if (!knremote::EncodeFrame(json, &bytes, nullptr))
        {
            return false;
        }
        int sent = 0;
        while (sent < static_cast<int>(bytes.size()))
        {
            const int n = send(
                sock,
                bytes.data() + sent,
                static_cast<int>(bytes.size()) - sent,
                0);
            if (n <= 0)
            {
                return false;
            }
            sent += n;
        }
        return true;
    }

    bool SendAuth(SOCKET sock, const wchar_t* password)
    {
        return SendTestJson(sock, knremote::MakeObject(
            L"auth", L"c-1", L"\"password\":" + knremote::Quote(password)));
    }

    bool RecvAuthJson(SOCKET sock, std::wstring* json, std::wstring* error)
    {
        unsigned char header[8] = {};
        int received = 0;
        const DWORD deadline = GetTickCount() + knremote::kAuthDeadlineMs;
        while (received < 8)
        {
            if (knremote::DeadlineReached(deadline))
            {
                if (error != nullptr)
                {
                    *error = L"frame-timeout";
                }
                return false;
            }
            fd_set readSet;
            FD_ZERO(&readSet);
            FD_SET(sock, &readSet);
            timeval timeout = {};
            timeout.tv_sec = 0;
            timeout.tv_usec = 200000;
            const int ready = select(0, &readSet, nullptr, nullptr, &timeout);
            if (ready <= 0)
            {
                if (ready == SOCKET_ERROR)
                {
                    if (error != nullptr)
                    {
                        *error = L"recv failed";
                    }
                    return false;
                }
                continue;
            }
            const int n = recv(sock, reinterpret_cast<char*>(header) + received, 8 - received, 0);
            if (n <= 0)
            {
                if (error != nullptr)
                {
                    *error = L"peer drop";
                }
                return false;
            }
            received += n;
        }
        uint32_t length = 0;
        if (!knremote::DecodeHeader(header, &length, error))
        {
            return false;
        }
        std::string body;
        body.resize(length);
        received = 0;
        while (received < static_cast<int>(length))
        {
            if (knremote::DeadlineReached(deadline))
            {
                if (error != nullptr)
                {
                    *error = L"frame-timeout";
                }
                return false;
            }
            fd_set readSet;
            FD_ZERO(&readSet);
            FD_SET(sock, &readSet);
            timeval timeout = {};
            timeout.tv_sec = 0;
            timeout.tv_usec = 200000;
            const int ready = select(0, &readSet, nullptr, nullptr, &timeout);
            if (ready <= 0)
            {
                if (ready == SOCKET_ERROR)
                {
                    if (error != nullptr)
                    {
                        *error = L"recv failed";
                    }
                    return false;
                }
                continue;
            }
            const int n = recv(sock, &body[static_cast<size_t>(received)], static_cast<int>(length) - received, 0);
            if (n <= 0)
            {
                if (error != nullptr)
                {
                    *error = L"peer drop";
                }
                return false;
            }
            received += n;
        }
        if (json != nullptr)
        {
            *json = mcpjson::Utf8ToWide(body);
        }
        return true;
    }
    bool BackpressureSelfTest()
    {
        SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        SOCKET sender = INVALID_SOCKET;
        SOCKET receiver = INVALID_SOCKET;
        bool ok = false;
        do
        {
            if (listener == INVALID_SOCKET)
            {
                break;
            }
            int small = 1024;
            setsockopt(listener, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&small), sizeof(small));
            sockaddr_in address = {};
            address.sin_family = AF_INET;
            address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            if (bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 || listen(listener, 1) != 0)
            {
                break;
            }
            int addressSize = sizeof(address);
            if (getsockname(listener, reinterpret_cast<sockaddr*>(&address), &addressSize) != 0)
            {
                break;
            }
            sender = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (sender == INVALID_SOCKET || connect(sender, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0)
            {
                break;
            }
            receiver = accept(listener, nullptr, nullptr);
            if (receiver == INVALID_SOCKET)
            {
                break;
            }
            setsockopt(sender, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&small), sizeof(small));
            std::string frame(knremote::kMaxFrameBytes + 8, 'x');
            std::wstring error;
            const ULONGLONG start = GetTickCount64();
            const DWORD deadline = GetTickCount() + 200;
            bool sent = true;
            for (size_t i = 0; i < 64 && sent; ++i)
            {
                sent = knremote::SendFrameBytes(sender, frame, deadline, &error);
            }
            ok = !sent && error == L"send-timeout" && GetTickCount64() - start < 5000;
        }
        while (false);
        for (const SOCKET socket : {sender, receiver, listener})
        {
            if (socket != INVALID_SOCKET)
            {
                closesocket(socket);
            }
        }
        return ok;
    }
}

int RunRemoteConnectArgvSelfTest()
{
    Ctx ctx;
    wchar_t exeName[] = L"KnLiveDbg.exe";
    wchar_t connect[] = L"--connect";
    wchar_t target[] = L"127.0.0.1:51767";
    wchar_t* argv[] = { exeName, connect, target };
    std::wstring host;
    uint16_t port = 0;
    std::wstring error;
    Check(&ctx, ParseRemoteConnectArgs(3, argv, &host, &port, &error), L"parse-connect");
    Check(&ctx, host == L"127.0.0.1" && port == 51767, L"parse-connect-values");

    wchar_t cloak[] = L"--cloak";
    wchar_t* cloakArgv[] = { exeName, cloak };
    Check(&ctx, !HasUnknownControllerArgv(2, cloakArgv), L"cloak-known");

    wchar_t* unknown[] = { exeName, connect, target };
    Check(&ctx, HasUnknownControllerArgv(3, unknown), L"connect-unknown-on-controller");

    if (ctx.Failed != 0)
    {
        std::wcerr << L"[remote.selftest] connect-argv failures=" << ctx.Failed << L"\n";
        return 1;
    }
    return 0;
}

int RunRemoteProtocolSelfTest()
{
    Ctx ctx;

    std::wstring password;
    std::wstring error;
    Check(&ctx, !knremote::SanitizeRemotePassword(L"abcd", &password, &error), L"password-min");
    Check(&ctx, knremote::SanitizeRemotePassword(L"abcde", &password, &error), L"password-ok");
    {
        std::wstring value;
        int64_t number = 0;
        bool flag = false;
        Check(&ctx, knremote::GetStringField(
            LR"({"nested":{"type":"cmd"},"type":"ping"})", L"type", &value) && value == L"ping",
            L"json-top-level-field-only");
        Check(&ctx, knremote::GetStringField(
            LR"({"t\u0079pe":"ping"})", L"type", &value) && value == L"ping",
            L"json-escaped-member-name");
        Check(&ctx, knremote::GetStringField(
            L"{\"type\":\n\"ping\"}", L"type", &value) && value == L"ping",
            L"json-newline-whitespace");
        Check(&ctx, !knremote::GetStringField(
            LR"({"type":"cmd"} trailing)", L"type", &value), L"json-reject-trailing-data");
        Check(&ctx, !knremote::GetStringField(
            LR"({"type":"cmd","type":"ping"})", L"type", &value), L"json-reject-duplicate-field");
        Check(&ctx, !knremote::GetStringField(
            LR"({"type":"c\qmd"})", L"type", &value), L"json-reject-invalid-escape");
        Check(&ctx, !knremote::GetNumberField(
            LR"({"id":9223372036854775808})", L"id", &number), L"json-reject-int64-overflow");
        Check(&ctx, !knremote::GetNumberField(
            LR"({"id":1.5})", L"id", &number), L"json-reject-fractional-integer");
        Check(&ctx, !knremote::GetBoolField(
            LR"({"ok":truejunk})", L"ok", &flag), L"json-reject-bool-suffix");
    }
    {
        const std::wstring colored = L"\x1b[92mok\x1b[0m";
        const std::wstring quoted = knremote::Quote(colored);
        std::wstring json = L"{\"stdout\":" + quoted + L"}";
        std::wstring decoded;
        Check(&ctx, knremote::GetStringField(json, L"stdout", &decoded), L"color-json-parse");
        Check(&ctx, decoded == colored, L"color-json-roundtrip");
        Check(&ctx, quoted.find(L"\\u001b") != std::wstring::npos, L"color-json-esc-escape");
        const std::string csi = "\x1b[92mhangul";
        Check(&ctx, knremote::ColorSafeChunkEnd(csi, 0, 2) == 5, L"color-chunk-keeps-csi");
        Check(
            &ctx,
            knremote::StripVtSequences(L"\x1b[92mok\x1b[0m!") == L"ok!",
            L"strip-vt-sgr");
        Check(&ctx, knremote::StripVtSequences(L"plain") == L"plain", L"strip-vt-plain");
    }
    {
        const DWORD started = GetTickCount() - 50;
        Check(&ctx, knremote::IntervalElapsed(started, 10), L"interval-elapsed");
        Check(&ctx, knremote::DeadlineReached(GetTickCount() - 1), L"deadline-reached");
        Check(&ctx, !knremote::DeadlineReached(GetTickCount() + 60000), L"deadline-future");
    }

    std::wstring json = knremote::MakeObject(L"auth", L"c-1", L"\"password\":\"x\"");
    std::string frame;
    Check(&ctx, knremote::EncodeFrame(json, &frame, &error), L"encode-frame");
    Check(&ctx, frame.size() >= 8, L"frame-header");
    uint32_t length = 0;
    Check(
        &ctx,
        knremote::DecodeHeader(reinterpret_cast<const unsigned char*>(frame.data()), &length, &error),
        L"decode-header");

    unsigned char bad[8] = { 'X', 'X', 'X', 'X', 1, 0, 0, 0 };
    Check(&ctx, !knremote::DecodeHeader(bad, &length, &error), L"bad-magic");

    unsigned char huge[8] = { 'K', 'N', 'R', '1', 0xff, 0xff, 0xff, 0x7f };
    Check(&ctx, !knremote::DecodeHeader(huge, &length, &error), L"oversize");

    Check(&ctx, IsRemoteDeniedCommandLine(L"q", nullptr), L"deny-q");
    Check(&ctx, IsRemoteDeniedCommandLine(L"unload", nullptr), L"deny-unload");
    Check(&ctx, IsRemoteDeniedCommandLine(L"kd r", nullptr), L"deny-kd");
    Check(&ctx, IsRemoteDeniedCommandLine(L"mcp on", nullptr), L"deny-mcp");
    Check(&ctx, IsRemoteDeniedCommandLine(L"probe load", nullptr), L"deny-probe-load");
    Check(&ctx, IsRemoteDeniedCommandLine(L"AI SHARE send 123 confirm", nullptr), L"deny-remote-evidence-approval");
    Check(&ctx, IsRemoteDeniedCommandLine(L"ai share preview package", nullptr), L"deny-remote-evidence-review");
    bool closed = true;
    for (const auto* line : {
        L"AI ASK text", L"ai arbitrary text", L"ai preview question", L"ai chat text", L"ai diagnose text",
        L"ai use private", L"ai config test", L"ai config base-url http://127.0.0.1", L"ai auth", L"ai save",
        L"ai config policy allow-remote", L"ai policy local-only", L"ai models refresh", L"ai plan task",
        L"ai run all", L"ai go", L"ai write confirm", L"ai show evidence", L"ai report path",
        L"ai transcript off", L"ai propose package", L"ai follow-image help", L"ai status extra",
        L"ai config status extra", L"ai providers extra", L"ai policy status extra", L"ai help ask",
        L"ai config policy status extra", L"ai \"ask\" text", L"ai test --help", L"ai config config" })
    {
        closed &= IsRemoteDeniedCommandLine(line, nullptr);
    }
    Check(&ctx, closed, L"remote-ai-default-deny");
    bool readOnly = true;
    for (const auto* line : {
        L"ai", L"ai status", L"ai help", L"ai providers", L"ai policy", L"ai policy status",
        L"AI CONFIG", L"ai config status", L"ai config help", L"ai config providers", L"ai config policy",
        L"  aI\tConfig\tPolicy STaTUS " })
    {
        readOnly &= !IsRemoteDeniedCommandLine(line, nullptr);
    }
    Check(&ctx, readOnly, L"remote-ai-read-only-queries");
    Check(&ctx, !IsRemoteDeniedCommandLine(L"dt nt!_EPROCESS", nullptr), L"allow-dt");
    Check(&ctx, IsRemoteAddressOnlyEnter(L"eb ffff800000000000"), L"address-only-eb");
    Check(&ctx, IsRemoteAddressOnlyEnter(L"ef ffff800000000000"), L"address-only-ef");
    {
        std::vector<std::wstring> root = CollectCompletionCandidates({});
        Check(
            &ctx,
            std::find(root.begin(), root.end(), L"remote") != root.end(),
            L"complete-root-remote");
        std::vector<std::wstring> remoteOn = CollectCompletionCandidates({ L"remote" });
        Check(
            &ctx,
            std::find(remoteOn.begin(), remoteOn.end(), L"on") != remoteOn.end(),
            L"complete-remote-on");
        std::vector<std::wstring> flags = CollectCompletionCandidates({ L"remote", L"on" });
        Check(
            &ctx,
            std::find(flags.begin(), flags.end(), L"--loopback") != flags.end(),
            L"complete-remote-loopback");
        std::wstring line = L"rem";
        size_t cursor = line.size();
        bool listed = false;
        std::wstring listing;
        Check(
            &ctx,
            ApplyTabCompletion(&line, &cursor, &listed, &listing) && line.rfind(L"remote", 0) == 0,
            L"tab-expands-remote");
    }
    Check(&ctx, !IsRemoteAddressOnlyEnter(L"eb ffff800000000000 90"), L"eb-with-value");
    {
        const std::string hangul = mcpjson::WideToUtf8(L"\uD55C\uAE00");
        Check(&ctx, hangul.size() >= 6, L"utf8-hangul-bytes");
        Check(
            &ctx,
            knremote::Utf8ChunkEnd(hangul, 0, 4) == 3,
            L"utf8-chunk-no-split");
        Check(
            &ctx,
            knremote::Utf8ChunkEnd(hangul, 0, 6) == 6,
            L"utf8-chunk-full");
    }

    wchar_t exe2[] = L"x";
    wchar_t connect2[] = L"--connect";
    wchar_t lan[] = L"10.0.0.5:51767";
    wchar_t* argvOk[] = { exe2, connect2, lan };
    std::wstring host;
    uint16_t port = 0;
    Check(&ctx, ParseRemoteConnectArgs(3, argvOk, &host, &port, &error) && host == L"10.0.0.5", L"connect-lan");

    WSADATA clientWsa = {};
    const bool clientWsaStarted = WSAStartup(MAKEWORD(2, 2), &clientWsa) == 0;
    Check(&ctx, clientWsaStarted, L"client-winsock-start");
    Check(&ctx, RemoteFirewallSelfTest(), L"firewall-com-lifetime-and-configuration-failure");
    Check(&ctx, clientWsaStarted && BackpressureSelfTest(), L"nonreading-peer-send-deadline");
    RemoteServer server;
    RemoteServerConfig config;
    config.Port = 51767;
    config.BindAddress = L"127.0.0.1";
    config.Password = L"twelvechars!!";
    config.AddFirewall = false;
    config.Hello.Hostname = L"selftest";
    config.Hello.Os = L"Windows";
    config.Hello.Abi = 15;
    if (!server.Start(config, &error))
    {
        Check(&ctx, false, L"server-start");
        std::wcerr << L"start error: " << error << L"\n";
    }
    else
    {
        Check(&ctx, true, L"server-start");
        Check(&ctx, server.IsLoopbackOnly(), L"loopback-bind");

        {
            SOCKET badSock = ConnectLoopback(config.Port);
            Check(&ctx, badSock != INVALID_SOCKET, L"auth-bad-connect");
            if (badSock != INVALID_SOCKET)
            {
                Check(&ctx, SendAuth(badSock, L"wrong-password"), L"auth-bad-send");
                std::wstring reply;
                std::wstring recvError;
                const bool got = RecvAuthJson(badSock, &reply, &recvError);
                std::wstring type;
                std::wstring code;
                knremote::GetStringField(reply, L"type", &type);
                knremote::GetStringField(reply, L"code", &code);
                Check(
                    &ctx,
                    got && type == L"auth-err" && code == L"bad-password",
                    L"auth-bad-password");
                if (!got)
                {
                    std::wcerr << L"[remote.selftest] auth-bad recv: " << recvError << L"\n";
                }
                knremote::CloseTcpGraceful(badSock, knremote::kCloseDrainMs);
            }
        }
        {
            SOCKET probeSock = ConnectLoopback(config.Port);
            Check(&ctx, probeSock != INVALID_SOCKET, L"probe-connect");
            Sleep(static_cast<DWORD>(knremote::kAuthFirstByteMs + 200));
            if (probeSock != INVALID_SOCKET)
            {
                knremote::CloseTcpGraceful(probeSock, knremote::kCloseDrainMs);
            }
        }
        {
            SOCKET okSock = ConnectLoopback(config.Port);
            Check(&ctx, okSock != INVALID_SOCKET, L"auth-ok-connect");
            if (okSock != INVALID_SOCKET)
            {
                Check(&ctx, SendAuth(okSock, config.Password.c_str()), L"auth-ok-send");
                std::wstring reply;
                std::wstring recvError;
                const bool got = RecvAuthJson(okSock, &reply, &recvError);
                std::wstring type;
                knremote::GetStringField(reply, L"type", &type);
                Check(&ctx, got && type == L"auth-ok", L"auth-ok-reply");
                if (!got)
                {
                    std::wcerr << L"[remote.selftest] auth-ok recv: " << recvError << L"\n";
                }
                std::wstring hello;
                const bool gotHello = RecvAuthJson(okSock, &hello, &recvError);
                std::wstring helloType;
                knremote::GetStringField(hello, L"type", &helloType);
                Check(&ctx, gotHello && helloType == L"hello", L"auth-ok-hello");
                const auto deniedBeforeQueue = [&](const std::wstring& line)
                {
                    const auto frame = knremote::MakeObject(L"command-submit", L"c-ai", L"\"line\":" + knremote::Quote(line));
                    std::wstring response, kind, id, code, text, details;
                    bool failed = false, last = false;
                    return SendTestJson(okSock, frame) && RecvAuthJson(okSock, &response, &recvError) &&
                        knremote::GetStringField(response, L"type", &kind) && kind == L"command-result" &&
                        knremote::GetStringField(response, L"id", &id) && id == L"c-ai" &&
                        knremote::GetStringField(response, L"code", &code) && code == L"denied" &&
                        knremote::GetStringField(response, L"stdout", &text) && text.empty() &&
                        knremote::GetStringField(response, L"stderr", &details) &&
                        details == L"denied: AI command requires the local operator console" &&
                        knremote::GetBoolField(response, L"isError", &failed) && failed &&
                        knremote::GetBoolField(response, L"last", &last) && last && !server.TryPopJob();
                };
                Check(&ctx, deniedBeforeQueue(L"AI ask synthetic-question") &&
                    deniedBeforeQueue(L"ai use private") && deniedBeforeQueue(L"ai write confirm") &&
                    deniedBeforeQueue(L"ai config policy status extra") && deniedBeforeQueue(L"ai show evidence"),
                    L"remote-ai-denied-before-enqueue");
                const auto resultRoundTrip = [&](const std::wstring& expectedOut, const std::wstring& expectedErr,
                                                 const std::wstring& line = L"version")
                {
                    if (!SendTestJson(okSock, knremote::MakeObject(L"command-submit", L"c-output", L"\"line\":" + knremote::Quote(line))) ||
                        WaitForSingleObject(server.JobReadyEvent(), 5000) != WAIT_OBJECT_0)
                    {
                        return false;
                    }
                    const auto job = server.TryPopJob();
                    if (!job || job->Line != line)
                    {
                        return false;
                    }
                    RemoteEngineResult result;
                    result.Stdout = expectedOut;
                    result.Stderr = expectedErr;
                    job->ResultPromise.set_value(std::move(result));
                    std::wstring actualOut;
                    std::wstring actualErr;
                    for (int64_t sequence = 0; sequence < 256; ++sequence)
                    {
                        std::wstring json;
                        std::wstring out;
                        std::wstring err;
                        int64_t receivedSequence = -1;
                        bool last = false;
                        if (!RecvAuthJson(okSock, &json, &recvError) ||
                            !knremote::GetStringField(json, L"stdout", &out) ||
                            !knremote::GetStringField(json, L"stderr", &err) ||
                            !knremote::GetNumberField(json, L"seq", &receivedSequence) || receivedSequence != sequence ||
                            !knremote::GetBoolField(json, L"last", &last))
                        {
                            return false;
                        }
                        actualOut += out;
                        actualErr += err;
                        if (last)
                        {
                            return actualOut == expectedOut && actualErr == expectedErr;
                        }
                    }
                    return false;
                };
                Check(&ctx, resultRoundTrip(std::wstring(256 * 1024, L'\x01'), std::wstring(256 * 1024, L'\x02')),
                    L"result-escaped-streams-fit-frames");
                Check(&ctx, resultRoundTrip(L"", std::wstring(1024 * 1024 + 17, L'x')),
                    L"result-stderr-spans-frames");
                Check(&ctx, resultRoundTrip(L"", L""), L"result-empty-streams-terminate");
                Check(&ctx, resultRoundTrip(L"policy read", L"", L"AI config policy status"),
                    L"remote-ai-query-after-denials");
                Check(&ctx, SendTestJson(okSock, knremote::MakeObject(L"command-submit", L"c-2", L"\"line\":\"version\"")),
                    L"queued-command-send");
                Check(&ctx, WaitForSingleObject(server.JobReadyEvent(), 5000) == WAIT_OBJECT_0, L"queued-command-arrived");
                Check(&ctx, SendTestJson(okSock, knremote::MakeObject(L"cancel", L"c-3", L"")), L"queued-cancel-send");
                std::wstring cancelledReply;
                std::wstring cancelledCode;
                const bool gotCancelled = RecvAuthJson(okSock, &cancelledReply, &recvError);
                knremote::GetStringField(cancelledReply, L"code", &cancelledCode);
                Check(&ctx, gotCancelled && cancelledCode == L"cancelled" && !server.TryPopJob(), L"queued-cancel-prevents-execution");
                Check(&ctx, SendTestJson(okSock, knremote::MakeObject(L"command-submit", L"c-4", L"\"line\":\"version\"")),
                    L"stop-queued-command-send");
                Check(&ctx, WaitForSingleObject(server.JobReadyEvent(), 5000) == WAIT_OBJECT_0, L"stop-queued-command-arrived");
                const ULONGLONG stopStart = GetTickCount64();
                server.Stop();
                Check(&ctx, GetTickCount64() - stopStart < 5000 && !server.TryPopJob(), L"stop-cancels-queue-without-engine-deadlock");
                knremote::CloseTcpGraceful(okSock, knremote::kCloseDrainMs);
            }
        }

        server.Stop();
        Check(&ctx, !server.IsRunning(), L"server-stop");
    }

    if (clientWsaStarted)
    {
        WSACleanup();
    }
    if (ctx.Failed != 0)
    {
        std::wcerr << L"[remote.selftest] failures=" << ctx.Failed << L"\n";
        return 1;
    }
    std::wcout << L"[remote.selftest] passed=" << ctx.Passed << L"\n";
    return 0;
}
