// The AI console accepts a narrower argument language than MCP and the debugger.
// Keep this pass independent of the device, symbols, session evidence and files.
// A result slot records the kind a successful step produces, never live records.
namespace ai_preflight
{
    using Keys = std::initializer_list<const wchar_t*>;

    static bool OneOf(const std::wstring& value, Keys choices)
    {
        return std::find(choices.begin(), choices.end(), value) != choices.end();
    }

    static bool PlainValue(const std::wstring& value)
    {
        return !value.empty() && value == TrimWhitespace(value) && value.front() != L'/' &&
            value.front() != L'-' && value.find(L'\t') == std::wstring::npos &&
            ValidateAiCapabilityScalarText(value, L"argument", nullptr);
    }

    struct Args
    {
        std::map<std::wstring, std::wstring> Values;

        bool Has(const wchar_t* key) const { return Values.count(key) != 0; }

        std::wstring Get(const wchar_t* key) const
        {
            auto it = Values.find(key);
            return it == Values.end() ? L"" : it->second;
        }

        size_t Count(Keys keys) const
        {
            return std::count_if(keys.begin(), keys.end(), [&](const wchar_t* k) { return Has(k); });
        }

        bool Read(const AiCapabilityStep& step)
        {
            const auto& json = step.ArgsJson;
            if (!IsAiCapabilityCatalogTool(step.Tool) || step.Tool == L"assistant.answer" ||
                !ValidateAiCapabilityToolArgKeys(step.Tool, json, nullptr)) { return false; }
            for (const auto& key : ExtractJsonObjectKeys(json))
            {
                if (key == L"fields")
                {
                    const auto fields = ExtractJsonStringArrayValues(json, key);
                    if (fields.empty()) { return false; }
                    for (const auto& field : fields)
                    {
                        if (!PlainValue(field)) { return false; }
                        const auto name = step.Tool == L"process.describe" ?
                            NormalizeAiCapabilityProcessField(field) : ToLower(field);
                        if ((step.Tool == L"process.describe" && !IsSupportedAiCapabilityProcessField(name)) ||
                            (name == L"all" && fields.size() != 1)) { return false; }
                    }
                    continue;
                }
                std::wstring value;
                if (!mcpjson::GetString(json, key, &value) || !PlainValue(value)) { return false; }
                // Do not accept string switches which an executor would silently ignore.
                if (OneOf(key, {L"exec", L"private", L"wx", L"pe", L"hiddenpte", L"dkom", L"summary",
                    L"apc", L"stacks", L"deep", L"annotate", L"verbose", L"headers", L"sections",
                    L"mismatch", L"disk", L"iat", L"prologue", L"suspicious", L"domains", L"warnings"}))
                {
                    if (step.Tool == L"kpage.list" || !OneOf(value, {L"true", L"false"})) { return false; }
                }
                if (OneOf(key, {L"pid", L"limit"}) || (step.Tool == L"symbol.search" && key == L"max"))
                {
                    uint64_t n = 0;
                    if (!commandinput::ParseDigits(value, 10, &n) || !n || n > 0xffffffffull) { return false; }
                    if (step.Tool == L"token.inspect" && key == L"limit" && n > 4096) { return false; }
                }
                // Do not let an explicit network or device path trigger a file access.
                if ((OneOf(key, {L"path", L"file", L"snapshot", L"old", L"new"}) ||
                    (key == L"source" && step.Tool == L"snapshot.show")) &&
                    value.front() == L'\\') { return false; }
                Values.emplace(key, value);
            }
            return true;
        }
    };

    static bool ProcessStep(const AiCapabilityStep& step, const Args& args, const DebuggerState& state,
        const std::vector<bool>& processes, bool& producesProcesses)
    {
        const auto& tool = step.Tool;
        const bool triage = tool == L"vad.list" || tool == L"threads.list";
        const bool direct = tool == L"type.describe" && (args.Has(L"address") || args.Has(L"eprocess"));
        const auto selectors = args.Count({L"pid", L"image", L"process", L"name", L"eprocess", L"address"});
        if (args.Count({L"image", L"process", L"name"}) > 1 || (direct && selectors != 1)) { return false; }
        if (args.Has(L"source"))
        {
            size_t index = 0;
            const auto source = args.Get(L"source");
            if (selectors || !TryParseAiCapabilitySourceIndex(source, &index) ||
                source != L"$" + std::to_wstring(index) || index >= processes.size() || !processes[index])
            {
                return false;
            }
        }
        else if (triage && !selectors && (processes.empty() || !processes.back())) { return false; }

        AiCapabilityProcessFilter filter{};
        if (!ParseAiCapabilityProcessFilter(step.ArgsJson, state, &filter, nullptr) ||
            (triage && !ValidateAiCapabilityTriageArgs(step.ArgsJson, nullptr))) { return false; }
        if (tool == L"vad.list")
        {
            const auto mode = ToLower(args.Get(L"mode"));
            if (!OneOf(mode, {L"", L"list", L"scan", L"modules"}) ||
                (mode == L"modules" && args.Count({L"exec", L"private", L"wx", L"pe", L"hiddenpte", L"dkom"})))
            {
                return false;
            }
        }
        producesProcesses = !direct;
        return true;
    }

    static bool TiQuery(const Args& args)
    {
        auto action = ToLower(args.Get(L"action"));
        const auto by = args.Count({L"pid", L"task"});
        const auto filters = by + args.Count({L"pattern", L"count"});
        if (action.empty()) { action = args.Has(L"pattern") ? L"grep" : by ? L"by" : L"recent"; }
        if (action == L"stats") { return !filters; }
        if (action == L"by") { return by == 1 && filters == 1; }
        if (action == L"grep") { return args.Has(L"pattern") && filters == 1; }
        uint64_t n = 0;
        return action == L"recent" && (!filters || (filters == 1 && args.Has(L"count") &&
            commandinput::ParseDigits(args.Get(L"count"), 10, &n) && n && n <= 5000));
    }

    static bool PoolFind(const Args& args, uint32_t base)
    {
        if (args.Count({L"addr", L"address"}) > 1 ||
            (!args.Count({L"tag", L"min", L"max", L"addr", L"address"}) && args.Get(L"wx") != L"true") ||
            !OneOf(ToLower(args.Get(L"paged")), {L"", L"any", L"all", L"paged", L"nonpaged", L"true", L"false"}))
        {
            return false;
        }
        uint64_t low = 0, high = 0, address = 0;
        return (!args.Has(L"min") || ParseUnsigned(args.Get(L"min"), base, &low)) &&
            (!args.Has(L"max") || (ParseUnsigned(args.Get(L"max"), base, &high) && high >= low)) &&
            (!args.Has(L"addr") || ParseUnsigned(args.Get(L"addr"), base, &address)) &&
            (!args.Has(L"address") || ParseUnsigned(args.Get(L"address"), base, &address));
    }

    static bool MemoryStep(const std::wstring& tool, const Args& args, uint32_t base)
    {
        if (args.Count({L"width", L"unit"}) > 1 ||
            args.Count({L"process", L"pid", L"cr3", L"dtb", L"directory_table_base"}) > 1) { return false; }
        const auto width = args.Has(L"unit") ? args.Get(L"unit") : args.Get(L"width");
        const bool pointers = tool == L"memory.read_pointers";
        if (pointers ? !OneOf(width, {L"", L"4", L"d", L"dword", L"8", L"q", L"qword", L"pointer"}) :
            !MemoryReadWidthToken(width, true)) { return false; }
        const bool read = pointers || tool == L"memory.read_virtual" || tool == L"memory.read_physical";
        const uint64_t bytes = OneOf(width, {L"8", L"q", L"qword", L"pointer"}) || (pointers && width.empty()) ? 8 :
            OneOf(width, {L"4", L"d", L"dword"}) ? 4 : OneOf(width, {L"2", L"w"}) ? 2 : 1;
        bool sized = false;
        for (const auto* key : {L"count", L"length", L"len", L"range", L"size"})
        {
            if (!args.Has(key)) { continue; }
            uint64_t n = 0;
            if (sized || !ParseUnsigned(args.Get(key), base, &n) || !n ||
                n > KNDBG_MAX_TRANSFER_SIZE / (read ? bytes : 1)) { return false; }
            sized = true;
        }
        if (tool == L"memory.compare")
        {
            return sized && args.Count({L"address1", L"a", L"va1", L"symbol1"}) == 1 &&
                args.Count({L"address2", L"b", L"va2", L"symbol2"}) == 1;
        }
        if (tool == L"memory.read_physical")
        {
            return args.Count({L"physical_address", L"address", L"phys"}) == 1;
        }
        if (args.Count({L"address", L"va", L"symbol"}) != 1) { return false; }
        if (tool == L"memory.search") { return sized && args.Count({L"value", L"values", L"pattern"}) == 1; }
        return read || tool == L"memory.probe" || tool == L"memory.translate";
    }

    static bool Step(const AiCapabilityStep& step, const DebuggerState& state,
        const std::vector<bool>& processes, bool& producesProcesses)
    {
        Args args;
        if (!args.Read(step)) { return false; }
        const auto& tool = step.Tool;
        // These handlers parse the displayed digits again in the debugger radix.
        // Check that conversion too, before a narrower limit can wrap to zero.
        if (args.Has(L"limit") && OneOf(tool, {L"module.integrity", L"driver.integrity",
            L"pool.scan_pe", L"pool.find", L"snapshot.diff"}))
        {
            uint32_t limit = 0;
            if (!ParseIntegrityLimitOption(args.Get(L"limit"), state.NumberBase, &limit, nullptr) || !limit)
            {
                return false;
            }
        }
        if (OneOf(tool, {L"process.find", L"process.describe", L"type.describe", L"vad.list", L"threads.list"}))
        {
            return ProcessStep(step, args, state, processes, producesProcesses);
        }
        if (OneOf(tool, {L"timeline.query", L"timeline.export", L"timeline.reconcile", L"graph.query"}))
        {
            std::vector<std::wstring> filters;
            return args.Count({L"path", L"snapshot"}) <= 1 &&
                AppendAiTimelineCommonFilterArgs(step, tool == L"graph.query", tool, &filters, nullptr);
        }
        if (tool == L"ti.query") { return TiQuery(args); }
        if (tool.rfind(L"memory.", 0) == 0) { return MemoryStep(tool, args, state.NumberBase); }

        const auto scope = ToLower(args.Get(L"scope"));
        if (tool == L"callbacks.list")
        {
            return args.Count({L"module", L"driver"}) <= 1 &&
                IsCallbackScopeName(NormalizeAiCapabilityCallbackScope(scope));
        }
        if (tool == L"wfp.list")
        {
            auto target = WfpScanner::Scope::Callouts;
            const auto filters = args.Count({L"module", L"provider"});
            return (scope.empty() || ResolveWfpScope(scope, &target)) && filters <= 1 &&
                (!args.Has(L"layer") || target == WfpScanner::Scope::Filters) &&
                (!filters || target == WfpScanner::Scope::Filters || target == WfpScanner::Scope::Callouts);
        }
        if (tool == L"alpc.list") { return OneOf(scope, {L"", L"ports", L"connections"}); }
        if (tool == L"nmi.list") { return scope.empty() || scope == L"callbacks"; }
        if (tool == L"mapper.list") { return OneOf(scope, {L"", L"all", L"unloaded", L"piddb", L"cihash", L"hash"}); }
        if (tool == L"wnf.list") { return OneOf(scope, {L"", L"instances", L"candidates", L"lists"}); }
        if (tool == L"fwtable.list")
        {
            return OneOf(scope, {L"", L"provider", L"providers"}) &&
                args.Count({L"module", L"provider", L"signature"}) <= 1 &&
                (scope != L"provider" || args.Count({L"provider", L"signature"}) == 1);
        }
        if (tool == L"wnf.decode")
        {
            uint64_t hash = 0;
            return args.Count({L"hash", L"state", L"state_name"}) == 1 &&
                ParseUnsigned(args.Values.begin()->second, state.NumberBase, &hash);
        }
        if (tool == L"pool.scan_pe" || tool == L"pool.find")
        {
            uint32_t tag = 0;
            return (!args.Has(L"tag") || ParsePoolTagText(args.Get(L"tag"), &tag)) &&
                (tool == L"pool.scan_pe" || PoolFind(args, state.NumberBase));
        }
        if (tool == L"symbol.search")
        {
            uint64_t limit = 0;
            const auto limits = args.Count({L"limit", L"max"});
            return args.Count({L"mask", L"pattern", L"symbol"}) == 1 && !args.Has(L"module") &&
                (!limits || (limits == 1 && ParseUnsigned(args.Has(L"max") ? args.Get(L"max") : args.Get(L"limit"),
                    state.NumberBase, &limit) && limit && limit <= 100000));
        }
        if (tool == L"minifilter.list") { return args.Count({L"filter", L"name"}) <= 1; }
        if (tool == L"token.inspect")
        {
            if (args.Count({L"pid", L"image", L"eprocess"}) > 1) { return false; }
            // The command takes one positional argument and infers its kind.
            if (args.Has(L"image"))
            {
                return ClassifyProcessSpecifier(args.Get(L"image"), 0, nullptr, nullptr) == ProcessSpecifierKind::Image;
            }
            return !args.Has(L"eprocess") ||
                ClassifyProcessSpecifier(args.Get(L"eprocess"), 0, nullptr, nullptr) == ProcessSpecifierKind::Eprocess;
        }
        if (tool == L"module.integrity") { return args.Count({L"module", L"name", L"target"}) <= 1; }
        if (tool == L"driver.integrity") { return args.Count({L"driver", L"name", L"target"}) <= 1; }
        if (tool == L"driver.object") { return args.Count({L"driver", L"name", L"target", L"address"}) == 1; }
        if (tool == L"device.stack") { return args.Count({L"address", L"va", L"device"}) == 1; }
        if (tool == L"handles.list") { return !args.Has(L"target") && !args.Has(L"limit"); }
        if (tool == L"dump.analyze")
        {
            return args.Count({L"path", L"file"}) == 1 &&
                !IsHelpToken(args.Get(args.Has(L"path") ? L"path" : L"file"));
        }
        if (tool == L"hunt.run") { return OneOf(ToLower(args.Get(L"mode")), {L"", L"quick", L"deep"}); }
        if (tool == L"snapshot.show") { return args.Count({L"source", L"path"}) <= 1; }
        if (tool == L"snapshot.diff")
        {
            // The console reserves this first positional argument for a live capture.
            return args.Has(L"old") == args.Has(L"new") && ToLower(args.Get(L"old")) != L"baseline" &&
                OneOf(ToLower(args.Get(L"risk")), {L"", L"high", L"all"});
        }
        if (tool == L"payload.inspect" || tool == L"address.inspect")
        {
            return args.Count({L"address", L"va", L"symbol"}) == 1;
        }
        // The remaining tools accept no arguments or only a single optional name/limit.
        return args.Values.empty() || OneOf(tool, {L"snapshot.capture", L"payload.scan", L"kpage.list"});
    }

    static bool Validate(const AiCapabilityPlan& plan, const DebuggerState& state, std::wstring& error)
    {
        if ((plan.Source != AiCapabilitySource::Model && plan.Source != AiCapabilitySource::Playbook) ||
            plan.Steps.empty() || plan.Steps.size() > 6)
        {
            error = L"invalid tool plan source or size";
            return false;
        }
        std::vector<bool> processes;
        for (const auto& step : plan.Steps)
        {
            bool producesProcesses = false;
            if (!Step(step, state, processes, producesProcesses))
            {
                error = L"step " + std::to_wstring(processes.size() + 1) + L" has invalid arguments or a process reference";
                return false;
            }
            processes.push_back(producesProcesses);
        }
        return true;
    }
}

static bool PreflightAiTools(const AiCapabilityPlan& plan, const DebuggerState& state, AiPlanState& session)
{
    std::wstring error;
    if (ai_preflight::Validate(plan, state, error)) { return true; }
    std::wcerr << L"ai tool plan rejected: " << error << L"\n";
    WriteAiTranscriptEvent(session, L"ai_tool_plan_rejected", error, L"");
    return false;
}
