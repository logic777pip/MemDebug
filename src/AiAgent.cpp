#include "AiAgent.h"
#include "HttpClient.h"
#include "JsonUtil.h"
#include "MemoryTypes.h"

#include <Windows.h>
#include <ShlObj.h>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <cstdio>

#pragma comment(lib, "Shell32.lib")

namespace {
std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), w.data(), n);
    return w;
}
std::string WideToUtf8(const std::wstring& s) {
    if (s.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    std::string out(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), out.data(), n, nullptr, nullptr);
    return out;
}
std::string HexAddr(uintptr_t a) {
    std::ostringstream oss;
    oss << "0x" << std::hex << std::uppercase << a;
    return oss.str();
}
ScanValueType ParseType(const std::string& t) {
    std::string s = t;
    std::transform(s.begin(), s.end(), s.begin(), ::tolower);
    if (s == "i8" || s == "int8" || s == "byte" || s == "1") return ScanValueType::Int8;
    if (s == "i16" || s == "int16" || s == "2") return ScanValueType::Int16;
    if (s == "i32" || s == "int32" || s == "4" || s == "int") return ScanValueType::Int32;
    if (s == "i64" || s == "int64" || s == "8" || s == "long") return ScanValueType::Int64;
    if (s == "float" || s == "f32") return ScanValueType::Float;
    if (s == "double" || s == "f64") return ScanValueType::Double;
    if (s == "bytes" || s == "aob" || s == "hex") return ScanValueType::Bytes;
    return ScanValueType::Int32;
}
ScanCompareType ParseCompare(const std::string& t) {
    std::string s = t;
    std::transform(s.begin(), s.end(), s.begin(), ::tolower);
    if (s == "exact" || s == "eq" || s == "==") return ScanCompareType::Exact;
    if (s == "bigger" || s == "gt" || s == ">") return ScanCompareType::Bigger;
    if (s == "smaller" || s == "lt" || s == "<") return ScanCompareType::Smaller;
    if (s == "between" || s == "range") return ScanCompareType::Between;
    if (s == "unknown" || s == "unknown_initial") return ScanCompareType::UnknownInitial;
    if (s == "changed") return ScanCompareType::Changed;
    if (s == "unchanged") return ScanCompareType::Unchanged;
    if (s == "increased") return ScanCompareType::Increased;
    if (s == "decreased") return ScanCompareType::Decreased;
    return ScanCompareType::Exact;
}
uintptr_t ParseAddr(const std::string& text, IAiMemoryHost& host) {
    std::string t = text;
    while (!t.empty() && isspace((unsigned char)t.front())) t.erase(t.begin());
    auto plus = t.find('+');
    if (plus != std::string::npos) {
        std::string mod = t.substr(0, plus);
        std::string off = t.substr(plus + 1);
        while (!mod.empty() && isspace((unsigned char)mod.back())) mod.pop_back();
        uintptr_t offset = 0;
        try { offset = (uintptr_t)std::stoull(off, nullptr, 0); } catch (...) { return 0; }
        for (const auto& m : host.Modules()) {
            if (_stricmp(WideToUtf8(m.name).c_str(), mod.c_str()) == 0) return m.base + offset;
        }
        return 0;
    }
    try { return (uintptr_t)std::stoull(t, nullptr, 0); } catch (...) { return 0; }
}
std::string DefaultSystemPrompt() {
    return
        "You are MemDebug AI assistant embedded in a local Windows memory debugger "
        "similar to Cheat Engine. You help the user debug THEIR OWN processes.\n"
        "You can call tools to inspect/read/write/scan memory, inject DLL/shellcode, and install/remove hooks on the currently attached process for local debugging.\n"
        "Rules:\n"
        "1) Prefer tools over guessing addresses/values.\n"
        "2) Before write/scan/inject/hook, confirm process is attached via get_status.\n"
        "3) Keep writes/hooks minimal and explain what you changed.\n"
        "4) For scans, start with exact value when known; use next_scan to narrow.\n"
        "5) Addresses may be hex (0x...) or module+offset (game.exe+1234).\n"
        "6) Injection/hooks need matching architecture (prefer x64-x64).\n7) Inline hook detour shellcode should be position-independent; trampoline continues original code.\n8) Only operate on user-owned debug targets. Respond concisely in the user's language.\n";
}
} // namespace

std::wstring AiConfig::configPathW() const {
    wchar_t path[MAX_PATH] = {};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_APPDATA, nullptr, 0, path))) {
        std::wstring dir = std::wstring(path) + L"\\MemDebug";
        CreateDirectoryW(dir.c_str(), nullptr);
        return dir + L"\\ai_config.ini";
    }
    return L"ai_config.ini";
}

bool AiConfig::Load() {
    std::ifstream in(configPathW().c_str());
    if (!in) return false;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#' || line[0] == ';') continue;
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = line.substr(0, eq);
        std::string v = line.substr(eq + 1);
        while (!k.empty() && isspace((unsigned char)k.back())) k.pop_back();
        while (!v.empty() && (v.back()=='\r' || v.back()=='\n')) v.pop_back();
        if (k == "base_url") baseUrl = v;
        else if (k == "api_key") apiKey = v;
        else if (k == "model") model = v;
        else if (k == "system_prompt") systemPrompt = v;
        else if (k == "temperature") temperature = std::atof(v.c_str());
        else if (k == "max_tokens") maxTokens = std::atoi(v.c_str());
        else if (k == "timeout_ms") timeoutMs = std::atoi(v.c_str());
    }
    return true;
}

bool AiConfig::Save() const {
    std::ofstream out(configPathW().c_str(), std::ios::binary);
    if (!out) return false;
    out << "base_url=" << baseUrl << "\n";
    out << "api_key=" << apiKey << "\n";
    out << "model=" << model << "\n";
    out << "system_prompt=" << systemPrompt << "\n";
    out << "temperature=" << temperature << "\n";
    out << "max_tokens=" << maxTokens << "\n";
    out << "timeout_ms=" << timeoutMs << "\n";
    return true;
}

std::string AiConfig::ChatCompletionsUrl() const {
    std::string base = baseUrl;
    while (!base.empty() && (base.back() == '/' || base.back() == '\\')) base.pop_back();
    // accept either .../v1 or full .../v1/chat/completions
    if (base.find("/chat/completions") != std::string::npos) return base;
    return base + "/chat/completions";
}

AiAgent::AiAgent(IAiMemoryHost& host) : host_(host) {
    config_.Load();
    if (config_.systemPrompt.empty()) config_.systemPrompt = DefaultSystemPrompt();
}

void AiAgent::ClearHistory() {
    history_.clear();
}

std::string AiAgent::ToolsJsonSchema() {
    // OpenAI tools array
    return R"([
{"type":"function","function":{"name":"get_status","description":"Get attached process status and current memory view address.","parameters":{"type":"object","properties":{}}}},
{"type":"function","function":{"name":"list_modules","description":"List loaded modules with base address and size.","parameters":{"type":"object","properties":{"limit":{"type":"integer"}}}}},
{"type":"function","function":{"name":"read_memory","description":"Read memory at address. Use type (i8/i16/i32/i64/float/double/bytes) or raw size.","parameters":{"type":"object","properties":{"address":{"type":"string"},"type":{"type":"string"},"size":{"type":"integer"}},"required":["address"]}}},
{"type":"function","function":{"name":"write_memory","description":"Write a value to memory.","parameters":{"type":"object","properties":{"address":{"type":"string"},"type":{"type":"string"},"value":{"type":"string"}},"required":["address","type","value"]}}},
{"type":"function","function":{"name":"goto_address","description":"Set memory view to address and return hex dump summary.","parameters":{"type":"object","properties":{"address":{"type":"string"},"size":{"type":"integer"}},"required":["address"]}}},
{"type":"function","function":{"name":"first_scan","description":"Start a value scan. compare: exact/bigger/smaller/between/unknown/changed/unchanged/increased/decreased.","parameters":{"type":"object","properties":{"type":{"type":"string"},"compare":{"type":"string"},"value":{"type":"string"},"value2":{"type":"string"}},"required":["type","compare"]}}},
{"type":"function","function":{"name":"next_scan","description":"Filter previous scan results.","parameters":{"type":"object","properties":{"compare":{"type":"string"},"value":{"type":"string"},"value2":{"type":"string"}},"required":["compare"]}}},
{"type":"function","function":{"name":"new_scan","description":"Reset scan results.","parameters":{"type":"object","properties":{}}}},
{"type":"function","function":{"name":"list_scan_results","description":"List scan results (capped).","parameters":{"type":"object","properties":{"limit":{"type":"integer"},"offset":{"type":"integer"}}}}},
{"type":"function","function":{"name":"add_address","description":"Add address to watch list.","parameters":{"type":"object","properties":{"address":{"type":"string"},"type":{"type":"string"},"description":{"type":"string"}},"required":["address"]}}},
{"type":"function","function":{"name":"list_addresses","description":"List watched addresses and current values.","parameters":{"type":"object","properties":{}}}},
{"type":"function","function":{"name":"set_freeze","description":"Freeze or unfreeze a watched address by index.","parameters":{"type":"object","properties":{"index":{"type":"integer"},"freeze":{"type":"boolean"}},"required":["index","freeze"]}}},
{"type":"function","function":{"name":"remote_alloc","description":"VirtualAllocEx in target. protect: r/rw/rx/rwx.","parameters":{"type":"object","properties":{"size":{"type":"integer"},"protect":{"type":"string"}},"required":["size"]}}},
{"type":"function","function":{"name":"remote_free","description":"VirtualFreeEx address previously allocated.","parameters":{"type":"object","properties":{"address":{"type":"string"}},"required":["address"]}}},
{"type":"function","function":{"name":"inject_dll","description":"Inject a DLL via remote LoadLibraryW. path must be absolute and same bitness.","parameters":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}}},
{"type":"function","function":{"name":"inject_shellcode","description":"Allocate RWX, write hex shellcode, optionally CreateRemoteThread.","parameters":{"type":"object","properties":{"hex":{"type":"string"},"run":{"type":"boolean"},"wait_ms":{"type":"integer"}},"required":["hex"]}}},
{"type":"function","function":{"name":"create_remote_thread","description":"CreateRemoteThread at start address with optional parameter.","parameters":{"type":"object","properties":{"address":{"type":"string"},"parameter":{"type":"string"},"wait_ms":{"type":"integer"}},"required":["address"]}}},
{"type":"function","function":{"name":"install_inline_hook","description":"Install inline JMP hook. detour_hex runs then jumps trampoline if append_trampoline_jump true.","parameters":{"type":"object","properties":{"target":{"type":"string"},"detour_hex":{"type":"string"},"name":{"type":"string"},"stolen_bytes":{"type":"integer"},"append_trampoline_jump":{"type":"boolean"}},"required":["target","detour_hex"]}}},
{"type":"function","function":{"name":"install_jump_hook","description":"Patch target with absolute jump to existing remote detour address; builds trampoline.","parameters":{"type":"object","properties":{"target":{"type":"string"},"detour":{"type":"string"},"name":{"type":"string"},"stolen_bytes":{"type":"integer"}},"required":["target","detour"]}}},
{"type":"function","function":{"name":"patch_bytes","description":"Patch bytes and track for restore.","parameters":{"type":"object","properties":{"address":{"type":"string"},"hex":{"type":"string"},"name":{"type":"string"}},"required":["address","hex"]}}},
{"type":"function","function":{"name":"nop_bytes","description":"NOP a range and track for restore.","parameters":{"type":"object","properties":{"address":{"type":"string"},"count":{"type":"integer"},"name":{"type":"string"}},"required":["address","count"]}}},
{"type":"function","function":{"name":"remove_hook","description":"Restore original bytes and free owned caves by hook id.","parameters":{"type":"object","properties":{"id":{"type":"integer"}},"required":["id"]}}},
{"type":"function","function":{"name":"remove_all_hooks","description":"Remove all tracked hooks/patches.","parameters":{"type":"object","properties":{}}}},
{"type":"function","function":{"name":"list_hooks","description":"List active tracked hooks/patches.","parameters":{"type":"object","properties":{}}}}
])";
}

std::string AiAgent::DispatchTool(const AiToolCall& call) {
    return host_.ExecuteOnUiThread([&]() -> std::string {
        jsonutil::Value args;
        try {
            if (!call.argumentsJson.empty()) args = jsonutil::Parse(call.argumentsJson);
        } catch (...) {
            return "{\"ok\":false,\"error\":\"invalid tool arguments json\"}";
        }

        auto str = [&](const char* k, const std::string& def = {}) -> std::string {
            const auto& v = args[k];
            if (v.IsString() || v.IsNumber() || v.IsBool()) return v.asString();
            return def;
        };
        auto num = [&](const char* k, double def = 0) -> double {
            const auto& v = args[k];
            return v.IsNumber() ? v.asNumber(def) : def;
        };
        auto boolean = [&](const char* k, bool def = false) -> bool {
            const auto& v = args[k];
            if (v.IsBool()) return v.asBool(def);
            if (v.IsString()) return v.asString() == "true" || v.asString() == "1";
            return def;
        };

        std::ostringstream out;
        out << std::boolalpha;

        if (call.name == "get_status") {
            out << "{\"ok\":true,\"attached\":" << host_.IsAttached()
                << ",\"pid\":" << host_.AttachedPid()
                << ",\"name\":" << jsonutil::Quote(WideToUtf8(host_.AttachedName()))
                << ",\"view_address\":" << jsonutil::Quote(HexAddr(host_.ViewAddress()))
                << ",\"scan_results\":" << host_.Scanner().ResultCount()
                << ",\"address_list\":" << host_.AddressList().size()
                << "}";
            return out.str();
        }

        if (call.name == "list_modules") {
            host_.Modules() = host_.Process().EnumerateModules();
            int limit = (int)num("limit", 50);
            if (limit <= 0) limit = 50;
            out << "{\"ok\":true,\"modules\":[";
            int n = 0;
            for (const auto& m : host_.Modules()) {
                if (n >= limit) break;
                if (n) out << ',';
                out << "{\"name\":" << jsonutil::Quote(WideToUtf8(m.name))
                    << ",\"base\":" << jsonutil::Quote(HexAddr(m.base))
                    << ",\"size\":" << m.size << "}";
                ++n;
            }
            out << "],\"total\":" << host_.Modules().size() << "}";
            host_.RequestUiRefresh();
            return out.str();
        }

        if (call.name == "read_memory") {
            if (!host_.IsAttached()) return "{\"ok\":false,\"error\":\"no process attached\"}";
            uintptr_t addr = ParseAddr(str("address"), host_);
            std::string typeStr = str("type", "i32");
            ScanValueType type = ParseType(typeStr);
            size_t size = (size_t)num("size", 0);
            if (size == 0) size = MemoryScanner::ValueSize(type, 16);
            if (size > 4096) size = 4096;
            auto bytes = host_.Process().ReadBytes(addr, size);
            if (bytes.empty()) {
                return "{\"ok\":false,\"error\":\"read failed: " +
                       jsonutil::Escape(WideToUtf8(host_.Process().FormatLastError())) + "\"}";
            }
            std::string formatted = MemoryScanner::FormatValue(type, bytes);
            // also hex
            std::ostringstream hex;
            for (size_t i = 0; i < bytes.size(); ++i) {
                if (i) hex << ' ';
                char b[4];
                std::snprintf(b, sizeof(b), "%02X", bytes[i]);
                hex << b;
            }
            out << "{\"ok\":true,\"address\":" << jsonutil::Quote(HexAddr(addr))
                << ",\"type\":" << jsonutil::Quote(typeStr)
                << ",\"value\":" << jsonutil::Quote(formatted)
                << ",\"hex\":" << jsonutil::Quote(hex.str())
                << ",\"size\":" << bytes.size() << "}";
            return out.str();
        }

        if (call.name == "write_memory") {
            if (!host_.IsAttached()) return "{\"ok\":false,\"error\":\"no process attached\"}";
            uintptr_t addr = ParseAddr(str("address"), host_);
            ScanValueType type = ParseType(str("type", "i32"));
            std::string value = str("value");
            std::vector<uint8_t> bytes;
            if (!MemoryScanner::ParseValue(type, value, bytes)) {
                return "{\"ok\":false,\"error\":\"invalid value for type\"}";
            }
            if (!host_.Process().WriteBytes(addr, bytes)) {
                return "{\"ok\":false,\"error\":\"write failed: " +
                       jsonutil::Escape(WideToUtf8(host_.Process().FormatLastError())) + "\"}";
            }
            host_.SetViewAddress(addr);
            host_.RequestUiRefresh();
            out << "{\"ok\":true,\"address\":" << jsonutil::Quote(HexAddr(addr))
                << ",\"value\":" << jsonutil::Quote(value) << "}";
            return out.str();
        }

        if (call.name == "goto_address") {
            if (!host_.IsAttached()) return "{\"ok\":false,\"error\":\"no process attached\"}";
            uintptr_t addr = ParseAddr(str("address"), host_);
            size_t size = (size_t)num("size", 64);
            if (size < 16) size = 16;
            if (size > 512) size = 512;
            host_.SetViewAddress(addr);
            auto bytes = host_.Process().ReadBytes(addr, size);
            std::ostringstream hex;
            for (size_t i = 0; i < bytes.size(); ++i) {
                if (i) hex << (i % 16 == 0 ? "\n" : " ");
                char b[4];
                std::snprintf(b, sizeof(b), "%02X", bytes.empty() ? 0 : bytes[i]);
                if (!bytes.empty()) hex << b;
            }
            host_.RequestUiRefresh();
            out << "{\"ok\":true,\"address\":" << jsonutil::Quote(HexAddr(addr))
                << ",\"bytes_read\":" << bytes.size()
                << ",\"hex\":" << jsonutil::Quote(hex.str()) << "}";
            return out.str();
        }

        if (call.name == "first_scan") {
            if (!host_.IsAttached()) return "{\"ok\":false,\"error\":\"no process attached\"}";
            ScanValueType type = ParseType(str("type", "i32"));
            ScanCompareType cmp = ParseCompare(str("compare", "exact"));
            std::string v1 = str("value");
            std::string v2 = str("value2");
            bool ok = host_.Scanner().FirstScan(type, cmp, v1, v2, nullptr);
            host_.RequestUiRefresh();
            if (!ok) return "{\"ok\":false,\"error\":\"first_scan failed (check values)\"}";
            out << "{\"ok\":true,\"results\":" << host_.Scanner().ResultCount() << "}";
            return out.str();
        }

        if (call.name == "next_scan") {
            if (!host_.IsAttached()) return "{\"ok\":false,\"error\":\"no process attached\"}";
            if (!host_.Scanner().ScannedOnce()) return "{\"ok\":false,\"error\":\"no previous scan\"}";
            ScanCompareType cmp = ParseCompare(str("compare", "exact"));
            std::string v1 = str("value");
            std::string v2 = str("value2");
            bool ok = host_.Scanner().NextScan(cmp, v1, v2, nullptr);
            host_.RequestUiRefresh();
            if (!ok) return "{\"ok\":false,\"error\":\"next_scan failed\"}";
            out << "{\"ok\":true,\"results\":" << host_.Scanner().ResultCount() << "}";
            return out.str();
        }

        if (call.name == "new_scan") {
            host_.Scanner().Reset();
            host_.RequestUiRefresh();
            return "{\"ok\":true}";
        }

        if (call.name == "list_scan_results") {
            int limit = (int)num("limit", 30);
            int offset = (int)num("offset", 0);
            if (limit <= 0) limit = 30;
            if (limit > 200) limit = 200;
            if (offset < 0) offset = 0;
            const auto& results = host_.Scanner().Results();
            out << "{\"ok\":true,\"total\":" << results.size() << ",\"items\":[";
            int n = 0;
            for (int i = offset; i < (int)results.size() && n < limit; ++i, ++n) {
                if (n) out << ',';
                out << "{\"address\":" << jsonutil::Quote(HexAddr(results[i].address))
                    << ",\"value\":" << jsonutil::Quote(MemoryScanner::FormatValue(host_.Scanner().ValueType(), results[i].current))
                    << ",\"previous\":" << jsonutil::Quote(MemoryScanner::FormatValue(host_.Scanner().ValueType(), results[i].previous))
                    << "}";
            }
            out << "]}";
            return out.str();
        }

        if (call.name == "add_address") {
            if (!host_.IsAttached()) return "{\"ok\":false,\"error\":\"no process attached\"}";
            AddressEntry e;
            e.address = ParseAddr(str("address"), host_);
            e.type = ParseType(str("type", "i32"));
            e.description = Utf8ToWide(str("description", "AI"));
            e.freeze = false;
            host_.AddressList().push_back(e);
            host_.RequestUiRefresh();
            out << "{\"ok\":true,\"index\":" << (host_.AddressList().size() - 1)
                << ",\"address\":" << jsonutil::Quote(HexAddr(e.address)) << "}";
            return out.str();
        }

        if (call.name == "list_addresses") {
            out << "{\"ok\":true,\"items\":[";
            for (size_t i = 0; i < host_.AddressList().size(); ++i) {
                auto& e = host_.AddressList()[i];
                size_t sz = MemoryScanner::ValueSize(e.type, 16);
                auto bytes = host_.IsAttached() ? host_.Process().ReadBytes(e.address, sz) : std::vector<uint8_t>{};
                if (i) out << ',';
                out << "{\"index\":" << i
                    << ",\"description\":" << jsonutil::Quote(WideToUtf8(e.description))
                    << ",\"address\":" << jsonutil::Quote(HexAddr(e.address))
                    << ",\"value\":" << jsonutil::Quote(bytes.empty() ? "?" : MemoryScanner::FormatValue(e.type, bytes))
                    << ",\"freeze\":" << e.freeze << "}";
            }
            out << "]}";
            return out.str();
        }

        if (call.name == "set_freeze") {
            int index = (int)num("index", -1);
            bool freeze = boolean("freeze", false);
            if (index < 0 || index >= (int)host_.AddressList().size()) {
                return "{\"ok\":false,\"error\":\"index out of range\"}";
            }
            auto& e = host_.AddressList()[index];
            e.freeze = freeze;
            if (freeze) {
                size_t sz = MemoryScanner::ValueSize(e.type, 16);
                e.freezeValue = host_.Process().ReadBytes(e.address, sz);
            }
            host_.RequestUiRefresh();
            return "{\"ok\":true}";
        }
        if (call.name == "remote_alloc") {
            size_t size = (size_t)num("size", 0);
            DWORD prot = InjectHookManager::ParseProtect(str("protect", "rwx"));
            auto res = host_.Injector().RemoteAlloc(size, prot);
            host_.RequestUiRefresh();
            out << "{\"ok\":" << res.ok << ",\"address\":" << jsonutil::Quote(HexAddr(res.address))
                << ",\"message\":" << jsonutil::Quote(res.message) << "}";
            return out.str();
        }
        if (call.name == "remote_free") {
            uintptr_t addr = ParseAddr(str("address"), host_);
            auto res = host_.Injector().RemoteFree(addr);
            host_.RequestUiRefresh();
            out << "{\"ok\":" << res.ok << ",\"message\":" << jsonutil::Quote(res.message) << "}";
            return out.str();
        }
        if (call.name == "inject_dll") {
            std::string pathU = str("path");
            int n = MultiByteToWideChar(CP_UTF8, 0, pathU.c_str(), -1, nullptr, 0);
            std::wstring path(n > 0 ? n - 1 : 0, L'\0');
            if (n > 1) MultiByteToWideChar(CP_UTF8, 0, pathU.c_str(), -1, path.data(), n);
            auto res = host_.Injector().InjectDll(path);
            host_.Modules() = host_.Process().EnumerateModules();
            host_.RequestUiRefresh();
            out << "{\"ok\":" << res.ok << ",\"address\":" << jsonutil::Quote(HexAddr(res.address))
                << ",\"message\":" << jsonutil::Quote(res.message) << "}";
            return out.str();
        }
        if (call.name == "inject_shellcode") {
            std::vector<uint8_t> code;
            if (!InjectHookManager::ParseHexBytes(str("hex"), code)) {
                return "{\"ok\":false,\"error\":\"invalid shellcode hex\"}";
            }
            bool run = boolean("run", true);
            DWORD waitMs = (DWORD)num("wait_ms", 3000);
            auto res = host_.Injector().InjectShellcode(code, run, waitMs);
            host_.RequestUiRefresh();
            out << "{\"ok\":" << res.ok << ",\"address\":" << jsonutil::Quote(HexAddr(res.address))
                << ",\"thread_id\":" << res.threadId
                << ",\"exit_code\":" << res.exitCode
                << ",\"message\":" << jsonutil::Quote(res.message) << "}";
            return out.str();
        }
        if (call.name == "create_remote_thread") {
            uintptr_t addr = ParseAddr(str("address"), host_);
            uintptr_t param = 0;
            std::string ps = str("parameter");
            if (!ps.empty()) param = ParseAddr(ps, host_);
            DWORD waitMs = (DWORD)num("wait_ms", 0);
            auto res = host_.Injector().CreateRemoteThreadAt(addr, param, waitMs);
            host_.RequestUiRefresh();
            out << "{\"ok\":" << res.ok << ",\"address\":" << jsonutil::Quote(HexAddr(res.address))
                << ",\"thread_id\":" << res.threadId
                << ",\"exit_code\":" << res.exitCode
                << ",\"message\":" << jsonutil::Quote(res.message) << "}";
            return out.str();
        }
        if (call.name == "install_inline_hook") {
            uintptr_t target = ParseAddr(str("target"), host_);
            std::vector<uint8_t> detour;
            if (!InjectHookManager::ParseHexBytes(str("detour_hex"), detour)) {
                return "{\"ok\":false,\"error\":\"invalid detour_hex\"}";
            }
            size_t stolen = (size_t)num("stolen_bytes", 0);
            bool append = boolean("append_trampoline_jump", true);
            auto res = host_.Injector().InstallInlineHook(target, detour, str("name"), stolen, append);
            host_.RequestUiRefresh();
            out << "{\"ok\":" << res.ok << ",\"message\":" << jsonutil::Quote(res.message) << "}";
            return out.str();
        }
        if (call.name == "install_jump_hook") {
            uintptr_t target = ParseAddr(str("target"), host_);
            uintptr_t detour = ParseAddr(str("detour"), host_);
            size_t stolen = (size_t)num("stolen_bytes", 0);
            auto res = host_.Injector().InstallJumpHook(target, detour, str("name"), stolen);
            host_.RequestUiRefresh();
            out << "{\"ok\":" << res.ok << ",\"message\":" << jsonutil::Quote(res.message) << "}";
            return out.str();
        }
        if (call.name == "patch_bytes") {
            uintptr_t addr = ParseAddr(str("address"), host_);
            std::vector<uint8_t> bytes;
            if (!InjectHookManager::ParseHexBytes(str("hex"), bytes)) {
                return "{\"ok\":false,\"error\":\"invalid hex\"}";
            }
            auto res = host_.Injector().PatchBytes(addr, bytes, str("name"));
            host_.RequestUiRefresh();
            out << "{\"ok\":" << res.ok << ",\"message\":" << jsonutil::Quote(res.message) << "}";
            return out.str();
        }
        if (call.name == "nop_bytes") {
            uintptr_t addr = ParseAddr(str("address"), host_);
            size_t count = (size_t)num("count", 0);
            auto res = host_.Injector().NopBytes(addr, count, str("name"));
            host_.RequestUiRefresh();
            out << "{\"ok\":" << res.ok << ",\"message\":" << jsonutil::Quote(res.message) << "}";
            return out.str();
        }
        if (call.name == "remove_hook") {
            int id = (int)num("id", -1);
            auto res = host_.Injector().RemoveHook(id);
            host_.RequestUiRefresh();
            out << "{\"ok\":" << res.ok << ",\"message\":" << jsonutil::Quote(res.message) << "}";
            return out.str();
        }
        if (call.name == "remove_all_hooks") {
            auto res = host_.Injector().RemoveAllHooks();
            host_.RequestUiRefresh();
            out << "{\"ok\":" << res.ok << ",\"message\":" << jsonutil::Quote(res.message) << "}";
            return out.str();
        }
        if (call.name == "list_hooks") {
            out << "{\"ok\":true,\"hooks\":" << host_.Injector().ListHooksJson() << "}";
            return out.str();
        }

        return "{\"ok\":false,\"error\":\"unknown tool: " + jsonutil::Escape(call.name) + "\"}";

    });
}

std::string AiAgent::BuildRequestJson(bool withTools) const {
    std::ostringstream oss;
    oss << "{";
    oss << "\"model\":" << jsonutil::Quote(config_.model) << ",";
    oss << "\"temperature\":" << config_.temperature << ",";
    if (config_.maxTokens > 0) oss << "\"max_tokens\":" << config_.maxTokens << ",";
    oss << "\"messages\":[";
    // system
    oss << "{\"role\":\"system\",\"content\":" << jsonutil::Quote(config_.systemPrompt) << "}";
    for (const auto& m : history_) {
        oss << ",{\"role\":" << jsonutil::Quote(m.role);
        if (m.role == "tool") {
            oss << ",\"tool_call_id\":" << jsonutil::Quote(m.toolCallId);
            if (!m.name.empty()) oss << ",\"name\":" << jsonutil::Quote(m.name);
            oss << ",\"content\":" << jsonutil::Quote(m.content);
        } else if (m.role == "assistant" && !m.toolCallsJson.empty()) {
            oss << ",\"content\":" << (m.content.empty() ? "null" : jsonutil::Quote(m.content));
            oss << ",\"tool_calls\":" << m.toolCallsJson;
        } else {
            oss << ",\"content\":" << jsonutil::Quote(m.content);
        }
        oss << "}";
    }
    oss << "]";
    if (withTools) {
        oss << ",\"tools\":" << ToolsJsonSchema();
        oss << ",\"tool_choice\":\"auto\"";
    }
    oss << "}";
    return oss.str();
}

bool AiAgent::RunOnce(std::string& assistantText, std::vector<AiToolCall>& toolCalls, std::string& error) {
    assistantText.clear();
    toolCalls.clear();

    if (config_.baseUrl.empty() || config_.model.empty()) {
        error = "AI base URL / model is empty. Open AI Settings.";
        return false;
    }
    if (config_.apiKey.empty()) {
        error = "API key is empty. Open AI Settings.";
        return false;
    }

    std::map<std::string, std::string> headers;
    headers["Authorization"] = "Bearer " + config_.apiKey;
    // some gateways use api-key header; keep bearer as default

    auto resp = HttpClient::PostJson(config_.ChatCompletionsUrl(), BuildRequestJson(true), headers, config_.timeoutMs);
    if (!resp.error.empty()) {
        error = "HTTP error: " + resp.error;
        return false;
    }
    if (!resp.ok()) {
        error = "HTTP status " + std::to_string(resp.status) + ": " + resp.body.substr(0, 500);
        return false;
    }

    jsonutil::Value root;
    try {
        root = jsonutil::Parse(resp.body);
    } catch (const std::exception& ex) {
        error = std::string("JSON parse failed: ") + ex.what();
        return false;
    }

    if (!root["error"].IsNull()) {
        error = root["error"]["message"].asString();
        if (error.empty()) error = "API returned error";
        return false;
    }

    const auto& choices = root["choices"];
    if (!choices.IsArray() || choices.size() == 0) {
        error = "No choices in API response";
        return false;
    }
    const auto& msg = choices[0]["message"];
    assistantText = msg["content"].asString();

    const auto& tcs = msg["tool_calls"];
    if (tcs.IsArray()) {
        // rebuild tool_calls json for history fidelity
        // Use original substring if possible - fallback serialize names/args
        std::ostringstream tcJson;
        tcJson << "[";
        for (size_t i = 0; i < tcs.size(); ++i) {
            const auto& tc = tcs[i];
            AiToolCall c;
            c.id = tc["id"].asString();
            c.name = tc["function"]["name"].asString();
            c.argumentsJson = tc["function"]["arguments"].asString();
            toolCalls.push_back(c);
            if (i) tcJson << ',';
            tcJson << "{\"id\":" << jsonutil::Quote(c.id)
                   << ",\"type\":\"function\",\"function\":{\"name\":" << jsonutil::Quote(c.name)
                   << ",\"arguments\":" << jsonutil::Quote(c.argumentsJson) << "}}";
        }
        tcJson << "]";
        // store for history in caller via toolCalls; also pass through toolCallsJson by encoding in assistant message later
        // attach as temporary using assistantText side channel: put in first tool's id? Better return via toolCalls only and rebuild in Chat()
        if (!toolCalls.empty()) {
            // stash serialized tool calls in assistantText? No.
        }
        // We'll rebuild in Chat()
        static thread_local std::string lastToolCallsJson;
        lastToolCallsJson = tcJson.str();
        // Use a member? Add temp field - for simplicity store in toolCalls by packing into first call name prefix - bad.
        // Store in history builder in Chat using same rebuild.
    }
    return true;
}

std::string AiAgent::Chat(const std::string& userText,
                          std::string* errorOut,
                          const std::function<void(const std::string&)>& progress) {
    if (errorOut) errorOut->clear();
    history_.push_back({"user", userText, {}, {}, {}});

    const int maxRounds = 8;
    for (int round = 0; round < maxRounds; ++round) {
        if (progress) progress("Calling model... round " + std::to_string(round + 1));

        std::string assistantText;
        std::vector<AiToolCall> toolCalls;
        std::string error;
        if (!RunOnce(assistantText, toolCalls, error)) {
            if (errorOut) *errorOut = error;
            history_.pop_back(); // remove user? keep for context actually - keep
            return {};
        }

        // rebuild tool_calls json
        std::string toolCallsJson;
        if (!toolCalls.empty()) {
            std::ostringstream tcJson;
            tcJson << "[";
            for (size_t i = 0; i < toolCalls.size(); ++i) {
                if (i) tcJson << ',';
                tcJson << "{\"id\":" << jsonutil::Quote(toolCalls[i].id)
                       << ",\"type\":\"function\",\"function\":{\"name\":" << jsonutil::Quote(toolCalls[i].name)
                       << ",\"arguments\":" << jsonutil::Quote(toolCalls[i].argumentsJson) << "}}";
            }
            tcJson << "]";
            toolCallsJson = tcJson.str();
        }

        AiChatMessage am;
        am.role = "assistant";
        am.content = assistantText;
        am.toolCallsJson = toolCallsJson;
        history_.push_back(am);

        if (toolCalls.empty()) {
            return assistantText.empty() ? "(empty response)" : assistantText;
        }

        for (const auto& tc : toolCalls) {
            if (progress) progress("Tool: " + tc.name);
            std::string result = DispatchTool(tc);
            AiChatMessage tm;
            tm.role = "tool";
            tm.name = tc.name;
            tm.toolCallId = tc.id;
            tm.content = result;
            history_.push_back(tm);
        }
    }

    if (errorOut) *errorOut = "Tool-call loop limit reached";
    return "Tool-call loop limit reached. Partial work done; please continue.";
}
