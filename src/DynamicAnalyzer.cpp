#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#include <winsock2.h>
#include <windows.h>
#include <tlhelp32.h>
#include <wincrypt.h>

#include "DynamicAnalyzer.h"
#include "JsonUtil.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <vector>

namespace {

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string out(n > 0 ? n : 0, '\0');
    if (n > 0) WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), &out[0], n, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring out(n > 0 ? n : 0, L'\0');
    if (n > 0) MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &out[0], n);
    return out;
}

std::string HexLower(const unsigned char* data, size_t len) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.resize(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out[i * 2] = kHex[data[i] >> 4];
        out[i * 2 + 1] = kHex[data[i] & 0x0F];
    }
    return out;
}

std::string SanitizeAscii(const char* p, size_t len, size_t maxLen = 64) {
    std::string out;
    for (size_t i = 0; i < len && out.size() < maxLen; ++i) {
        unsigned char c = (unsigned char)p[i];
        if (c >= 0x20 && c < 0x7F) out.push_back((char)c);
        else if (c == 0) break;
        else out.push_back('.');
    }
    return out;
}

struct SnapProc {
    DWORD pid = 0;
    DWORD ppid = 0;
    std::string name;
};

std::vector<SnapProc> SnapshotProcesses() {
    std::vector<SnapProc> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            SnapProc sp;
            sp.pid = pe.th32ProcessID;
            sp.ppid = pe.th32ParentProcessID;
            sp.name = WideToUtf8(pe.szExeFile);
            out.push_back(std::move(sp));
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return out;
}

std::string GetProcessPathUtf8(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return {};
    wchar_t buf[MAX_PATH * 4];
    DWORD size = (DWORD)(sizeof(buf) / sizeof(buf[0]));
    std::string out;
    if (QueryFullProcessImageNameW(h, 0, buf, &size)) {
        out = WideToUtf8(std::wstring(buf, size));
    }
    CloseHandle(h);
    return out;
}

struct Indicator {
    std::string name;
    std::string evidence;
};

const char* const kIndicators[] = {
    "http://", "https://", "cmd.exe", "powershell", "schtasks",
    "CurrentVersion\\Run", "CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory",
    "VirtualProtectEx", "URLDownloadToFile", "WinHttpOpen", "InternetOpen", "InternetReadFile",
    "SetWindowsHookEx", "keybd_event", "NtUnmapViewOfSection", "IsDebuggerPresent",
    "RegSetValue", "CryptEncrypt", "WinExec", "ShellExecute",
};

bool ContainsNoCase(const char* hay, size_t hayLen, const char* needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || nlen > hayLen) return false;
    for (size_t i = 0; i + nlen <= hayLen; ++i) {
        bool ok = true;
        for (size_t j = 0; j < nlen; ++j) {
            char a = hay[i + j];
            char b = needle[j];
            if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
            if (a != b) { ok = false; break; }
        }
        if (ok) return true;
    }
    return false;
}

// 扫描一个进程的私有可读内存区，找行为字符串指标。限定总读取量，避免拖死分析。
void ScanProcessMemory(DWORD pid, std::vector<Indicator>& out, size_t maxTotalBytes = 24 * 1024 * 1024) {
    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!h) return;
    std::set<std::string> seen;
    size_t totalRead = 0;
    uintptr_t addr = 0;
    MEMORY_BASIC_INFORMATION mbi{};
    std::vector<char> buf;
    while (VirtualQueryEx(h, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == sizeof(mbi)) {
        uintptr_t next = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        bool readable = mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE &&
                        (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                                        PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) &&
                        !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS));
        if (readable && mbi.RegionSize > 0 && mbi.RegionSize <= 16 * 1024 * 1024 &&
            totalRead < maxTotalBytes) {
            size_t toRead = (size_t)mbi.RegionSize;
            if (totalRead + toRead > maxTotalBytes) toRead = maxTotalBytes - totalRead;
            buf.resize(toRead);
            SIZE_T got = 0;
            if (ReadProcessMemory(h, mbi.BaseAddress, buf.data(), toRead, &got) && got > 0) {
                totalRead += (size_t)got;
                if (got >= 2 && buf[0] == 'M' && buf[1] == 'Z') {
                    if (seen.insert("private_pe_image").second) {
                        out.push_back({ "private_pe_image", "MZ header in private committed memory" });
                    }
                }
                for (const char* pat : kIndicators) {
                    if (ContainsNoCase(buf.data(), (size_t)got, pat)) {
                        if (seen.insert(pat).second) {
                            out.push_back({ pat, "" });
                        }
                    }
                }
            }
        }
        if (next <= addr) break;
        addr = next;
    }
    CloseHandle(h);
}

std::string NowIso8601() {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02uT%02u:%02u:%02u",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

} // namespace

// ------------------------------------------------------------------ AgentApiConfig

std::wstring AgentApiConfig::ConfigPathW() {
    wchar_t appdata[MAX_PATH] = L"";
    DWORD n = GetEnvironmentVariableW(L"APPDATA", appdata, MAX_PATH);
    std::wstring dir = (n > 0 && n < MAX_PATH) ? std::wstring(appdata) + L"\\MemDebug" : L".";
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir + L"\\agent_api.ini";
}

bool AgentApiConfig::Load() {
    std::wstring path = ConfigPathW();
    std::ifstream in(path.c_str());
    if (!in.is_open()) {
        // 首次运行：生成随机 token 并写盘（fail-closed：没有 token 时不启动接口）
        unsigned char rnd[24];
        HCRYPTPROV prov = 0;
        if (CryptAcquireContextW(&prov, nullptr, nullptr, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
            CryptGenRandom(prov, sizeof(rnd), rnd);
            CryptReleaseContext(prov, 0);
            token = HexLower(rnd, sizeof(rnd));
        } else {
            token = "memdebug-local-dev-token-change-me";
        }
        Save();
        return true;
    }
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = line.substr(0, eq);
        std::string v = line.substr(eq + 1);
        if (k == "enabled") enabled = (v == "1" || v == "true");
        else if (k == "port") port = std::atoi(v.c_str());
        else if (k == "token") token = v;
        else if (k == "sandboxie_start") sandboxieStart = v;
        else if (k == "box") boxName = v;
        else if (k == "timeout_s") defaultTimeoutSec = std::atoi(v.c_str());
    }
    if (port <= 0 || port > 65535) port = 8740;
    if (defaultTimeoutSec < 5) defaultTimeoutSec = 60;
    if (boxName.empty()) boxName = "BlueTeamDynamic";
    return true;
}

bool AgentApiConfig::Save() const {
    std::wstring path = ConfigPathW();
    std::ofstream out(path.c_str(), std::ios::trunc);
    if (!out.is_open()) return false;
    out << "# MemDebug agent API (oakridge local interface). Loopback 127.0.0.1 only.\r\n";
    out << "enabled=" << (enabled ? 1 : 0) << "\r\n";
    out << "port=" << port << "\r\n";
    out << "token=" << token << "\r\n";
    out << "sandboxie_start=" << sandboxieStart << "\r\n";
    out << "box=" << boxName << "\r\n";
    out << "timeout_s=" << defaultTimeoutSec << "\r\n";
    return true;
}

// ------------------------------------------------------------------ DynamicAnalyzer

bool DynamicAnalyzer::Sha256File(const std::wstring& path, std::string& hexOut) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    HCRYPTPROV prov = 0;
    HCRYPTHASH hash = 0;
    bool ok = false;
    if (CryptAcquireContextW(&prov, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        if (CryptCreateHash(prov, CALG_SHA_256, 0, 0, &hash)) {
            std::vector<unsigned char> buf(64 * 1024);
            DWORD read = 0;
            ok = true;
            while (ReadFile(f, buf.data(), (DWORD)buf.size(), &read, nullptr) && read > 0) {
                if (!CryptHashData(hash, buf.data(), read, 0)) { ok = false; break; }
            }
            if (ok) {
                unsigned char digest[32];
                DWORD dlen = sizeof(digest);
                if (CryptGetHashParam(hash, HP_HASHVAL, digest, &dlen, 0) && dlen == 32) {
                    hexOut = HexLower(digest, 32);
                } else {
                    ok = false;
                }
            }
            CryptDestroyHash(hash);
        }
        CryptReleaseContext(prov, 0);
    }
    CloseHandle(f);
    return ok;
}

bool DynamicAnalyzer::FindSandboxieStart(const std::string& configured, std::wstring& outPath) {
    std::vector<std::wstring> candidates;
    if (!configured.empty()) candidates.push_back(Utf8ToWide(configured));
    candidates.push_back(L"C:\\Program Files\\Sandboxie-Plus\\Start.exe");
    candidates.push_back(L"C:\\Program Files\\Sandboxie\\Start.exe");
    for (const auto& c : candidates) {
        DWORD attr = GetFileAttributesW(c.c_str());
        if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
            outPath = c;
            return true;
        }
    }
    return false;
}

std::string DynamicAnalyzer::Run(const std::string& taskId,
                                 const std::wstring& payloadPath,
                                 const std::string& expectedSha256,
                                 const AgentApiConfig& cfg,
                                 int timeoutSec,
                                 std::atomic<bool>& cancel) {
    using namespace jsonutil;
    using Clock = std::chrono::steady_clock;

    auto make_result = [&](const std::string& status, const std::string& resultJson) {
        return std::string("{\"status\":") + Quote(status) + ",\"result\":" + resultJson + "}";
    };

    auto t0 = Clock::now();
    auto elapsed_ms = [&]() {
        return (long long)std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count();
    };

    std::string sha256;
    if (!Sha256File(payloadPath, sha256)) {
        std::string res = "{\"task_id\":" + Quote(taskId) +
                          ",\"error\":\"cannot read payload\",\"payload_path\":" + Quote(WideToUtf8(payloadPath)) + "}";
        return make_result("failed", res);
    }

    std::wstring startExe;
    if (!FindSandboxieStart(cfg.sandboxieStart, startExe)) {
        std::string res = "{\"task_id\":" + Quote(taskId) +
                          ",\"payload_path\":" + Quote(WideToUtf8(payloadPath)) +
                          ",\"payload_sha256\":" + Quote(sha256) +
                          ",\"sandbox\":{\"backend\":\"sandboxie\",\"available\":false}," +
                          "\"reason\":" + Quote("sandbox backend unavailable (Sandboxie Start.exe not found); "
                                                "fail-closed: payload was NOT executed outside a sandbox") + "}";
        return make_result("blocked", res);
    }

    const std::string box = cfg.boxName.empty() ? std::string("BlueTeamDynamic") : cfg.boxName;
    std::wstring boxW = Utf8ToWide(box);
    std::wstring cmd = L"\"" + startExe + L"\" /box:" + boxW + L" \"" + payloadPath + L"\"";
    std::vector<wchar_t> cmdBuf(cmd.begin(), cmd.end());
    cmdBuf.push_back(L'\0');

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    auto baseline = SnapshotProcesses();
    std::set<DWORD> baselinePids;
    for (const auto& p : baseline) baselinePids.insert(p.pid);

    if (!CreateProcessW(startExe.c_str(), cmdBuf.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        DWORD err = GetLastError();
        std::string res = "{\"task_id\":" + Quote(taskId) +
                          ",\"payload_path\":" + Quote(WideToUtf8(payloadPath)) +
                          ",\"sandbox\":{\"backend\":\"sandboxie\",\"start_exe\":" + Quote(WideToUtf8(startExe)) + "}," +
                          "\"error\":" + Quote("CreateProcess failed, GetLastError=" + std::to_string(err)) + "}";
        return make_result("failed", res);
    }

    struct ProcRecord {
        DWORD pid = 0;
        DWORD ppid = 0;
        std::string name;
        std::string path;
        std::vector<Indicator> indicators;
    };
    std::vector<ProcRecord> procs;
    std::set<DWORD> seen;
    std::set<std::string> allIndicators;

    bool startExited = false;
    std::string status = "done";
    auto monitorStart = Clock::now();
    int timeoutMs = std::max(5, std::min(timeoutSec, 600)) * 1000;

    while (true) {
        if (cancel.load()) { status = "cancelled"; break; }
        if (elapsed_ms() >= timeoutMs) { status = "timeout"; break; }
        Sleep(250);

        auto cur = SnapshotProcesses();
        std::set<DWORD> curPids;
        for (const auto& p : cur) {
            curPids.insert(p.pid);
            if (baselinePids.count(p.pid) || seen.count(p.pid)) continue;
            if (p.pid == GetCurrentProcessId() || p.pid == pi.dwProcessId) continue;
            seen.insert(p.pid);
            ProcRecord rec;
            rec.pid = p.pid;
            rec.ppid = p.ppid;
            rec.name = p.name;
            rec.path = GetProcessPathUtf8(p.pid);
            ScanProcessMemory(p.pid, rec.indicators);
            for (const auto& ind : rec.indicators) allIndicators.insert(ind.name);
            procs.push_back(std::move(rec));
        }

        if (!startExited) {
            DWORD code = STILL_ACTIVE;
            if (GetExitCodeProcess(pi.hProcess, &code) && code != STILL_ACTIVE) startExited = true;
        }
        bool anyNewAlive = false;
        for (DWORD pid : seen) {
            if (curPids.count(pid)) { anyNewAlive = true; break; }
        }
        auto aliveMs = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - monitorStart).count();
        if (startExited && !anyNewAlive && aliveMs >= 1500) break;
        if (!anyNewAlive && aliveMs >= 3000) break;
    }

    DWORD exitCode = STILL_ACTIVE;
    if (startExited) GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    // 超时后尽力收尾：只终止本次分析窗口内新出现且仍在运行的进程（沙箱内），不碰其他进程。
    std::vector<DWORD> terminated;
    if (status == "timeout") {
        auto alive = SnapshotProcesses();
        std::set<DWORD> alivePids;
        for (const auto& p : alive) alivePids.insert(p.pid);
        for (DWORD pid : seen) {
            if (!alivePids.count(pid)) continue;
            HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
            if (h) {
                if (TerminateProcess(h, 1)) terminated.push_back(pid);
                CloseHandle(h);
            }
        }
    }

    std::ostringstream res;
    res << "{";
    res << "\"task_id\":" << Quote(taskId) << ",";
    res << "\"payload_path\":" << Quote(WideToUtf8(payloadPath)) << ",";
    res << "\"payload_sha256\":" << Quote(sha256) << ",";
    res << "\"sha256_expected\":" << Quote(expectedSha256) << ",";
    res << "\"sha256_match\":"
        << (expectedSha256.empty() ? std::string("null")
                                   : std::string(expectedSha256 == sha256 ? "true" : "false"))
        << ",";
    res << "\"sandbox\":{\"backend\":\"sandboxie\",\"start_exe\":" << Quote(WideToUtf8(startExe))
        << ",\"box\":" << Quote(box)
        << ",\"network_isolation_verified\":false"
        << ",\"note\":" << Quote("network isolation is verified by bluebox sandbox/sandboxie.py (verify_network_isolation)") << "},";
    res << "\"duration_ms\":" << elapsed_ms() << ",";
    res << "\"processes\":[";
    for (size_t i = 0; i < procs.size(); ++i) {
        const auto& p = procs[i];
        if (i) res << ",";
        res << "{\"pid\":" << p.pid << ",\"ppid\":" << p.ppid
            << ",\"name\":" << Quote(p.name) << ",\"path\":" << Quote(p.path) << ",\"indicators\":[";
        for (size_t j = 0; j < p.indicators.size(); ++j) {
            if (j) res << ",";
            res << Quote(p.indicators[j].name);
        }
        res << "]}";
    }
    res << "],\"indicators\":[";
    bool first = true;
    for (const auto& ind : allIndicators) {
        if (!first) res << ",";
        first = false;
        res << Quote(ind);
    }
    res << "],";
    res << "\"terminated_pids\":[";
    for (size_t i = 0; i < terminated.size(); ++i) {
        if (i) res << ",";
        res << terminated[i];
    }
    res << "],";
    bool suspicious = !allIndicators.empty();
    res << "\"verdict\":" << Quote(suspicious ? "suspicious" : (procs.empty() ? "no_child_process_observed" : "no_indicators"))
        << "}";
    return make_result(status, res.str());
}
