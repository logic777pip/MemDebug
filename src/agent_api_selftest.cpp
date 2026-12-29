// MemDebug 本地接口自检（控制台程序）。
// 构建：build.bat 会生成 bin\MemDebugAgentApiTest.exe
// 覆盖：健康检查、token 鉴权、参数校验、SHA-256 已知向量、沙箱缺失 fail-closed、任务轮询与取消。

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "DynamicAnalyzer.h"
#include "LocalApi.h"

#include <cstdio>
#include <string>
#include <vector>

namespace {

int gPass = 0;
int gTotal = 0;

void Check(const char* name, bool cond, const std::string& detail = "") {
    ++gTotal;
    if (cond) ++gPass;
    std::printf("  [%s] %s%s%s\n", cond ? "PASS" : "FAIL", name,
                (!cond && !detail.empty()) ? " -- " : "", (!cond ? detail.c_str() : ""));
}

std::wstring Utf8ToWide(const std::string& s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring out(n > 0 ? n : 0, L'\0');
    if (n > 0) MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &out[0], n);
    return out;
}

struct HttpResp {
    int code = 0;
    std::string body;
};

HttpResp HttpReq(int port, const std::string& method, const std::string& path,
                 const std::string& token, const std::string& body) {
    HttpResp r;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return r;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((u_short)port);
    if (connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
        closesocket(s);
        return r;
    }
    std::string req = method + " " + path + " HTTP/1.1\r\nHost: 127.0.0.1\r\n";
    if (!token.empty()) req += "X-Agent-Token: " + token + "\r\n";
    if (!body.empty()) {
        req += "Content-Type: application/json\r\n";
        char cl[64];
        std::snprintf(cl, sizeof(cl), "Content-Length: %zu\r\n", body.size());
        req += cl;
    }
    req += "Connection: close\r\n\r\n";
    req += body;
    size_t sent = 0;
    while (sent < req.size()) {
        int n = send(s, req.data() + sent, (int)(req.size() - sent), 0);
        if (n <= 0) break;
        sent += (size_t)n;
    }
    std::string raw;
    char buf[4096];
    DWORD to = 40000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&to), sizeof(to));
    for (;;) {
        int n = recv(s, buf, sizeof(buf), 0);
        if (n <= 0) break;
        raw.append(buf, n);
    }
    closesocket(s);
    size_t sp = raw.find(' ');
    if (sp != std::string::npos) r.code = std::atoi(raw.c_str() + sp + 1);
    size_t he = raw.find("\r\n\r\n");
    if (he != std::string::npos) r.body = raw.substr(he + 4);
    return r;
}

bool Has(const std::string& s, const std::string& needle) {
    return s.find(needle) != std::string::npos;
}

} // namespace

int main() {
    AgentApiConfig cfg;
    cfg.enabled = true;
    cfg.port = 0;  // 让系统分配端口
    cfg.token = "selftest-token-0123456789abcdef";
    cfg.boxName = "BlueTeamDynamic";
    cfg.defaultTimeoutSec = 15;

    // 1) SHA-256 已知向量（"abc"）
    {
        wchar_t tmpDir[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpDir);
        std::wstring file = std::wstring(tmpDir) + L"memdebug_selftest_abc.bin";
        HANDLE h = CreateFileW(file.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        DWORD w = 0;
        WriteFile(h, "abc", 3, &w, nullptr);
        CloseHandle(h);
        std::string sha;
        bool ok = DynamicAnalyzer::Sha256File(file, sha);
        Check("sha256(\"abc\") known vector", ok && sha == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", sha);
        std::string payload;
        {
            int n = WideCharToMultiByte(CP_UTF8, 0, file.data(), (int)file.size(), nullptr, 0, nullptr, nullptr);
            payload.assign(n > 0 ? n : 0, '\0');
            if (n > 0) WideCharToMultiByte(CP_UTF8, 0, file.data(), (int)file.size(), &payload[0], n, nullptr, nullptr);
            for (auto& c : payload) if (c == '\\') c = '/';
        }

        // 2) 启动接口
        LocalApiServer srv;
        std::string err;
        bool started = srv.Start(cfg, &err);
        Check("local api starts on loopback", started && srv.Running() && srv.Port() > 0, err);
        if (!started) return 1;
        int port = srv.Port();

        // 3) health 无需鉴权
        auto r = HttpReq(port, "GET", "/api/agent/v1/health", "", "");
        Check("health 200 without token", r.code == 200 && Has(r.body, "memdebug-agent-api"), r.body);

        // 4) manifest 需要 token
        r = HttpReq(port, "GET", "/api/agent/v1/manifest", "", "");
        Check("manifest 401 without token", r.code == 401, r.body);
        r = HttpReq(port, "GET", "/api/agent/v1/manifest", "wrong", "");
        Check("manifest 401 with wrong token", r.code == 401, r.body);
        r = HttpReq(port, "GET", "/api/agent/v1/manifest", cfg.token, "");
        Check("manifest 200 with token", r.code == 200 && Has(r.body, "dynamic_analyze") && Has(r.body, "local_only"), r.body);

        // 5) 参数校验
        r = HttpReq(port, "POST", "/api/agent/v1/dynamic/analyze", cfg.token, "{\"task_id\":\"../bad\",\"kind\":\"dynamic_analyze\",\"params\":{}}");
        Check("invalid task_id -> 400", r.code == 400 && Has(r.body, "invalid_task_id"), r.body);
        r = HttpReq(port, "POST", "/api/agent/v1/dynamic/analyze", cfg.token, "{\"task_id\":\"t-1\",\"kind\":\"dynamic_analyze\",\"params\":{}}");
        Check("missing payload_path -> 400", r.code == 400, r.body);
        r = HttpReq(port, "POST", "/api/agent/v1/dynamic/analyze", cfg.token,
                    "{\"task_id\":\"t-1\",\"kind\":\"dynamic_analyze\",\"params\":{\"payload_path\":\"Z:\\\\no\\\\such\\\\file.bin\"}}");
        Check("payload not found -> 400", r.code == 400 && Has(r.body, "payload_not_found"), r.body);
        r = HttpReq(port, "POST", "/api/agent/v1/dynamic/analyze", cfg.token,
                    "{\"task_id\":\"t-1\",\"kind\":\"other_kind\",\"params\":{}}");
        Check("unknown kind -> 400", r.code == 400 && Has(r.body, "unknown_kind"), r.body);

        // 6) 正常任务：样本存在 → 无 Sandboxie 时 fail-closed（blocked，且未在沙箱外执行），sha256_match=true
        std::string body = "{\"task_id\":\"selftest-0001\",\"kind\":\"dynamic_analyze\",\"params\":{"
                           "\"payload_path\":\"" + payload + "\","
                           "\"sha256\":\"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\","
                           "\"timeout_s\":5,\"wait\":true}}";
        r = HttpReq(port, "POST", "/api/agent/v1/dynamic/analyze", cfg.token, body);
        bool blockedOrDone = Has(r.body, "\"status\":\"blocked\"") || Has(r.body, "\"status\":\"done\"");
        Check("analyze task accepted and completed (wait)", r.code == 200 && blockedOrDone, r.body);
        Check("sha256 verified against expected", Has(r.body, "\"sha256_match\":true"), r.body);
        bool sandboxie = Has(r.body, "\"available\":true") || Has(r.body, "\"start_exe\"");
        if (!sandboxie) {
            Check("sandbox missing -> fail-closed blocked (payload not executed)", Has(r.body, "\"status\":\"blocked\"") && Has(r.body, "NOT executed"), r.body);
        } else {
            Check("sandbox present -> status done/timeout/cancelled", Has(r.body, "\"status\":\"done\"") || Has(r.body, "\"status\":\"timeout\""), r.body);
        }

        // 7) 轮询与幂等
        r = HttpReq(port, "GET", "/api/agent/v1/tasks/selftest-0001", cfg.token, "");
        Check("GET task returns record", r.code == 200 && Has(r.body, "selftest-0001"), r.body);
        r = HttpReq(port, "POST", "/api/agent/v1/dynamic/analyze", cfg.token, body);
        Check("duplicate task_id returns existing record", r.code == 200 && Has(r.body, "selftest-0001"), r.body);
        r = HttpReq(port, "GET", "/api/agent/v1/tasks/no-such-task", cfg.token, "");
        Check("unknown task -> 404", r.code == 404, r.body);
        r = HttpReq(port, "POST", "/api/agent/v1/tasks/selftest-0001/cancel", cfg.token, "");
        Check("cancel finished task -> 200", r.code == 200 && Has(r.body, "finished"), r.body);
        r = HttpReq(port, "GET", "/api/agent/v1/tasks", cfg.token, "");
        Check("task list contains task", r.code == 200 && Has(r.body, "selftest-0001"), r.body);

        srv.Stop();
        Check("local api stops cleanly", !srv.Running());

        DeleteFileW(file.c_str());
    }

    std::printf("\nmemdebug agent api selftest: %d/%d passed\n", gPass, gTotal);
    return gPass == gTotal ? 0 : 1;
}
