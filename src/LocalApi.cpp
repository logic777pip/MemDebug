#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "LocalApi.h"
#include "JsonUtil.h"

#include <algorithm>
#include <chrono>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <sstream>
#include <vector>

namespace {

constexpr int kMaxHeaderBytes = 64 * 1024;
constexpr int kMaxBodyBytes = 256 * 1024;

bool ConstTimeEquals(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    }
    return diff == 0;
}

bool ValidTaskId(const std::string& s) {
    if (s.empty() || s.size() > 64) return false;
    for (unsigned char c : s) {
        if (!(std::isalnum(c) || c == '.' || c == '_' || c == '-')) return false;
    }
    return true;
}

std::string ToLower(std::string s) {
    for (auto& c : s) c = (char)std::tolower(static_cast<unsigned char>(c));
    return s;
}

std::string Trim(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t')) ++a;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t')) --b;
    return s.substr(a, b - a);
}

std::string NowLocalIso() {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02uT%02u:%02u:%02u",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

std::string ExtractStatusField(const std::string& analyzerOut) {
    const std::string key = "\"status\":\"";
    size_t p = analyzerOut.find(key);
    if (p == std::string::npos) return "failed";
    p += key.size();
    size_t e = analyzerOut.find('"', p);
    return analyzerOut.substr(p, e == std::string::npos ? std::string::npos : e - p);
}

std::string ExtractResultObject(const std::string& analyzerOut) {
    const std::string key = ",\"result\":";
    size_t p = analyzerOut.find(key);
    if (p == std::string::npos) return "{}";
    p += key.size();
    std::string rest = analyzerOut.substr(p);
    // analyzerOut 形如 {"status":"done","result":{...}} —— 去掉最后一个 '}'
    while (!rest.empty() && (rest.back() == '}' || rest.back() == '\n' || rest.back() == '\r')) {
        if (rest.back() == '}' && rest.size() > 1) {
            // 只有最外层那个 } 才去掉：检查剩余文本是否已配对完整
            int depth = 0;
            bool inStr = false, esc = false;
            for (size_t i = 0; i + 1 < rest.size(); ++i) {
                char c = rest[i];
                if (inStr) {
                    if (esc) esc = false;
                    else if (c == '\\') esc = true;
                    else if (c == '"') inStr = false;
                } else {
                    if (c == '"') inStr = true;
                    else if (c == '{') ++depth;
                    else if (c == '}') --depth;
                }
            }
            if (depth == 0 && !inStr) {
                rest.pop_back();
                break;
            }
        }
        rest.pop_back();
    }
    return rest.empty() ? "{}" : rest;
}

void SendAll(SOCKET s, const std::string& data) {
    size_t sent = 0;
    while (sent < data.size()) {
        int n = send(s, data.data() + sent, (int)(data.size() - sent), 0);
        if (n <= 0) break;
        sent += (size_t)n;
    }
}

void SendJson(SOCKET s, int code, const std::string& body) {
    const char* reason = "OK";
    switch (code) {
    case 200: reason = "OK"; break;
    case 202: reason = "Accepted"; break;
    case 400: reason = "Bad Request"; break;
    case 401: reason = "Unauthorized"; break;
    case 403: reason = "Forbidden"; break;
    case 404: reason = "Not Found"; break;
    case 405: reason = "Method Not Allowed"; break;
    case 413: reason = "Payload Too Large"; break;
    default: reason = "Error"; break;
    }
    std::ostringstream oss;
    oss << "HTTP/1.1 " << code << " " << reason << "\r\n";
    oss << "Content-Type: application/json; charset=utf-8\r\n";
    oss << "Content-Length: " << body.size() << "\r\n";
    oss << "Connection: close\r\n\r\n";
    std::string head = oss.str();
    SendAll(s, head);
    SendAll(s, body);
}

} // namespace

LocalApiServer::LocalApiServer() = default;

LocalApiServer::~LocalApiServer() {
    Stop();
}

bool LocalApiServer::Start(const AgentApiConfig& cfg, std::string* err) {
    if (running_.load()) return true;
    if (!cfg.enabled) {
        if (err) *err = "agent api disabled in config";
        return false;
    }
    if (cfg.token.size() < 16) {
        if (err) *err = "agent api token missing or too short (fail-closed)";
        return false;
    }

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        if (err) *err = "WSAStartup failed";
        return false;
    }

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        if (err) *err = "socket() failed";
        WSACleanup();
        return false;
    }
    int yes = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&yes), sizeof(yes));

    // 只绑回环地址：没有 0.0.0.0 选项，不存在远程访问的可能。
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(static_cast<u_short>(cfg.port));
    if (bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
        if (err) *err = "bind 127.0.0.1 failed: " + std::to_string(WSAGetLastError());
        closesocket(s);
        WSACleanup();
        return false;
    }
    if (listen(s, SOMAXCONN) == SOCKET_ERROR) {
        if (err) *err = "listen failed: " + std::to_string(WSAGetLastError());
        closesocket(s);
        WSACleanup();
        return false;
    }

    sockaddr_in bound{};
    int blen = sizeof(bound);
    if (getsockname(s, reinterpret_cast<sockaddr*>(&bound), &blen) == 0) {
        port_.store(ntohs(bound.sin_port));
    } else {
        port_.store(cfg.port);
    }

    shared_ = std::make_shared<Shared>();
    shared_->cfg = cfg;
    listen_ = static_cast<uintptr_t>(s);
    running_.store(true);
    loopThread_ = std::thread([this] { Loop(); });
    return true;
}

void LocalApiServer::Stop() {
    if (!running_.exchange(false)) return;
    SOCKET s = static_cast<SOCKET>(listen_);
    if (s != INVALID_SOCKET) {
        closesocket(s);
        listen_ = static_cast<uintptr_t>(~0);
    }
    if (loopThread_.joinable()) loopThread_.join();
    WSACleanup();
}

void LocalApiServer::Loop() {
    SOCKET listenSock = static_cast<SOCKET>(listen_);
    while (running_.load()) {
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(listenSock, &fds);
        timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 200 * 1000;
        int r = select(0, &fds, nullptr, nullptr, &tv);
        if (r <= 0) continue;
        if (!FD_ISSET(listenSock, &fds)) continue;
        sockaddr_in cli{};
        int clen = sizeof(cli);
        SOCKET c = accept(listenSock, reinterpret_cast<sockaddr*>(&cli), &clen);
        if (c == INVALID_SOCKET) continue;
        // 双保险：即使绑定出意外，也只接受回环来源
        unsigned long ip = ntohl(cli.sin_addr.s_addr);
        if ((ip >> 24) != 127) {
            SendJson(c, 403, "{\"ok\":false,\"error\":\"loopback_only\"}");
            closesocket(c);
            continue;
        }
        DWORD to = 5000;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&to), sizeof(to));
        setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&to), sizeof(to));
        std::thread([this, c] { HandleClient(static_cast<uintptr_t>(c)); }).detach();
    }
}

void LocalApiServer::HandleClient(uintptr_t sockVal) {
    SOCKET c = static_cast<SOCKET>(sockVal);
    std::string raw;
    char buf[4096];
    size_t headerEnd = std::string::npos;
    while (true) {
        int n = recv(c, buf, sizeof(buf), 0);
        if (n <= 0) break;
        raw.append(buf, n);
        if (raw.size() > (size_t)(kMaxHeaderBytes + kMaxBodyBytes)) break;
        if (headerEnd == std::string::npos) {
            headerEnd = raw.find("\r\n\r\n");
        }
        if (headerEnd != std::string::npos) {
            std::string hdrs = raw.substr(0, headerEnd);
            size_t clPos = ToLower(hdrs).find("content-length:");
            size_t contentLength = 0;
            if (clPos != std::string::npos) {
                size_t lineEnd = hdrs.find("\r\n", clPos);
                std::string v = hdrs.substr(clPos + 15, (lineEnd == std::string::npos ? hdrs.size() : lineEnd) - clPos - 15);
                contentLength = (size_t)std::strtoul(Trim(v).c_str(), nullptr, 10);
            }
            if (contentLength > (size_t)kMaxBodyBytes) {
                SendJson(c, 413, "{\"ok\":false,\"error\":\"body_too_large\"}");
                closesocket(c);
                return;
            }
            if (raw.size() >= headerEnd + 4 + contentLength) break;
        }
    }
    if (headerEnd == std::string::npos) {
        SendJson(c, 400, "{\"ok\":false,\"error\":\"bad_request\"}");
        closesocket(c);
        return;
    }

    std::string head = raw.substr(0, headerEnd);
    std::string body = raw.substr(headerEnd + 4);
    std::istringstream hs(head);
    std::string requestLine;
    std::getline(hs, requestLine);
    if (!requestLine.empty() && requestLine.back() == '\r') requestLine.pop_back();
    std::istringstream rl(requestLine);
    std::string method, target, version;
    rl >> method >> target >> version;
    std::string path = target;
    size_t q = path.find('?');
    if (q != std::string::npos) path = path.substr(0, q);
    while (!path.empty() && path.back() == '/') path.pop_back();

    std::map<std::string, std::string> headers;
    std::string line;
    while (std::getline(hs, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        headers[ToLower(Trim(line.substr(0, colon)))] = Trim(line.substr(colon + 1));
    }

    int code = 200;
    std::string resp;
    try {
        resp = HandleRequest(method, path, headers, body, code);
    } catch (const std::exception& e) {
        code = 500;
        resp = std::string("{\"ok\":false,\"error\":") + jsonutil::Quote(std::string("internal: ") + e.what()) + "}";
    } catch (...) {
        code = 500;
        resp = "{\"ok\":false,\"error\":\"internal error\"}";
    }
    SendJson(c, code, resp);
    closesocket(c);
}

std::string LocalApiServer::TaskRecordJson(const std::string& id, const std::shared_ptr<TaskState>& st) {
    using namespace jsonutil;
    std::lock_guard<std::mutex> lk(st->mu);
    std::string s = "{\"ok\":true,\"task_id\":" + Quote(id) +
                    ",\"kind\":\"dynamic_analyze\",\"status\":" + Quote(st->status) +
                    ",\"created_at\":" + Quote(st->createdAt);
    if (st->status == "running") {
        s += ",\"result\":null";
    } else {
        s += ",\"result\":" + (st->resultJson.empty() ? std::string("null") : st->resultJson);
    }
    s += "}";
    return s;
}

std::string LocalApiServer::StartAnalysis(const std::string& body, int& code) {
    using namespace jsonutil;
    auto sh = shared_;

    Value v;
    try {
        v = Parse(body);
    } catch (...) {
        code = 400;
        return "{\"ok\":false,\"error\":\"body_not_json\"}";
    }
    if (!v.IsObject()) {
        code = 400;
        return "{\"ok\":false,\"error\":\"body_must_be_object\"}";
    }

    std::string taskId = v["task_id"].asString();
    if (!ValidTaskId(taskId)) {
        code = 400;
        return "{\"ok\":false,\"error\":\"invalid_task_id\"}";
    }
    std::string kind = v["kind"].asString();
    if (!kind.empty() && kind != "dynamic_analyze") {
        code = 400;
        return "{\"ok\":false,\"error\":" + Quote("unknown_kind: " + kind) + "}";
    }

    const Value& params = v["params"];
    std::string payloadPath;
    std::string sha256;
    int timeoutSec = sh->cfg.defaultTimeoutSec;
    std::string box;
    bool wait = false;
    if (params.IsObject()) {
        payloadPath = params["payload_path"].asString();
        sha256 = params["sha256"].asString();
        double ts = params["timeout_s"].asNumber(0);
        if (ts >= 5 && ts <= 600) timeoutSec = (int)ts;
        box = params["box"].asString();
        wait = params["wait"].asBool(false);
    }
    if (payloadPath.empty()) {
        code = 400;
        return "{\"ok\":false,\"error\":\"missing param payload_path\"}";
    }
    std::wstring wpath(payloadPath.begin(), payloadPath.end());
    DWORD attr = GetFileAttributesW(wpath.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) {
        code = 400;
        return "{\"ok\":false,\"error\":\"payload_not_found\",\"payload_path\":" + Quote(payloadPath) + "}";
    }

    std::shared_ptr<TaskState> st;
    {
        std::lock_guard<std::mutex> lk(sh->tasksMu);
        auto it = sh->tasks.find(taskId);
        if (it != sh->tasks.end()) {
            code = 200;
            return TaskRecordJson(taskId, it->second);
        }
        st = std::make_shared<TaskState>();
        st->status = "running";
        st->createdAt = NowLocalIso();
        sh->tasks[taskId] = st;
        while (sh->tasks.size() > 200) sh->tasks.erase(sh->tasks.begin());
    }

    AgentApiConfig cfg = sh->cfg;
    if (!box.empty()) cfg.boxName = box;

    std::thread([sh, st, taskId, wpath, sha256, cfg, timeoutSec]() {
        std::string out = DynamicAnalyzer::Run(taskId, wpath, sha256, cfg, timeoutSec, st->cancel);
        std::string status = ExtractStatusField(out);
        std::string resultJson = ExtractResultObject(out);
        {
            std::lock_guard<std::mutex> lk(st->mu);
            st->status = status;
            st->resultJson = resultJson;
        }
        st->finished.store(true);
    }).detach();

    if (wait) {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(std::max(5, timeoutSec) + 15);
        while (!st->finished.load() && std::chrono::steady_clock::now() < deadline) {
            Sleep(50);
        }
        code = 200;
        return TaskRecordJson(taskId, st);
    }
    code = 202;
    return "{\"ok\":true,\"task_id\":" + Quote(taskId) + ",\"kind\":\"dynamic_analyze\",\"status\":\"running\"}";
}

std::string LocalApiServer::HandleRequest(const std::string& method, const std::string& path,
                                          const std::map<std::string, std::string>& headers,
                                          const std::string& body, int& code) {
    using namespace jsonutil;
    auto sh = shared_;

    if (method == "GET" && path == "/api/agent/v1/health") {
        code = 200;
        return "{\"ok\":true,\"service\":\"memdebug-agent-api\",\"version\":\"1.0.0\"}";
    }

    // 鉴权：X-Agent-Token（常量时间比较）
    std::string given;
    auto it = headers.find("x-agent-token");
    if (it != headers.end()) given = it->second;
    if (given.empty() || !ConstTimeEquals(given, sh->cfg.token)) {
        code = 401;
        return "{\"ok\":false,\"error\":\"invalid_or_missing_token\"}";
    }

    if (method == "GET" && path == "/api/agent/v1/manifest") {
        std::wstring sp;
        bool sbie = DynamicAnalyzer::FindSandboxieStart(sh->cfg.sandboxieStart, sp);
        code = 200;
        return std::string("{\"ok\":true,\"service\":\"memdebug-agent-api\",\"bind\":\"127.0.0.1\",\"local_only\":true,") +
               "\"kinds\":[{\"name\":\"dynamic_analyze\",\"write\":true,\"description\":\"Sandboxie box 内运行 payload 并做进程/内存指标扫描（仅本机接口）\"}]," +
               "\"sandbox_backend\":\"sandboxie\",\"sandboxie_available\":" + (sbie ? "true" : "false") +
               ",\"box\":" + Quote(sh->cfg.boxName) + "}";
    }

    if (method == "POST" && path == "/api/agent/v1/dynamic/analyze") {
        return StartAnalysis(body, code);
    }

    const std::string prefix = "/api/agent/v1/tasks";
    if (path == prefix && method == "GET") {
        std::string arr = "[";
        std::lock_guard<std::mutex> lk(sh->tasksMu);
        bool first = true;
        size_t start = sh->tasks.size() > 50 ? sh->tasks.size() - 50 : 0;
        size_t idx = 0;
        for (auto& kv : sh->tasks) {
            if (idx++ < start) continue;
            if (!first) arr += ",";
            first = false;
            arr += TaskRecordJson(kv.first, kv.second);
        }
        arr += "]";
        code = 200;
        return "{\"ok\":true,\"tasks\":" + arr + "}";
    }

    if (path.rfind(prefix + "/", 0) == 0) {
        std::string rest = path.substr(prefix.size() + 1);
        size_t slash = rest.find('/');
        std::string taskId = slash == std::string::npos ? rest : rest.substr(0, slash);
        std::string sub = slash == std::string::npos ? "" : rest.substr(slash + 1);

        std::shared_ptr<TaskState> st;
        {
            std::lock_guard<std::mutex> lk(sh->tasksMu);
            auto it2 = sh->tasks.find(taskId);
            if (it2 != sh->tasks.end()) st = it2->second;
        }
        if (!st) {
            code = 404;
            return "{\"ok\":false,\"error\":\"unknown_task\"}";
        }
        if (method == "GET" && sub.empty()) {
            code = 200;
            return TaskRecordJson(taskId, st);
        }
        if (method == "POST" && sub == "cancel") {
            if (!st->finished.load()) st->cancel.store(true);
            code = 200;
            return "{\"ok\":true,\"task_id\":" + Quote(taskId) + ",\"status\":" +
                   Quote(st->finished.load() ? "finished" : "cancelling") + "}";
        }
        code = 405;
        return "{\"ok\":false,\"error\":\"method_not_allowed\"}";
    }

    code = 404;
    return "{\"ok\":false,\"error\":\"not_found\"}";
}
