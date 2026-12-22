#include "HttpClient.h"

#include <Windows.h>
#include <winhttp.h>
#include <vector>
#include <sstream>

#pragma comment(lib, "winhttp.lib")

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

bool CrackUrl(const std::string& url, bool& https, std::wstring& host, INTERNET_PORT& port, std::wstring& path) {
    URL_COMPONENTSW uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t hostBuf[256] = {};
    wchar_t pathBuf[2048] = {};
    wchar_t extraBuf[1024] = {};
    uc.lpszHostName = hostBuf;
    uc.dwHostNameLength = 256;
    uc.lpszUrlPath = pathBuf;
    uc.dwUrlPathLength = 2048;
    uc.lpszExtraInfo = extraBuf;
    uc.dwExtraInfoLength = 1024;

    std::wstring wurl = Utf8ToWide(url);
    if (!WinHttpCrackUrl(wurl.c_str(), 0, 0, &uc)) return false;
    https = (uc.nScheme == INTERNET_SCHEME_HTTPS);
    host.assign(uc.lpszHostName, uc.dwHostNameLength);
    port = uc.nPort;
    path.assign(uc.lpszUrlPath, uc.dwUrlPathLength);
    if (uc.dwExtraInfoLength) path.append(uc.lpszExtraInfo, uc.dwExtraInfoLength);
    if (path.empty()) path = L"/";
    return true;
}
} // namespace

HttpResponse HttpClient::PostJson(const std::string& url,
                                  const std::string& jsonBody,
                                  const std::map<std::string, std::string>& headers,
                                  int timeoutMs) {
    HttpResponse resp;
    bool https = false;
    std::wstring host, path;
    INTERNET_PORT port = 0;
    if (!CrackUrl(url, https, host, port, path)) {
        resp.error = "Invalid URL";
        return resp;
    }

    HINTERNET session = WinHttpOpen(L"MemDebug-AI/1.0",
                                    WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                    WINHTTP_NO_PROXY_NAME,
                                    WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) {
        resp.error = "WinHttpOpen failed";
        return resp;
    }

    WinHttpSetTimeouts(session, timeoutMs, timeoutMs, timeoutMs, timeoutMs);

    HINTERNET conn = WinHttpConnect(session, host.c_str(), port, 0);
    if (!conn) {
        resp.error = "WinHttpConnect failed";
        WinHttpCloseHandle(session);
        return resp;
    }

    DWORD flags = https ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET req = WinHttpOpenRequest(conn, L"POST", path.c_str(), nullptr,
                                       WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!req) {
        resp.error = "WinHttpOpenRequest failed";
        WinHttpCloseHandle(conn);
        WinHttpCloseHandle(session);
        return resp;
    }

    std::wstring headerBlock = L"Content-Type: application/json; charset=utf-8\r\n";
    for (const auto& kv : headers) {
        headerBlock += Utf8ToWide(kv.first);
        headerBlock += L": ";
        headerBlock += Utf8ToWide(kv.second);
        headerBlock += L"\r\n";
    }

    BOOL ok = WinHttpSendRequest(req,
                                 headerBlock.c_str(), (DWORD)-1L,
                                 (LPVOID)jsonBody.data(), (DWORD)jsonBody.size(),
                                 (DWORD)jsonBody.size(), 0);
    if (!ok) {
        resp.error = "WinHttpSendRequest failed";
        WinHttpCloseHandle(req);
        WinHttpCloseHandle(conn);
        WinHttpCloseHandle(session);
        return resp;
    }

    ok = WinHttpReceiveResponse(req, nullptr);
    if (!ok) {
        resp.error = "WinHttpReceiveResponse failed";
        WinHttpCloseHandle(req);
        WinHttpCloseHandle(conn);
        WinHttpCloseHandle(session);
        return resp;
    }

    DWORD status = 0;
    DWORD statusSize = sizeof(status);
    WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize, WINHTTP_NO_HEADER_INDEX);
    resp.status = (int)status;

    std::string body;
    while (true) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(req, &avail)) {
            resp.error = "WinHttpQueryDataAvailable failed";
            break;
        }
        if (avail == 0) break;
        std::vector<char> buf(avail);
        DWORD read = 0;
        if (!WinHttpReadData(req, buf.data(), avail, &read)) {
            resp.error = "WinHttpReadData failed";
            break;
        }
        body.append(buf.data(), read);
    }
    resp.body = std::move(body);

    WinHttpCloseHandle(req);
    WinHttpCloseHandle(conn);
    WinHttpCloseHandle(session);
    return resp;
}
