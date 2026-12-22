#pragma once

#include <string>
#include <map>

struct HttpResponse {
    int status = 0;
    std::string body;
    std::string error;
    bool ok() const { return status >= 200 && status < 300 && error.empty(); }
};

class HttpClient {
public:
    // POST JSON to absolute URL. headers: name -> value
    static HttpResponse PostJson(const std::string& url,
                                 const std::string& jsonBody,
                                 const std::map<std::string, std::string>& headers,
                                 int timeoutMs = 120000);
};
