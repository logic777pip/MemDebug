#pragma once

#include "DynamicAnalyzer.h"

#include <atomic>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

// MemDebug 本地接口（oakridge 专用）。
//
// 端点（绑定 127.0.0.1，无远程监听选项）：
//   GET  /api/agent/v1/health                        公开最小响应
//   GET  /api/agent/v1/manifest                      任务类型 + 沙箱后端可用性
//   POST /api/agent/v1/dynamic/analyze               提交动态 payload 分析任务
//   GET  /api/agent/v1/tasks                         最近任务列表
//   GET  /api/agent/v1/tasks/<task_id>               任务状态/结果
//   POST /api/agent/v1/tasks/<task_id>/cancel        取消（置 cancel 标志，worker 在下一轮轮询退出）
//
// 鉴权：除 /health 外都必须带 `X-Agent-Token: <agent_api.ini 的 token>`；
// 来源必须为回环地址（本机），否则 403。
class LocalApiServer {
public:
    LocalApiServer();
    ~LocalApiServer();

    LocalApiServer(const LocalApiServer&) = delete;
    LocalApiServer& operator=(const LocalApiServer&) = delete;

    bool Start(const AgentApiConfig& cfg, std::string* err = nullptr);
    void Stop();
    bool Running() const { return running_.load(); }
    int Port() const { return port_.load(); }

private:
    struct TaskState {
        std::mutex mu;
        std::string status;       // running | done | failed | blocked | cancelled | timeout
        std::string resultJson;   // 结果对象 JSON 文本
        std::string createdAt;
        std::atomic<bool> cancel{false};
        std::atomic<bool> finished{false};
    };

    struct Shared {
        AgentApiConfig cfg;
        std::mutex tasksMu;
        std::map<std::string, std::shared_ptr<TaskState>> tasks;
    };

    void Loop();
    void HandleClient(uintptr_t sockVal);
    std::string HandleRequest(const std::string& method, const std::string& path,
                              const std::map<std::string, std::string>& headers,
                              const std::string& body, int& code);
    std::string StartAnalysis(const std::string& body, int& code);
    std::string TaskRecordJson(const std::string& id, const std::shared_ptr<TaskState>& st);

    std::shared_ptr<Shared> shared_;
    uintptr_t listen_ = static_cast<uintptr_t>(~0);
    std::atomic<bool> running_{false};
    std::atomic<int> port_{0};
    std::thread loopThread_;
};
