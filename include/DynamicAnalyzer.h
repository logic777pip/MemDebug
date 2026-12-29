#pragma once

#include <string>
#include <atomic>
#include <cstdint>

// 供 oakridge 调用的本地分析接口配置（%APPDATA%\MemDebug\agent_api.ini）。
// 接口只绑定回环地址 127.0.0.1 —— 没有远程监听选项。
struct AgentApiConfig {
    bool enabled = true;
    int port = 8740;
    std::string token;            // X-Agent-Token；首次运行自动生成
    std::string sandboxieStart;   // 留空 = 自动探测 C:\Program Files\Sandboxie-Plus\Start.exe 等
    std::string boxName = "BlueTeamDynamic";
    int defaultTimeoutSec = 60;

    static std::wstring ConfigPathW();
    bool Load();                  // 文件不存在时生成默认配置（含随机 token）并写盘
    bool Save() const;
};

// 动态 payload 分析（Sandboxie 沙箱内运行 + 内存指标扫描）。
//
// 安全边界（fail-closed）：
//   * 找不到 Sandboxie 的 Start.exe → 直接返回 blocked，**绝不在沙箱外执行样本**；
//   * 只读样本进沙箱（不做写操作、不修改 payload）；
//   * 只记录新出现的进程与内存字符串指标，不 hook、不注入；
//   * 网络隔离是否生效由 bluebox sandbox/sandboxie.py 的差分验证负责，这里如实标注未验证。
class DynamicAnalyzer {
public:
    static bool Sha256File(const std::wstring& path, std::string& hexOut);
    static bool FindSandboxieStart(const std::string& configured, std::wstring& outPath);

    // 返回结果 JSON 文本：{"status":"done|timeout|cancelled|blocked|failed","result":{...}}
    static std::string Run(const std::string& taskId,
                           const std::wstring& payloadPath,
                           const std::string& expectedSha256,
                           const AgentApiConfig& cfg,
                           int timeoutSec,
                           std::atomic<bool>& cancel);
};
