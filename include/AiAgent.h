#pragma once

#include "ProcessMemory.h"
#include "MemoryScanner.h"
#include "InjectHook.h"
#include <string>
#include <vector>
#include <functional>
#include <cstdint>

struct AddressEntry;

struct AiConfig {
    std::string baseUrl = "https://api.openai.com/v1";
    std::string apiKey;
    std::string model = "gpt-4o-mini";
    std::string systemPrompt;
    double temperature = 0.2;
    int maxTokens = 2048;
    int timeoutMs = 120000;

    std::wstring configPathW() const;
    bool Load();
    bool Save() const;
    std::string ChatCompletionsUrl() const;
};

struct AiChatMessage {
    std::string role;    // system/user/assistant/tool
    std::string content;
    std::string name;    // tool name optional
    std::string toolCallId;
    std::string toolCallsJson; // raw tool_calls array for assistant messages
};

struct AiToolCall {
    std::string id;
    std::string name;
    std::string argumentsJson;
};

// Host callbacks so AI can operate app state safely on UI thread if needed.
class IAiMemoryHost {
public:
    virtual ~IAiMemoryHost() = default;

    virtual bool IsAttached() const = 0;
    virtual DWORD AttachedPid() const = 0;
    virtual std::wstring AttachedName() const = 0;
    virtual ProcessMemory& Process() = 0;
    virtual MemoryScanner& Scanner() = 0;
    virtual std::vector<ModuleInfo>& Modules() = 0;
    virtual std::vector<AddressEntry>& AddressList() = 0;
    virtual uintptr_t ViewAddress() const = 0;
    virtual void SetViewAddress(uintptr_t addr) = 0;
    virtual void RequestUiRefresh() = 0;
    virtual std::string ExecuteOnUiThread(const std::function<std::string()>& fn) = 0;
    virtual InjectHookManager& Injector() = 0;
};

class AiAgent {
public:
    explicit AiAgent(IAiMemoryHost& host);

    AiConfig& Config() { return config_; }
    const AiConfig& Config() const { return config_; }
    std::vector<AiChatMessage>& History() { return history_; }
    void ClearHistory();

    // Runs one user turn (may include multi-step tool calls). Returns assistant text.
    // progress text callback optional.
    std::string Chat(const std::string& userText,
                     std::string* errorOut = nullptr,
                     const std::function<void(const std::string&)>& progress = {});

    static std::string ToolsJsonSchema();
    std::string DispatchTool(const AiToolCall& call);

private:
    std::string BuildRequestJson(bool withTools) const;
    bool RunOnce(std::string& assistantText,
                 std::vector<AiToolCall>& toolCalls,
                 std::string& error);

    IAiMemoryHost& host_;
    AiConfig config_;
    std::vector<AiChatMessage> history_;
};
