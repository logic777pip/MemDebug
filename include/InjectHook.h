#pragma once

#include "ProcessMemory.h"
#include <string>
#include <vector>
#include <cstdint>

enum class HookType {
    Inline,
    Patch
};

struct HookRecord {
    int id = 0;
    HookType type = HookType::Inline;
    std::string name;
    uintptr_t target = 0;
    uintptr_t detour = 0;      // allocated cave or provided address
    uintptr_t trampoline = 0;  // original bytes + jmp back
    size_t patchSize = 0;
    std::vector<uint8_t> original;
    bool active = false;
    bool ownsDetour = false;   // free on remove if we allocated
    bool ownsTrampoline = false;
};

struct InjectResult {
    bool ok = false;
    std::string message;
    uintptr_t address = 0;
    DWORD threadId = 0;
    DWORD exitCode = 0;
};

class InjectHookManager {
public:
    explicit InjectHookManager(ProcessMemory& process);

    void SetProcess(ProcessMemory& process) { process_ = &process; }
    void Clear(); // uninstall hooks tracking (best-effort restore)

    // Remote memory
    InjectResult RemoteAlloc(size_t size, DWORD protect = PAGE_EXECUTE_READWRITE);
    InjectResult RemoteFree(uintptr_t address);
    InjectResult RemoteProtect(uintptr_t address, size_t size, DWORD protect, DWORD* oldProtect = nullptr);

    // Injection
    InjectResult InjectDll(const std::wstring& dllPath);
    InjectResult InjectShellcode(const std::vector<uint8_t>& code, bool runThread = true, DWORD waitMs = 3000);
    InjectResult CreateRemoteThreadAt(uintptr_t start, uintptr_t parameter = 0, DWORD waitMs = 0);

    // Hooks / patches
    // Installs x64/x86 absolute jump hook. detourCode is executed first, then optionally can jmp trampoline.
    // If appendJumpToTrampoline=true, manager appends jmp-to-trampoline after detourCode.
    InjectResult InstallInlineHook(uintptr_t target,
                                   const std::vector<uint8_t>& detourCode,
                                   const std::string& name = {},
                                   size_t stolenBytes = 0,
                                   bool appendJumpToTrampoline = true);

    // Redirect target to existing address in remote process (absolute jump)
    InjectResult InstallJumpHook(uintptr_t target,
                                 uintptr_t detourAddress,
                                 const std::string& name = {},
                                 size_t stolenBytes = 0);

    InjectResult PatchBytes(uintptr_t address, const std::vector<uint8_t>& bytes, const std::string& name = {});
    InjectResult NopBytes(uintptr_t address, size_t count, const std::string& name = {});
    InjectResult RemoveHook(int id);
    InjectResult RemoveAllHooks();

    const std::vector<HookRecord>& Hooks() const { return hooks_; }
    std::string ListHooksJson() const;

    static bool ParseHexBytes(const std::string& text, std::vector<uint8_t>& out);
    static DWORD ParseProtect(const std::string& text);
    static std::string ProtectToString(DWORD protect);
    static size_t JumpPatchSize();

private:
    std::vector<uint8_t> BuildAbsJump(uintptr_t to) const;
    InjectResult WriteAbsJump(uintptr_t from, uintptr_t to);
    bool Is64BitTarget() const;
    int NextId();

    ProcessMemory* process_ = nullptr;
    std::vector<HookRecord> hooks_;
    int nextId_ = 1;
};
