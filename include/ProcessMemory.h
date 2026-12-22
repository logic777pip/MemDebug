#pragma once

#include <Windows.h>
#include <TlHelp32.h>
#include <string>
#include <vector>
#include <cstdint>
#include <optional>

struct ProcessInfo {
    DWORD pid = 0;
    std::wstring name;
    std::wstring path;
};

struct ModuleInfo {
    uintptr_t base = 0;
    size_t size = 0;
    std::wstring name;
    std::wstring path;
};

struct MemoryRegion {
    uintptr_t base = 0;
    size_t size = 0;
    DWORD protect = 0;
    DWORD state = 0;
    DWORD type = 0;
};

class ProcessMemory {
public:
    ProcessMemory() = default;
    ~ProcessMemory();

    ProcessMemory(const ProcessMemory&) = delete;
    ProcessMemory& operator=(const ProcessMemory&) = delete;

    static std::vector<ProcessInfo> EnumerateProcesses();
    static bool EnableDebugPrivilege();

    bool Attach(DWORD pid);
    void Detach();
    bool IsAttached() const { return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE; }
    DWORD GetPid() const { return pid_; }
    HANDLE GetHandle() const { return handle_; }

    std::vector<ModuleInfo> EnumerateModules() const;
    std::vector<MemoryRegion> EnumerateRegions(bool committedOnly = true) const;

    bool Read(uintptr_t address, void* buffer, size_t size) const;
    bool Write(uintptr_t address, const void* buffer, size_t size) const;

    template <typename T>
    bool ReadValue(uintptr_t address, T& out) const {
        return Read(address, &out, sizeof(T));
    }

    template <typename T>
    bool WriteValue(uintptr_t address, const T& value) const {
        return Write(address, &value, sizeof(T));
    }

    std::vector<uint8_t> ReadBytes(uintptr_t address, size_t size) const;
    bool WriteBytes(uintptr_t address, const std::vector<uint8_t>& data) const;

    std::wstring FormatLastError() const;

private:
    HANDLE handle_ = nullptr;
    DWORD pid_ = 0;
    mutable DWORD lastError_ = 0;
};
