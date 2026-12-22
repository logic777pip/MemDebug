#include "ProcessMemory.h"
#include <Psapi.h>
#include <sstream>
#include <iomanip>
#include <algorithm>

#pragma comment(lib, "Psapi.lib")
#pragma comment(lib, "Advapi32.lib")

ProcessMemory::~ProcessMemory() {
    Detach();
}

bool ProcessMemory::EnableDebugPrivilege() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        return false;
    }

    LUID luid{};
    if (!LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid)) {
        CloseHandle(token);
        return false;
    }

    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    const BOOL ok = AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    const DWORD err = GetLastError();
    CloseHandle(token);
    return ok && err == ERROR_SUCCESS;
}

std::vector<ProcessInfo> ProcessMemory::EnumerateProcesses() {
    std::vector<ProcessInfo> list;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        return list;
    }

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            ProcessInfo info;
            info.pid = pe.th32ProcessID;
            info.name = pe.szExeFile;

            HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
            if (h) {
                wchar_t path[MAX_PATH] = {};
                DWORD size = MAX_PATH;
                if (QueryFullProcessImageNameW(h, 0, path, &size)) {
                    info.path = path;
                }
                CloseHandle(h);
            }
            list.push_back(std::move(info));
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);

    std::sort(list.begin(), list.end(), [](const ProcessInfo& a, const ProcessInfo& b) {
        if (a.name == b.name) return a.pid < b.pid;
        return _wcsicmp(a.name.c_str(), b.name.c_str()) < 0;
    });
    return list;
}

bool ProcessMemory::Attach(DWORD pid) {
    Detach();
    handle_ = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |
                              PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                              PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                          FALSE, pid);
    if (!handle_) {
        lastError_ = GetLastError();
        return false;
    }
    pid_ = pid;
    lastError_ = 0;
    return true;
}

void ProcessMemory::Detach() {
    if (handle_ && handle_ != INVALID_HANDLE_VALUE) {
        CloseHandle(handle_);
    }
    handle_ = nullptr;
    pid_ = 0;
}

std::vector<ModuleInfo> ProcessMemory::EnumerateModules() const {
    std::vector<ModuleInfo> modules;
    if (!IsAttached()) return modules;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid_);
    if (snap == INVALID_HANDLE_VALUE) {
        lastError_ = GetLastError();
        return modules;
    }

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            ModuleInfo info;
            info.base = reinterpret_cast<uintptr_t>(me.modBaseAddr);
            info.size = static_cast<size_t>(me.modBaseSize);
            info.name = me.szModule;
            info.path = me.szExePath;
            modules.push_back(std::move(info));
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return modules;
}

std::vector<MemoryRegion> ProcessMemory::EnumerateRegions(bool committedOnly) const {
    std::vector<MemoryRegion> regions;
    if (!IsAttached()) return regions;

    SYSTEM_INFO si{};
    GetSystemInfo(&si);

    uintptr_t addr = reinterpret_cast<uintptr_t>(si.lpMinimumApplicationAddress);
    const uintptr_t maxAddr = reinterpret_cast<uintptr_t>(si.lpMaximumApplicationAddress);

    MEMORY_BASIC_INFORMATION mbi{};
    while (addr < maxAddr) {
        if (VirtualQueryEx(handle_, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == 0) {
            break;
        }

        if (!committedOnly || mbi.State == MEM_COMMIT) {
            const DWORD protect = mbi.Protect & 0xFF;
            const bool readable =
                protect == PAGE_READONLY || protect == PAGE_READWRITE || protect == PAGE_WRITECOPY ||
                protect == PAGE_EXECUTE_READ || protect == PAGE_EXECUTE_READWRITE ||
                protect == PAGE_EXECUTE_WRITECOPY;
            if (!committedOnly || readable) {
                MemoryRegion region;
                region.base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
                region.size = mbi.RegionSize;
                region.protect = mbi.Protect;
                region.state = mbi.State;
                region.type = mbi.Type;
                regions.push_back(region);
            }
        }

        const uintptr_t next = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (next <= addr) break;
        addr = next;
    }
    return regions;
}

bool ProcessMemory::Read(uintptr_t address, void* buffer, size_t size) const {
    if (!IsAttached() || !buffer || size == 0) return false;
    SIZE_T read = 0;
    if (!ReadProcessMemory(handle_, reinterpret_cast<LPCVOID>(address), buffer, size, &read) ||
        read != size) {
        lastError_ = GetLastError();
        return false;
    }
    lastError_ = 0;
    return true;
}

bool ProcessMemory::Write(uintptr_t address, const void* buffer, size_t size) const {
    if (!IsAttached() || !buffer || size == 0) return false;

    DWORD oldProtect = 0;
    const BOOL protectedOk =
        VirtualProtectEx(handle_, reinterpret_cast<LPVOID>(address), size, PAGE_EXECUTE_READWRITE, &oldProtect);

    SIZE_T written = 0;
    const BOOL ok =
        WriteProcessMemory(handle_, reinterpret_cast<LPVOID>(address), buffer, size, &written);

    if (protectedOk) {
        DWORD temp = 0;
        VirtualProtectEx(handle_, reinterpret_cast<LPVOID>(address), size, oldProtect, &temp);
    }

    if (!ok || written != size) {
        lastError_ = GetLastError();
        return false;
    }
    lastError_ = 0;
    return true;
}

std::vector<uint8_t> ProcessMemory::ReadBytes(uintptr_t address, size_t size) const {
    std::vector<uint8_t> data(size);
    if (!Read(address, data.data(), size)) {
        data.clear();
    }
    return data;
}

bool ProcessMemory::WriteBytes(uintptr_t address, const std::vector<uint8_t>& data) const {
    if (data.empty()) return false;
    return Write(address, data.data(), data.size());
}

std::wstring ProcessMemory::FormatLastError() const {
    if (lastError_ == 0) return L"OK";
    wchar_t* msg = nullptr;
    FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                   nullptr, lastError_, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                   reinterpret_cast<LPWSTR>(&msg), 0, nullptr);
    std::wstring result = msg ? msg : L"Unknown error";
    if (msg) LocalFree(msg);
    while (!result.empty() && (result.back() == L'\r' || result.back() == L'\n')) {
        result.pop_back();
    }
    return L"Error " + std::to_wstring(lastError_) + L": " + result;
}

