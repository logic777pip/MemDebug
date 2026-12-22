#include "InjectHook.h"

#include <Windows.h>
#include <shlwapi.h>
#pragma comment(lib, "Shlwapi.lib")
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <cstring>

namespace {
std::string WideToUtf8(const std::wstring& s) {
    if (s.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    std::string out(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), out.data(), n, nullptr, nullptr);
    return out;
}
std::string Hex(uintptr_t a) {
    std::ostringstream oss;
    oss << "0x" << std::hex << std::uppercase << a;
    return oss.str();
}
std::string LastErr() {
    DWORD e = GetLastError();
    wchar_t* msg = nullptr;
    FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                   nullptr, e, 0, (LPWSTR)&msg, 0, nullptr);
    std::string s = "Error " + std::to_string(e);
    if (msg) {
        s += ": " + WideToUtf8(msg);
        LocalFree(msg);
    }
    while (!s.empty() && (s.back()=='\r' || s.back()=='\n' || s.back()==' ')) s.pop_back();
    return s;
}
} // namespace

InjectHookManager::InjectHookManager(ProcessMemory& process) : process_(&process) {}

void InjectHookManager::Clear() {
    RemoveAllHooks();
    hooks_.clear();
}

bool InjectHookManager::Is64BitTarget() const {
#if defined(_WIN64)
    if (!process_ || !process_->IsAttached()) return true;
    BOOL wow64 = FALSE;
    // If target is WOW64 => 32-bit process on 64-bit OS
    if (IsWow64Process(process_->GetHandle(), &wow64)) {
        return wow64 == FALSE;
    }
    return true;
#else
    return false;
#endif
}

size_t InjectHookManager::JumpPatchSize() {
#if defined(_WIN64)
    return 12; // mov rax, imm64; jmp rax
#else
    return 5; // jmp rel32
#endif
}

std::vector<uint8_t> InjectHookManager::BuildAbsJump(uintptr_t to) const {
    std::vector<uint8_t> code;
#if defined(_WIN64)
    // 48 B8 imm64 | FF E0
    code.resize(12);
    code[0] = 0x48;
    code[1] = 0xB8;
    std::memcpy(code.data() + 2, &to, 8);
    code[10] = 0xFF;
    code[11] = 0xE0;
#else
    // E9 rel32 - relative from next instruction; caller must pass correct relative encoding via WriteAbsJump
    code.resize(5);
    code[0] = 0xE9;
    int32_t rel = 0;
    std::memcpy(code.data() + 1, &rel, 4);
#endif
    return code;
}

InjectResult InjectHookManager::WriteAbsJump(uintptr_t from, uintptr_t to) {
    InjectResult r;
    if (!process_ || !process_->IsAttached()) {
        r.message = "not attached";
        return r;
    }
#if defined(_WIN64)
    auto code = BuildAbsJump(to);
#else
    std::vector<uint8_t> code(5);
    code[0] = 0xE9;
    const int32_t rel = (int32_t)((int64_t)to - (int64_t)(from + 5));
    std::memcpy(code.data() + 1, &rel, 4);
#endif
    if (!process_->WriteBytes(from, code)) {
        r.message = "write jump failed: " + WideToUtf8(process_->FormatLastError());
        return r;
    }
    r.ok = true;
    r.address = from;
    r.message = "jump written";
    return r;
}

int InjectHookManager::NextId() { return nextId_++; }

bool InjectHookManager::ParseHexBytes(const std::string& text, std::vector<uint8_t>& out) {
    out.clear();
    std::string f;
    f.reserve(text.size());
    for (char c : text) {
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '-' || c == ',') continue;
        f.push_back(c);
    }
    if (f.empty() || (f.size() % 2)) return false;
    for (size_t i = 0; i < f.size(); i += 2) {
        try {
            out.push_back((uint8_t)std::stoul(f.substr(i, 2), nullptr, 16));
        } catch (...) {
            out.clear();
            return false;
        }
    }
    return !out.empty();
}

DWORD InjectHookManager::ParseProtect(const std::string& text) {
    std::string s = text;
    std::transform(s.begin(), s.end(), s.begin(), ::tolower);
    if (s == "r" || s == "readonly" || s == "page_readonly") return PAGE_READONLY;
    if (s == "rw" || s == "readwrite" || s == "page_readwrite") return PAGE_READWRITE;
    if (s == "rx" || s == "execute_read" || s == "page_execute_read") return PAGE_EXECUTE_READ;
    if (s == "rwx" || s == "execute_readwrite" || s == "page_execute_readwrite" || s.empty()) return PAGE_EXECUTE_READWRITE;
    if (s == "x" || s == "execute" || s == "page_execute") return PAGE_EXECUTE;
    return PAGE_EXECUTE_READWRITE;
}

std::string InjectHookManager::ProtectToString(DWORD protect) {
    switch (protect & 0xFF) {
    case PAGE_READONLY: return "r";
    case PAGE_READWRITE: return "rw";
    case PAGE_EXECUTE: return "x";
    case PAGE_EXECUTE_READ: return "rx";
    case PAGE_EXECUTE_READWRITE: return "rwx";
    default: return std::to_string(protect);
    }
}

InjectResult InjectHookManager::RemoteAlloc(size_t size, DWORD protect) {
    InjectResult r;
    if (!process_ || !process_->IsAttached()) { r.message = "not attached"; return r; }
    if (size == 0) { r.message = "size=0"; return r; }
    LPVOID p = VirtualAllocEx(process_->GetHandle(), nullptr, size, MEM_COMMIT | MEM_RESERVE, protect);
    if (!p) { r.message = "VirtualAllocEx failed: " + LastErr(); return r; }
    r.ok = true;
    r.address = (uintptr_t)p;
    r.message = "allocated " + std::to_string(size) + " bytes at " + Hex(r.address);
    return r;
}

InjectResult InjectHookManager::RemoteFree(uintptr_t address) {
    InjectResult r;
    if (!process_ || !process_->IsAttached()) { r.message = "not attached"; return r; }
    if (!VirtualFreeEx(process_->GetHandle(), (LPVOID)address, 0, MEM_RELEASE)) {
        r.message = "VirtualFreeEx failed: " + LastErr();
        return r;
    }
    r.ok = true;
    r.address = address;
    r.message = "freed " + Hex(address);
    return r;
}

InjectResult InjectHookManager::RemoteProtect(uintptr_t address, size_t size, DWORD protect, DWORD* oldProtect) {
    InjectResult r;
    if (!process_ || !process_->IsAttached()) { r.message = "not attached"; return r; }
    DWORD old = 0;
    if (!VirtualProtectEx(process_->GetHandle(), (LPVOID)address, size, protect, &old)) {
        r.message = "VirtualProtectEx failed: " + LastErr();
        return r;
    }
    if (oldProtect) *oldProtect = old;
    r.ok = true;
    r.address = address;
    r.message = "protect changed";
    return r;
}

InjectResult InjectHookManager::CreateRemoteThreadAt(uintptr_t start, uintptr_t parameter, DWORD waitMs) {
    InjectResult r;
    if (!process_ || !process_->IsAttached()) { r.message = "not attached"; return r; }
    HANDLE th = CreateRemoteThread(process_->GetHandle(), nullptr, 0,
                                   (LPTHREAD_START_ROUTINE)start, (LPVOID)parameter, 0, &r.threadId);
    if (!th) {
        r.message = "CreateRemoteThread failed: " + LastErr();
        return r;
    }
    if (waitMs > 0) {
        DWORD wr = WaitForSingleObject(th, waitMs);
        if (wr == WAIT_OBJECT_0) {
            GetExitCodeThread(th, &r.exitCode);
        }
    }
    CloseHandle(th);
    r.ok = true;
    r.address = start;
    r.message = "remote thread created tid=" + std::to_string(r.threadId);
    return r;
}

InjectResult InjectHookManager::InjectDll(const std::wstring& dllPath) {
    InjectResult r;
    if (!process_ || !process_->IsAttached()) { r.message = "not attached"; return r; }
    if (dllPath.empty()) { r.message = "empty dll path"; return r; }
    if (GetFileAttributesW(dllPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        r.message = "dll file not found";
        return r;
    }

    const size_t bytes = (dllPath.size() + 1) * sizeof(wchar_t);
    auto alloc = RemoteAlloc(bytes, PAGE_READWRITE);
    if (!alloc.ok) return alloc;

    if (!process_->Write(alloc.address, dllPath.c_str(), bytes)) {
        RemoteFree(alloc.address);
        r.message = "write path failed: " + WideToUtf8(process_->FormatLastError());
        return r;
    }

    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    auto loadLib = (LPTHREAD_START_ROUTINE)GetProcAddress(k32, "LoadLibraryW");
    if (!loadLib) {
        RemoteFree(alloc.address);
        r.message = "GetProcAddress LoadLibraryW failed";
        return r;
    }

    HANDLE th = CreateRemoteThread(process_->GetHandle(), nullptr, 0, loadLib, (LPVOID)alloc.address, 0, &r.threadId);
    if (!th) {
        RemoteFree(alloc.address);
        r.message = "CreateRemoteThread failed: " + LastErr();
        return r;
    }
    WaitForSingleObject(th, 10000);
    GetExitCodeThread(th, &r.exitCode);
    CloseHandle(th);
    // path memory intentionally left; could free after load
    RemoteFree(alloc.address);

    if (r.exitCode == 0) {
        r.message = "LoadLibraryW returned NULL (injection likely failed; check arch/bitness/path)";
        return r;
    }
    r.ok = true;
    r.address = (uintptr_t)r.exitCode; // module handle truncated on x64 if only DWORD - note limitation
#if defined(_WIN64)
    r.message = "DLL injected (remote LoadLibraryW succeeded). module handle low32=" + Hex(r.exitCode) +
                " path=" + WideToUtf8(dllPath);
#else
    r.address = r.exitCode;
    r.message = "DLL injected at " + Hex(r.address);
#endif
    // Better: re-enumerate modules to find matching path
    auto mods = process_->EnumerateModules();
    for (const auto& m : mods) {
        if (_wcsicmp(m.path.c_str(), dllPath.c_str()) == 0 || _wcsicmp(m.name.c_str(), PathFindFileNameW(dllPath.c_str())) == 0) {
            r.address = m.base;
            r.message = "DLL injected base=" + Hex(m.base) + " name=" + WideToUtf8(m.name);
            break;
        }
    }
    return r;
}

InjectResult InjectHookManager::InjectShellcode(const std::vector<uint8_t>& code, bool runThread, DWORD waitMs) {
    InjectResult r;
    if (!process_ || !process_->IsAttached()) { r.message = "not attached"; return r; }
    if (code.empty()) { r.message = "empty shellcode"; return r; }

    auto alloc = RemoteAlloc(code.size(), PAGE_EXECUTE_READWRITE);
    if (!alloc.ok) return alloc;
    if (!process_->WriteBytes(alloc.address, code)) {
        RemoteFree(alloc.address);
        r.message = "write shellcode failed: " + WideToUtf8(process_->FormatLastError());
        return r;
    }
    r.address = alloc.address;
    if (runThread) {
        auto th = CreateRemoteThreadAt(alloc.address, 0, waitMs);
        if (!th.ok) {
            r.message = th.message + " (shellcode still allocated at " + Hex(alloc.address) + ")";
            r.address = alloc.address;
            return r;
        }
        r.threadId = th.threadId;
        r.exitCode = th.exitCode;
        r.ok = true;
        r.message = "shellcode injected+run at " + Hex(alloc.address) + " tid=" + std::to_string(th.threadId);
        return r;
    }
    r.ok = true;
    r.message = "shellcode written at " + Hex(alloc.address) + " (not executed)";
    return r;
}

InjectResult InjectHookManager::InstallInlineHook(uintptr_t target,
                                                  const std::vector<uint8_t>& detourCode,
                                                  const std::string& name,
                                                  size_t stolenBytes,
                                                  bool appendJumpToTrampoline) {
    InjectResult r;
    if (!process_ || !process_->IsAttached()) { r.message = "not attached"; return r; }
    if (!target) { r.message = "invalid target"; return r; }
    if (detourCode.empty()) { r.message = "empty detour code"; return r; }

    const size_t jmpSize = JumpPatchSize();
    if (stolenBytes == 0) stolenBytes = jmpSize;
    if (stolenBytes < jmpSize) {
        r.message = "stolen_bytes must be >= " + std::to_string(jmpSize);
        return r;
    }

    auto original = process_->ReadBytes(target, stolenBytes);
    if (original.size() != stolenBytes) {
        r.message = "read target failed: " + WideToUtf8(process_->FormatLastError());
        return r;
    }

    // trampoline: original stolen + jump back to target+stolen
    std::vector<uint8_t> trampolineBytes = original;
#if defined(_WIN64)
    auto backJmp = BuildAbsJump(target + stolenBytes);
    trampolineBytes.insert(trampolineBytes.end(), backJmp.begin(), backJmp.end());
#else
    {
        // placeholder; fill after allocation for rel32 accuracy? For x86 build abs via Write after alloc
        trampolineBytes.insert(trampolineBytes.end(), 5, 0x90);
    }
#endif

    auto trampAlloc = RemoteAlloc(trampolineBytes.size(), PAGE_EXECUTE_READWRITE);
    if (!trampAlloc.ok) return trampAlloc;
#if defined(_WIN64)
    if (!process_->WriteBytes(trampAlloc.address, trampolineBytes)) {
        RemoteFree(trampAlloc.address);
        r.message = "write trampoline failed";
        return r;
    }
#else
    {
        std::vector<uint8_t> tb = original;
        std::vector<uint8_t> j(5);
        j[0] = 0xE9;
        int32_t rel = (int32_t)((int64_t)(target + stolenBytes) - (int64_t)(trampAlloc.address + original.size() + 5));
        std::memcpy(j.data() + 1, &rel, 4);
        tb.insert(tb.end(), j.begin(), j.end());
        if (!process_->WriteBytes(trampAlloc.address, tb)) {
            RemoteFree(trampAlloc.address);
            r.message = "write trampoline failed";
            return r;
        }
    }
#endif

    // detour cave: user code [+ jump trampoline]
    std::vector<uint8_t> cave = detourCode;
    if (appendJumpToTrampoline) {
#if defined(_WIN64)
        auto toTramp = BuildAbsJump(trampAlloc.address);
        cave.insert(cave.end(), toTramp.begin(), toTramp.end());
#else
        cave.insert(cave.end(), 5, 0x90);
#endif
    }
    auto caveAlloc = RemoteAlloc(cave.size() + 16, PAGE_EXECUTE_READWRITE);
    if (!caveAlloc.ok) {
        RemoteFree(trampAlloc.address);
        return caveAlloc;
    }
#if defined(_WIN64)
    if (!process_->WriteBytes(caveAlloc.address, cave)) {
        RemoteFree(caveAlloc.address);
        RemoteFree(trampAlloc.address);
        r.message = "write detour failed";
        return r;
    }
#else
    if (appendJumpToTrampoline) {
        std::vector<uint8_t> c = detourCode;
        std::vector<uint8_t> j(5);
        j[0] = 0xE9;
        int32_t rel = (int32_t)((int64_t)trampAlloc.address - (int64_t)(caveAlloc.address + detourCode.size() + 5));
        std::memcpy(j.data() + 1, &rel, 4);
        c.insert(c.end(), j.begin(), j.end());
        if (!process_->WriteBytes(caveAlloc.address, c)) {
            RemoteFree(caveAlloc.address);
            RemoteFree(trampAlloc.address);
            r.message = "write detour failed";
            return r;
        }
    } else {
        if (!process_->WriteBytes(caveAlloc.address, cave)) {
            RemoteFree(caveAlloc.address);
            RemoteFree(trampAlloc.address);
            r.message = "write detour failed";
            return r;
        }
    }
#endif

    // patch target -> cave
    auto wr = WriteAbsJump(target, caveAlloc.address);
    if (!wr.ok) {
        RemoteFree(caveAlloc.address);
        RemoteFree(trampAlloc.address);
        return wr;
    }
    // NOP remaining stolen bytes if any
    if (stolenBytes > jmpSize) {
        std::vector<uint8_t> nops(stolenBytes - jmpSize, 0x90);
        process_->WriteBytes(target + jmpSize, nops);
    }

    HookRecord rec;
    rec.id = NextId();
    rec.type = HookType::Inline;
    rec.name = name.empty() ? ("hook_" + std::to_string(rec.id)) : name;
    rec.target = target;
    rec.detour = caveAlloc.address;
    rec.trampoline = trampAlloc.address;
    rec.patchSize = stolenBytes;
    rec.original = original;
    rec.active = true;
    rec.ownsDetour = true;
    rec.ownsTrampoline = true;
    hooks_.push_back(rec);

    r.ok = true;
    r.address = target;
    r.message = "inline hook installed id=" + std::to_string(rec.id) +
                " target=" + Hex(target) +
                " detour=" + Hex(rec.detour) +
                " trampoline=" + Hex(rec.trampoline);
    return r;
}

InjectResult InjectHookManager::InstallJumpHook(uintptr_t target,
                                                uintptr_t detourAddress,
                                                const std::string& name,
                                                size_t stolenBytes) {
    InjectResult r;
    if (!process_ || !process_->IsAttached()) { r.message = "not attached"; return r; }
    const size_t jmpSize = JumpPatchSize();
    if (stolenBytes == 0) stolenBytes = jmpSize;
    if (stolenBytes < jmpSize) { r.message = "stolen_bytes too small"; return r; }

    auto original = process_->ReadBytes(target, stolenBytes);
    if (original.size() != stolenBytes) {
        r.message = "read target failed";
        return r;
    }

    // trampoline still useful
    auto trampAlloc = RemoteAlloc(stolenBytes + JumpPatchSize() + 8, PAGE_EXECUTE_READWRITE);
    if (!trampAlloc.ok) return trampAlloc;
#if defined(_WIN64)
    std::vector<uint8_t> tb = original;
    auto back = BuildAbsJump(target + stolenBytes);
    tb.insert(tb.end(), back.begin(), back.end());
    process_->WriteBytes(trampAlloc.address, tb);
#else
    std::vector<uint8_t> tb = original;
    std::vector<uint8_t> j(5, 0);
    j[0] = 0xE9;
    int32_t rel = (int32_t)((int64_t)(target + stolenBytes) - (int64_t)(trampAlloc.address + original.size() + 5));
    std::memcpy(j.data() + 1, &rel, 4);
    tb.insert(tb.end(), j.begin(), j.end());
    process_->WriteBytes(trampAlloc.address, tb);
#endif

    auto wr = WriteAbsJump(target, detourAddress);
    if (!wr.ok) {
        RemoteFree(trampAlloc.address);
        return wr;
    }
    if (stolenBytes > jmpSize) {
        std::vector<uint8_t> nops(stolenBytes - jmpSize, 0x90);
        process_->WriteBytes(target + jmpSize, nops);
    }

    HookRecord rec;
    rec.id = NextId();
    rec.type = HookType::Inline;
    rec.name = name.empty() ? ("jump_" + std::to_string(rec.id)) : name;
    rec.target = target;
    rec.detour = detourAddress;
    rec.trampoline = trampAlloc.address;
    rec.patchSize = stolenBytes;
    rec.original = original;
    rec.active = true;
    rec.ownsDetour = false;
    rec.ownsTrampoline = true;
    hooks_.push_back(rec);

    r.ok = true;
    r.address = target;
    r.message = "jump hook installed id=" + std::to_string(rec.id) +
                " target=" + Hex(target) + " detour=" + Hex(detourAddress) +
                " trampoline=" + Hex(rec.trampoline);
    return r;
}

InjectResult InjectHookManager::PatchBytes(uintptr_t address, const std::vector<uint8_t>& bytes, const std::string& name) {
    InjectResult r;
    if (!process_ || !process_->IsAttached()) { r.message = "not attached"; return r; }
    if (bytes.empty()) { r.message = "empty patch"; return r; }
    auto original = process_->ReadBytes(address, bytes.size());
    if (original.size() != bytes.size()) {
        r.message = "read failed before patch";
        return r;
    }
    if (!process_->WriteBytes(address, bytes)) {
        r.message = "patch write failed: " + WideToUtf8(process_->FormatLastError());
        return r;
    }
    HookRecord rec;
    rec.id = NextId();
    rec.type = HookType::Patch;
    rec.name = name.empty() ? ("patch_" + std::to_string(rec.id)) : name;
    rec.target = address;
    rec.patchSize = bytes.size();
    rec.original = original;
    rec.active = true;
    hooks_.push_back(rec);
    r.ok = true;
    r.address = address;
    r.message = "patch applied id=" + std::to_string(rec.id);
    return r;
}

InjectResult InjectHookManager::NopBytes(uintptr_t address, size_t count, const std::string& name) {
    if (count == 0) {
        InjectResult r; r.message = "count=0"; return r;
    }
    return PatchBytes(address, std::vector<uint8_t>(count, 0x90), name.empty() ? "nop" : name);
}

InjectResult InjectHookManager::RemoveHook(int id) {
    InjectResult r;
    if (!process_ || !process_->IsAttached()) { r.message = "not attached"; return r; }
    for (auto it = hooks_.begin(); it != hooks_.end(); ++it) {
        if (it->id != id) continue;
        if (it->active && !it->original.empty()) {
            if (!process_->WriteBytes(it->target, it->original)) {
                r.message = "restore original failed";
                return r;
            }
        }
        if (it->ownsDetour && it->detour) RemoteFree(it->detour);
        if (it->ownsTrampoline && it->trampoline) RemoteFree(it->trampoline);
        r.ok = true;
        r.message = "removed hook id=" + std::to_string(id);
        r.address = it->target;
        hooks_.erase(it);
        return r;
    }
    r.message = "hook id not found";
    return r;
}

InjectResult InjectHookManager::RemoveAllHooks() {
    InjectResult r;
    r.ok = true;
    std::vector<int> ids;
    for (const auto& h : hooks_) ids.push_back(h.id);
    for (int id : ids) {
        auto one = RemoveHook(id);
        if (!one.ok) {
            r.ok = false;
            r.message += one.message + "; ";
        }
    }
    if (r.message.empty()) r.message = "all hooks removed";
    return r;
}

std::string InjectHookManager::ListHooksJson() const {
    std::ostringstream oss;
    oss << "[";
    for (size_t i = 0; i < hooks_.size(); ++i) {
        const auto& h = hooks_[i];
        if (i) oss << ',';
        oss << "{\"id\":" << h.id
            << ",\"name\":\"" << h.name << "\""
            << ",\"type\":\"" << (h.type == HookType::Inline ? "inline" : "patch") << "\""
            << ",\"target\":\"" << Hex(h.target) << "\""
            << ",\"detour\":\"" << Hex(h.detour) << "\""
            << ",\"trampoline\":\"" << Hex(h.trampoline) << "\""
            << ",\"patch_size\":" << h.patchSize
            << ",\"active\":" << (h.active ? "true" : "false")
            << "}";
    }
    oss << "]";
    return oss.str();
}
