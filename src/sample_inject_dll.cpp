#include <Windows.h>

// Simple x64/x86 DLL for local injection testing.
BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(module);
        MessageBoxW(nullptr, L"SampleInjectDll loaded in target process.", L"MemDebug Inject", MB_OK | MB_ICONINFORMATION);
    }
    return TRUE;
}
