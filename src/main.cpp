#include "AppWindow.h"

int APIENTRY wWinMain(HINSTANCE instance, HINSTANCE, LPWSTR, int) {
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    AppWindow app;
    if (!app.Create(instance)) {
        MessageBoxW(nullptr, L"Failed to create window.", L"MemDebug", MB_ICONERROR);
        return 1;
    }
    return app.Run();
}
