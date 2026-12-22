#include "AppWindow.h"

#include <CommCtrl.h>
#include <commdlg.h>
#include <windowsx.h>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <cctype>
#include <cstring>
#include <shlwapi.h>

#pragma comment(lib, "Comctl32.lib")
#pragma comment(lib, "Comdlg32.lib")
#pragma comment(linker, "\"/manifestdependency:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

namespace {
constexpr int IDC_BTN_PROCESS = 1001;
constexpr int IDC_EDIT_ADDRESS = 1002;
constexpr int IDC_BTN_GOTO = 1003;
constexpr int IDC_BTN_REFRESH = 1004;
constexpr int IDC_CMB_MODULE = 1005;
constexpr int IDC_BTN_MODULE_BASE = 1006;
constexpr int IDC_EDIT_HEX = 1007;
constexpr int IDC_CMB_SCAN_TYPE = 1008;
constexpr int IDC_CMB_VALUE_TYPE = 1009;
constexpr int IDC_EDIT_VALUE_A = 1010;
constexpr int IDC_EDIT_VALUE_B = 1011;
constexpr int IDC_BTN_FIRST_SCAN = 1012;
constexpr int IDC_BTN_NEXT_SCAN = 1013;
constexpr int IDC_BTN_NEW_SCAN = 1014;
constexpr int IDC_LIST_SCAN = 1015;
constexpr int IDC_CMB_WRITE_TYPE = 1016;
constexpr int IDC_EDIT_WRITE_VALUE = 1017;
constexpr int IDC_BTN_WRITE = 1018;
constexpr int IDC_BTN_ADD_ADDRESS = 1019;
constexpr int IDC_LIST_ADDRESS = 1020;
constexpr int IDC_STATUS = 1021;
constexpr int IDC_LBL_PROCESS = 1022;
constexpr int IDC_PROC_LIST = 2001;
constexpr int IDC_PROC_FILTER = 2002;
constexpr int IDC_PROC_OK = 2003;
constexpr int IDC_PROC_CANCEL = 2004;
constexpr int IDC_PROC_REFRESH = 2005;
constexpr int IDC_EDIT_AI_CHAT = 1101;
constexpr int IDC_EDIT_AI_INPUT = 1102;
constexpr int IDC_BTN_AI_SEND = 1103;
constexpr int IDC_BTN_AI_SETTINGS = 1104;
constexpr int IDC_BTN_AI_CLEAR = 1105;
constexpr int IDC_LBL_AI_STATUS = 1106;
constexpr int IDC_BTN_INJECT_DLL = 1201;
constexpr int IDC_BTN_INJECT_SC = 1202;
constexpr int IDC_BTN_REMOVE_HOOK = 1203;
constexpr int IDC_BTN_REMOVE_ALL_HOOKS = 1204;
constexpr int IDC_EDIT_SHELLCODE = 1205;
constexpr int IDC_LIST_HOOKS = 1206;
constexpr int IDC_AI_BASE = 2101;
constexpr int IDC_AI_KEY = 2102;
constexpr int IDC_AI_MODEL = 2103;
constexpr int IDC_AI_TEMP = 2104;
constexpr int IDC_AI_TIMEOUT = 2105;
constexpr int IDC_AI_SYS = 2106;
constexpr int IDC_AI_SAVE = 2107;
constexpr int IDC_AI_CANCEL = 2108;
constexpr UINT WM_AI_DONE = WM_APP + 51;
constexpr UINT WM_AI_UI_TASK = WM_APP + 52;
constexpr UINT WM_AI_REFRESH = WM_APP + 53;

constexpr UINT_PTR TIMER_REFRESH = 1;
constexpr UINT_PTR TIMER_FREEZE = 2;

std::wstring ToHex(uintptr_t value) {
    std::wstringstream ss;
    ss << L"0x" << std::uppercase << std::hex << value;
    return ss.str();
}

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring out(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

std::string WideToUtf8(const std::wstring& s) {
    if (s.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
    std::string out(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), out.data(), n, nullptr, nullptr);
    return out;
}

const wchar_t* ValueTypeName(ScanValueType t) {
    switch (t) {
    case ScanValueType::Int8: return L"1 Byte";
    case ScanValueType::Int16: return L"2 Bytes";
    case ScanValueType::Int32: return L"4 Bytes";
    case ScanValueType::Int64: return L"8 Bytes";
    case ScanValueType::Float: return L"Float";
    case ScanValueType::Double: return L"Double";
    case ScanValueType::Bytes: return L"AOB";
    }
    return L"4 Bytes";
}

ScanCompareType IndexToCompare(int idx) {
    switch (idx) {
    case 0: return ScanCompareType::Exact;
    case 1: return ScanCompareType::Bigger;
    case 2: return ScanCompareType::Smaller;
    case 3: return ScanCompareType::Between;
    case 4: return ScanCompareType::UnknownInitial;
    case 5: return ScanCompareType::Changed;
    case 6: return ScanCompareType::Unchanged;
    case 7: return ScanCompareType::Increased;
    case 8: return ScanCompareType::Decreased;
    default: return ScanCompareType::Exact;
    }
}

bool ContainsI(const std::wstring& hay, const wchar_t* needle) {
    if (!needle || !needle[0]) return true;
    std::wstring h = hay;
    std::wstring n = needle;
    for (auto& c : h) c = towlower(c);
    for (auto& c : n) c = towlower(c);
    return h.find(n) != std::wstring::npos;
}

} // namespace

AppWindow::AppWindow() {
    InitializeCriticalSection(&aiLock_);
    aiUiDoneEvent_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
}

AppWindow::~AppWindow() {
    if (aiThread_) {
        WaitForSingleObject(aiThread_, 3000);
        CloseHandle(aiThread_);
        aiThread_ = nullptr;
    }
    if (aiUiDoneEvent_) CloseHandle(aiUiDoneEvent_);
    DeleteCriticalSection(&aiLock_);
    if (font_) DeleteObject(font_);
    if (monoFont_) DeleteObject(monoFont_);
}

bool AppWindow::Create(HINSTANCE instance) {
    instance_ = instance;
    ProcessMemory::EnableDebugPrivilege();

    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES | ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&icc);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = AppWindow::WndProc;
    wc.hInstance = instance_;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    wc.lpszClassName = L"CELikeMemoryToolWnd";
    wc.hIcon = LoadIcon(nullptr, IDI_APPLICATION);
    wc.hIconSm = wc.hIcon;
    if (!RegisterClassExW(&wc)) return false;

    hwnd_ = CreateWindowExW(
        0, wc.lpszClassName, L"MemDebug - Local Memory Debugger",
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
        CW_USEDEFAULT, CW_USEDEFAULT, 1180, 760,
        nullptr, nullptr, instance_, this);

    if (!hwnd_) return false;
    ShowWindow(hwnd_, SW_SHOW);
    UpdateWindow(hwnd_);
    return true;
}

int AppWindow::Run() {
    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return static_cast<int>(msg.wParam);
}

LRESULT CALLBACK AppWindow::WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    AppWindow* self = nullptr;
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        self = static_cast<AppWindow*>(cs->lpCreateParams);
        self->hwnd_ = hwnd;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    } else {
        self = reinterpret_cast<AppWindow*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    }
    if (self) return self->HandleMessage(msg, wParam, lParam);
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

LRESULT AppWindow::HandleMessage(UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE:
        OnCreate();
        return 0;
    case WM_SIZE:
        OnSize(LOWORD(lParam), HIWORD(lParam));
        return 0;
    case WM_COMMAND:
        OnCommand(wParam, lParam);
        return 0;
    case WM_NOTIFY:
        OnNotify(lParam);
        return 0;
    case WM_TIMER:
        OnTimer(wParam);
        return 0;
    case WM_DESTROY:
        OnDestroy();
        return 0;
    case WM_AI_DONE:
        OnAiChatDone();
        return 0;
    case WM_AI_REFRESH:
        RefreshMemoryView();
        RebuildScanListFromScanner();
        RebuildAddressListUi();
        RebuildHookListUi();
        return 0;
    case WM_AI_UI_TASK: {
        std::function<std::string()> task;
        EnterCriticalSection(&aiLock_);
        task = std::move(aiUiTask_);
        LeaveCriticalSection(&aiLock_);
        std::string result;
        if (task) {
            try { result = task(); } catch (...) { result = "{\"ok\":false,\"error\":\"ui task exception\"}"; }
        }
        EnterCriticalSection(&aiLock_);
        aiUiResult_ = std::move(result);
        LeaveCriticalSection(&aiLock_);
        if (aiUiDoneEvent_) SetEvent(aiUiDoneEvent_);
        return 0;
    }
    default:
        return DefWindowProcW(hwnd_, msg, wParam, lParam);
    }
}

void AppWindow::OnCreate() {
    font_ = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                        OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                        DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
    monoFont_ = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                            FIXED_PITCH | FF_MODERN, L"Consolas");
    CreateControls();
    RECT rc{};
    GetClientRect(hwnd_, &rc);
    LayoutControls(rc.right - rc.left, rc.bottom - rc.top);
    SetTimer(hwnd_, TIMER_REFRESH, 500, nullptr);
    SetTimer(hwnd_, TIMER_FREEZE, 100, nullptr);
    UpdateStatus(L"Ready. Select a local process for development debugging.");
}

void AppWindow::CreateControls() {
    auto makeBtn = [&](int id, const wchar_t* text) {
        HWND h = CreateWindowW(L"BUTTON", text, WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                               0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance_, nullptr);
        SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
        return h;
    };
    auto makeEdit = [&](int id, bool multi = false) {
        DWORD style = WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL;
        if (multi) style = WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | WS_HSCROLL |
                           ES_MULTILINE | ES_AUTOVSCROLL | ES_AUTOHSCROLL | ES_READONLY;
        HWND h = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", style,
                                 0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance_, nullptr);
        SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(multi ? monoFont_ : font_), TRUE);
        return h;
    };
    auto makeCombo = [&](int id) {
        HWND h = CreateWindowW(L"COMBOBOX", L"", WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_VSCROLL,
                               0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance_, nullptr);
        SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
        return h;
    };
    auto makeList = [&](int id) {
        HWND h = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                                 WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                                 0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance_, nullptr);
        SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
        ListView_SetExtendedListViewStyle(h, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
        return h;
    };

    btnProcess_ = makeBtn(IDC_BTN_PROCESS, L"Select Process...");
    lblProcess_ = CreateWindowW(L"STATIC", L"No process attached", WS_CHILD | WS_VISIBLE,
                                0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_LBL_PROCESS)), instance_, nullptr);
    SendMessageW(lblProcess_, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
    editAddress_ = makeEdit(IDC_EDIT_ADDRESS);
    SetWindowTextW(editAddress_, L"0x0");
    btnGoto_ = makeBtn(IDC_BTN_GOTO, L"Go");
    btnRefresh_ = makeBtn(IDC_BTN_REFRESH, L"Refresh");
    cmbModule_ = makeCombo(IDC_CMB_MODULE);
    btnAddModuleBase_ = makeBtn(IDC_BTN_MODULE_BASE, L"Module Base");
    editHex_ = makeEdit(IDC_EDIT_HEX, true);

    cmbScanType_ = makeCombo(IDC_CMB_SCAN_TYPE);
    const wchar_t* scanTypes[] = {
        L"Exact", L"Bigger than", L"Smaller than", L"Between", L"Unknown initial",
        L"Changed", L"Unchanged", L"Increased", L"Decreased"};
    for (auto* s : scanTypes) SendMessageW(cmbScanType_, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(s));
    SendMessageW(cmbScanType_, CB_SETCURSEL, 0, 0);

    cmbValueType_ = makeCombo(IDC_CMB_VALUE_TYPE);
    FillValueTypeCombo(cmbValueType_);
    editValueA_ = makeEdit(IDC_EDIT_VALUE_A);
    editValueB_ = makeEdit(IDC_EDIT_VALUE_B);
    SetWindowTextW(editValueA_, L"100");
    btnFirstScan_ = makeBtn(IDC_BTN_FIRST_SCAN, L"First Scan");
    btnNextScan_ = makeBtn(IDC_BTN_NEXT_SCAN, L"Next Scan");
    btnNewScan_ = makeBtn(IDC_BTN_NEW_SCAN, L"New Scan");
    EnableWindow(btnNextScan_, FALSE);

    listScan_ = makeList(IDC_LIST_SCAN);
    {
        LVCOLUMNW col{};
        col.mask = LVCF_TEXT | LVCF_WIDTH;
        col.pszText = const_cast<wchar_t*>(L"Address");
        col.cx = 150;
        ListView_InsertColumn(listScan_, 0, &col);
        col.pszText = const_cast<wchar_t*>(L"Value");
        col.cx = 100;
        ListView_InsertColumn(listScan_, 1, &col);
        col.pszText = const_cast<wchar_t*>(L"Previous");
        col.cx = 100;
        ListView_InsertColumn(listScan_, 2, &col);
    }

    cmbWriteType_ = makeCombo(IDC_CMB_WRITE_TYPE);
    FillValueTypeCombo(cmbWriteType_);
    editWriteValue_ = makeEdit(IDC_EDIT_WRITE_VALUE);
    SetWindowTextW(editWriteValue_, L"0");
    btnWrite_ = makeBtn(IDC_BTN_WRITE, L"Write");
    btnAddAddress_ = makeBtn(IDC_BTN_ADD_ADDRESS, L"Add Address");

    listAddress_ = makeList(IDC_LIST_ADDRESS);
    {
        LVCOLUMNW col{};
        col.mask = LVCF_TEXT | LVCF_WIDTH;
        col.pszText = const_cast<wchar_t*>(L"Desc");
        col.cx = 120;
        ListView_InsertColumn(listAddress_, 0, &col);
        col.pszText = const_cast<wchar_t*>(L"Address");
        col.cx = 140;
        ListView_InsertColumn(listAddress_, 1, &col);
        col.pszText = const_cast<wchar_t*>(L"Type");
        col.cx = 80;
        ListView_InsertColumn(listAddress_, 2, &col);
        col.pszText = const_cast<wchar_t*>(L"Value");
        col.cx = 100;
        ListView_InsertColumn(listAddress_, 3, &col);
        col.pszText = const_cast<wchar_t*>(L"Freeze");
        col.cx = 60;
        ListView_InsertColumn(listAddress_, 4, &col);
    }

    // Inject / Hook panel
    btnInjectDll_ = CreateWindowW(L"BUTTON", L"Inject DLL...", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_BTN_INJECT_DLL)), instance_, nullptr);
    btnInjectSc_ = CreateWindowW(L"BUTTON", L"Inject Shellcode", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_BTN_INJECT_SC)), instance_, nullptr);
    btnRemoveHook_ = CreateWindowW(L"BUTTON", L"Remove Hook", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_BTN_REMOVE_HOOK)), instance_, nullptr);
    btnRemoveAllHooks_ = CreateWindowW(L"BUTTON", L"Remove All", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_BTN_REMOVE_ALL_HOOKS)), instance_, nullptr);
    editShellcode_ = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"90 90 C3",
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL,
        0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_EDIT_SHELLCODE)), instance_, nullptr);
    listHooks_ = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
        WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
        0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_LIST_HOOKS)), instance_, nullptr);
    ListView_SetExtendedListViewStyle(listHooks_, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
    {
        LVCOLUMNW col{}; col.mask = LVCF_TEXT | LVCF_WIDTH;
        col.pszText = const_cast<wchar_t*>(L"ID"); col.cx = 40; ListView_InsertColumn(listHooks_, 0, &col);
        col.pszText = const_cast<wchar_t*>(L"Name"); col.cx = 90; ListView_InsertColumn(listHooks_, 1, &col);
        col.pszText = const_cast<wchar_t*>(L"Target"); col.cx = 120; ListView_InsertColumn(listHooks_, 2, &col);
        col.pszText = const_cast<wchar_t*>(L"Detour"); col.cx = 120; ListView_InsertColumn(listHooks_, 3, &col);
        col.pszText = const_cast<wchar_t*>(L"Type"); col.cx = 60; ListView_InsertColumn(listHooks_, 4, &col);
    }
    for (HWND h : {btnInjectDll_, btnInjectSc_, btnRemoveHook_, btnRemoveAllHooks_, editShellcode_, listHooks_}) {
        SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
    }

    // AI panel
    editAiChat_ = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
        0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_EDIT_AI_CHAT)), instance_, nullptr);
    SendMessageW(editAiChat_, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
    editAiInput_ = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN,
        0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_EDIT_AI_INPUT)), instance_, nullptr);
    SendMessageW(editAiInput_, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
    btnAiSend_ = CreateWindowW(L"BUTTON", L"Send AI", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_BTN_AI_SEND)), instance_, nullptr);
    btnAiSettings_ = CreateWindowW(L"BUTTON", L"AI Settings", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_BTN_AI_SETTINGS)), instance_, nullptr);
    btnAiClear_ = CreateWindowW(L"BUTTON", L"Clear Chat", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_BTN_AI_CLEAR)), instance_, nullptr);
    lblAiStatus_ = CreateWindowW(L"STATIC", L"AI idle", WS_CHILD | WS_VISIBLE,
        0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_LBL_AI_STATUS)), instance_, nullptr);
    for (HWND h : {btnAiSend_, btnAiSettings_, btnAiClear_, lblAiStatus_}) {
        SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
    }
    AppendAiChat(L"System", L"Configure custom AI API (base URL / key / model), attach a process, then ask AI to read/write/scan memory.");

    status_ = CreateWindowExW(0, STATUSCLASSNAMEW, L"",
                              WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP,
                              0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_STATUS)),
                              instance_, nullptr);
    SendMessageW(status_, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
}

void AppWindow::LayoutControls(int width, int height) {
    if (!btnProcess_) return;

    SendMessageW(status_, WM_SIZE, 0, 0);
    RECT statusRc{};
    GetWindowRect(status_, &statusRc);
    const int statusH = statusRc.bottom - statusRc.top;
    const int top = 8;
    const int rowH = 28;
    const int gap = 6;
    int x = 10;
    int y = top;

    MoveWindow(btnProcess_, x, y, 120, rowH, TRUE);
    x += 126;
    MoveWindow(lblProcess_, x, y + 4, 260, 20, TRUE);
    x += 270;

    static HWND lblAddr = nullptr;
    static HWND lblMod = nullptr;
    static HWND lblScan = nullptr;
    static HWND lblVType = nullptr;
    static HWND lblVal = nullptr;
    static HWND lblVal2 = nullptr;
    static HWND lblWrite = nullptr;
    static HWND lblWVal = nullptr;
    static HWND lblHexTitle = nullptr;
    static HWND lblScanTitle = nullptr;
    static HWND lblAddrTitle = nullptr;

    auto ensureStatic = [&](HWND& h, const wchar_t* text) {
        if (!h) {
            h = CreateWindowW(L"STATIC", text, WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, hwnd_, nullptr, instance_, nullptr);
            SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
        }
    };
    ensureStatic(lblAddr, L"Address");
    ensureStatic(lblMod, L"Module");
    ensureStatic(lblScan, L"Scan");
    ensureStatic(lblVType, L"Type");
    ensureStatic(lblVal, L"Value");
    ensureStatic(lblVal2, L"~");
    ensureStatic(lblWrite, L"Write Type");
    ensureStatic(lblWVal, L"Write Value");
    ensureStatic(lblHexTitle, L"Memory View");
    ensureStatic(lblScanTitle, L"Scan Results");
    ensureStatic(lblAddrTitle, L"Address List");

    MoveWindow(lblAddr, x, y + 4, 55, 20, TRUE);
    x += 58;
    MoveWindow(editAddress_, x, y, 160, rowH, TRUE);
    x += 166;
    MoveWindow(btnGoto_, x, y, 50, rowH, TRUE);
    x += 56;
    MoveWindow(btnRefresh_, x, y, 70, rowH, TRUE);
    x += 80;
    MoveWindow(lblMod, x, y + 4, 50, 20, TRUE);
    x += 54;
    MoveWindow(cmbModule_, x, y, 220, 200, TRUE);
    x += 226;
    MoveWindow(btnAddModuleBase_, x, y, 100, rowH, TRUE);

    y = top + rowH + 10;
    const int leftPanelW = 360;
    const int workH = height - y - statusH - 8;
    const int hexH = static_cast<int>(workH * 0.55);
    const int bottomH = workH - hexH - 8;

    MoveWindow(lblHexTitle, 10, y, 100, 20, TRUE);
    MoveWindow(editHex_, 10, y + 22, width - leftPanelW - 8 - 20, hexH - 22, TRUE);

    const int rx = width - leftPanelW - 10;
    int ry = y;
    MoveWindow(lblScanTitle, rx, ry, 120, 20, TRUE);
    ry += 22;
    MoveWindow(lblScan, rx, ry + 4, 40, 20, TRUE);
    MoveWindow(cmbScanType_, rx + 44, ry, 140, 200, TRUE);
    MoveWindow(lblVType, rx + 190, ry + 4, 40, 20, TRUE);
    MoveWindow(cmbValueType_, rx + 234, ry, 110, 200, TRUE);
    ry += 34;
    MoveWindow(lblVal, rx, ry + 4, 40, 20, TRUE);
    MoveWindow(editValueA_, rx + 44, ry, 110, rowH, TRUE);
    MoveWindow(lblVal2, rx + 160, ry + 4, 16, 20, TRUE);
    MoveWindow(editValueB_, rx + 180, ry, 90, rowH, TRUE);
    ry += 34;
    MoveWindow(btnFirstScan_, rx, ry, 90, rowH, TRUE);
    MoveWindow(btnNextScan_, rx + 98, ry, 90, rowH, TRUE);
    MoveWindow(btnNewScan_, rx + 196, ry, 90, rowH, TRUE);
    ry += 36;
    const int scanListH = hexH - (ry - y) - 8;
    MoveWindow(listScan_, rx, ry, leftPanelW, (scanListH > 80 ? scanListH : 80), TRUE);

    const int by = y + hexH + 8;
    MoveWindow(lblWrite, 10, by + 4, 70, 20, TRUE);
    MoveWindow(cmbWriteType_, 84, by, 100, 200, TRUE);
    MoveWindow(lblWVal, 194, by + 4, 80, 20, TRUE);
    MoveWindow(editWriteValue_, 278, by, 140, rowH, TRUE);
    MoveWindow(btnWrite_, 428, by, 70, rowH, TRUE);
    MoveWindow(btnAddAddress_, 506, by, 110, rowH, TRUE);

    MoveWindow(lblAddrTitle, 10, by + 36, 100, 20, TRUE);
    
    static HWND lblInjectTitle = nullptr;
    if (!lblInjectTitle) {
        lblInjectTitle = CreateWindowW(L"STATIC", L"Inject / Hooks", WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, hwnd_, nullptr, instance_, nullptr);
        SendMessageW(lblInjectTitle, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
    }
    static HWND lblSc = nullptr;
    if (!lblSc) {
        lblSc = CreateWindowW(L"STATIC", L"SC Hex", WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, hwnd_, nullptr, instance_, nullptr);
        SendMessageW(lblSc, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
    }
    const int leftBottomW = width - leftPanelW - 30;
    MoveWindow(lblInjectTitle, 10, by, 120, 20, TRUE);
    MoveWindow(btnInjectDll_, 140, by - 2, 100, 24, TRUE);
    MoveWindow(btnInjectSc_, 248, by - 2, 120, 24, TRUE);
    MoveWindow(btnRemoveHook_, 376, by - 2, 100, 24, TRUE);
    MoveWindow(btnRemoveAllHooks_, 484, by - 2, 90, 24, TRUE);
    MoveWindow(lblSc, 10, by + 28, 50, 20, TRUE);
    MoveWindow(editShellcode_, 64, by + 24, leftBottomW - 54, 26, TRUE);
    const int hookListH = 90;
    MoveWindow(listHooks_, 10, by + 56, leftBottomW, hookListH, TRUE);
    MoveWindow(listAddress_, 10, by + 56 + hookListH + 8, leftBottomW, ((bottomH - 56 - hookListH - 8) > 60 ? (bottomH - 56 - hookListH - 8) : 60), TRUE);


    // AI panel on right bottom under scan results area + bottom strip
    static HWND lblAiTitle = nullptr;
    if (!lblAiTitle) {
        lblAiTitle = CreateWindowW(L"STATIC", L"AI Assistant", WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, hwnd_, nullptr, instance_, nullptr);
        SendMessageW(lblAiTitle, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
    }
    const int aiTop = ry; // under scan buttons area start of list - place AI below scan list
    // Actually place AI panel from below scan list through bottom.
    RECT scanRc{};
    GetWindowRect(listScan_, &scanRc);
    // Use right column below scan list for chat
    int aiY = ry + ((scanListH > 80 ? scanListH : 80)) + 8;
    // If too low, put AI in bottom right overlapping address area right side
    int aiPanelTop = by;
    int aiPanelH = bottomH;
    if (aiPanelH < 160) aiPanelH = 160;
    MoveWindow(lblAiTitle, rx, aiPanelTop, 120, 20, TRUE);
    MoveWindow(btnAiSettings_, rx + 130, aiPanelTop - 2, 90, 24, TRUE);
    MoveWindow(btnAiClear_, rx + 228, aiPanelTop - 2, 90, 24, TRUE);
    int chatH = aiPanelH - 90;
    if (chatH < 60) chatH = 60;
    MoveWindow(editAiChat_, rx, aiPanelTop + 24, leftPanelW, chatH, TRUE);
    MoveWindow(editAiInput_, rx, aiPanelTop + 24 + chatH + 4, leftPanelW - 90, 48, TRUE);
    MoveWindow(btnAiSend_, rx + leftPanelW - 84, aiPanelTop + 24 + chatH + 4, 84, 28, TRUE);
    MoveWindow(lblAiStatus_, rx, aiPanelTop + 24 + chatH + 56, leftPanelW, 20, TRUE);
}


void AppWindow::OnSize(int width, int height) {
    LayoutControls(width, height);
}

void AppWindow::FillValueTypeCombo(HWND combo) {
    SendMessageW(combo, CB_RESETCONTENT, 0, 0);
    const wchar_t* items[] = {L"1 Byte", L"2 Bytes", L"4 Bytes", L"8 Bytes", L"Float", L"Double", L"AOB"};
    for (auto* s : items) SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(s));
    SendMessageW(combo, CB_SETCURSEL, 2, 0);
}

ScanValueType AppWindow::GetSelectedValueType(HWND combo) const {
    const int idx = static_cast<int>(SendMessageW(combo, CB_GETCURSEL, 0, 0));
    switch (idx) {
    case 0: return ScanValueType::Int8;
    case 1: return ScanValueType::Int16;
    case 2: return ScanValueType::Int32;
    case 3: return ScanValueType::Int64;
    case 4: return ScanValueType::Float;
    case 5: return ScanValueType::Double;
    case 6: return ScanValueType::Bytes;
    default: return ScanValueType::Int32;
    }
}

std::wstring AppWindow::GetWindowTextWstr(HWND hwnd) const {
    const int len = GetWindowTextLengthW(hwnd);
    std::wstring s(len, L'\0');
    if (len > 0) GetWindowTextW(hwnd, s.data(), len + 1);
    return s;
}

std::string AppWindow::GetWindowTextUtf8(HWND hwnd) const {
    return WideToUtf8(GetWindowTextWstr(hwnd));
}

uintptr_t AppWindow::ParseAddress(const std::wstring& text) const {
    std::wstring t = text;
    while (!t.empty() && iswspace(t.front())) t.erase(t.begin());
    while (!t.empty() && iswspace(t.back())) t.pop_back();
    if (t.empty()) return 0;

    const size_t plus = t.find(L'+');
    if (plus != std::wstring::npos) {
        std::wstring modName = t.substr(0, plus);
        std::wstring offText = t.substr(plus + 1);
        while (!modName.empty() && iswspace(modName.back())) modName.pop_back();
        uintptr_t offset = 0;
        try {
            offset = static_cast<uintptr_t>(std::stoull(offText, nullptr, 0));
        } catch (...) {
            return 0;
        }
        for (const auto& m : modules_) {
            if (_wcsicmp(m.name.c_str(), modName.c_str()) == 0) {
                return m.base + offset;
            }
        }
        return 0;
    }

    try {
        return static_cast<uintptr_t>(std::stoull(t, nullptr, 0));
    } catch (...) {
        return 0;
    }
}

void AppWindow::UpdateStatus(const std::wstring& text) {
    SendMessageW(status_, SB_SETTEXTW, 0, reinterpret_cast<LPARAM>(text.c_str()));
}

void AppWindow::OnCommand(WPARAM wParam, LPARAM) {
    const int id = LOWORD(wParam);
    switch (id) {
    case IDC_BTN_PROCESS: OpenProcessDialog(); break;
    case IDC_BTN_GOTO: JumpToAddress(); break;
    case IDC_BTN_REFRESH: RefreshMemoryView(); break;
    case IDC_BTN_MODULE_BASE:
        if (const int idx = static_cast<int>(SendMessageW(cmbModule_, CB_GETCURSEL, 0, 0));
            idx >= 0 && idx < static_cast<int>(modules_.size())) {
            viewAddress_ = modules_[idx].base;
            SetWindowTextW(editAddress_, ToHex(viewAddress_).c_str());
            RefreshMemoryView();
        }
        break;
    case IDC_BTN_FIRST_SCAN: FirstScan(); break;
    case IDC_BTN_NEXT_SCAN: NextScan(); break;
    case IDC_BTN_NEW_SCAN: NewScan(); break;
    case IDC_BTN_WRITE: WriteFromPanel(); break;
    case IDC_BTN_ADD_ADDRESS: AddManualAddress(); break;
    case IDC_BTN_AI_SEND: SendAiChat(); break;
    case IDC_BTN_AI_SETTINGS: OpenAiSettingsDialog(); break;
    case IDC_BTN_AI_CLEAR: ClearAiChat(); break;
    case IDC_BTN_INJECT_DLL: OnInjectDll(); break;
    case IDC_BTN_INJECT_SC: OnInjectShellcode(); break;
    case IDC_BTN_REMOVE_HOOK: OnRemoveSelectedHook(); break;
    case IDC_BTN_REMOVE_ALL_HOOKS: OnRemoveAllHooks(); break;
    default: break;
    }
}

void AppWindow::OnNotify(LPARAM lParam) {
    auto* nm = reinterpret_cast<NMHDR*>(lParam);
    if (!nm) return;

    if (nm->idFrom == IDC_LIST_SCAN && nm->code == NM_DBLCLK) {
        const int sel = ListView_GetNextItem(listScan_, -1, LVNI_SELECTED);
        if (sel >= 0 && sel < static_cast<int>(scanner_.Results().size())) {
            viewAddress_ = scanner_.Results()[sel].address;
            SetWindowTextW(editAddress_, ToHex(viewAddress_).c_str());
            RefreshMemoryView();
            AddSelectedScanToList();
        }
    }

    if (nm->idFrom == IDC_LIST_ADDRESS && nm->code == NM_DBLCLK) {
        const int sel = ListView_GetNextItem(listAddress_, -1, LVNI_SELECTED);
        if (sel >= 0 && sel < static_cast<int>(addressList_.size())) {
            viewAddress_ = addressList_[sel].address;
            SetWindowTextW(editAddress_, ToHex(viewAddress_).c_str());
            auto bytes = process_.ReadBytes(viewAddress_, MemoryScanner::ValueSize(addressList_[sel].type, 8));
            SetWindowTextW(editWriteValue_, Utf8ToWide(MemoryScanner::FormatValue(addressList_[sel].type, bytes)).c_str());
            RefreshMemoryView();
        }
    }

    if (nm->idFrom == IDC_LIST_ADDRESS && nm->code == NM_CLICK) {
        auto* item = reinterpret_cast<NMITEMACTIVATE*>(lParam);
        if (item && item->iSubItem == 4 && item->iItem >= 0 &&
            item->iItem < static_cast<int>(addressList_.size())) {
            auto& e = addressList_[item->iItem];
            e.freeze = !e.freeze;
            if (e.freeze) {
                const size_t sz = MemoryScanner::ValueSize(e.type, 16);
                e.freezeValue = process_.ReadBytes(e.address, sz);
                if (e.freezeValue.empty()) {
                    std::vector<uint8_t> parsed;
                    if (MemoryScanner::ParseValue(e.type, GetWindowTextUtf8(editWriteValue_), parsed)) {
                        e.freezeValue = parsed;
                    } else {
                        e.freeze = false;
                    }
                }
            }
            ListView_SetItemText(listAddress_, item->iItem, 4, const_cast<wchar_t*>(e.freeze ? L"Yes" : L"No"));
        }
    }
}

void AppWindow::OnTimer(WPARAM timerId) {
    if (!process_.IsAttached()) return;
    if (timerId == TIMER_REFRESH) {
        RefreshAddressListValues();
    } else if (timerId == TIMER_FREEZE) {
        ApplyFrozenValues();
    }
}

void AppWindow::OnDestroy() {
    KillTimer(hwnd_, TIMER_REFRESH);
    KillTimer(hwnd_, TIMER_FREEZE);
    process_.Detach();
    PostQuitMessage(0);
}

void AppWindow::OpenProcessDialog() {
    processDialogList_ = ProcessMemory::EnumerateProcesses();

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = AppWindow::ProcessDlgProc;
    wc.hInstance = instance_;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    wc.lpszClassName = L"CELikeProcessDlg";
    RegisterClassExW(&wc);

    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME, wc.lpszClassName, L"Select Process",
                               WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                               0, 0, 560, 520, hwnd_, nullptr, instance_, this);
    if (!dlg) return;

    RECT prc{}, drc{};
    GetWindowRect(hwnd_, &prc);
    GetWindowRect(dlg, &drc);
    const int dx = prc.left + ((prc.right - prc.left) - (drc.right - drc.left)) / 2;
    const int dy = prc.top + ((prc.bottom - prc.top) - (drc.bottom - drc.top)) / 2;
    SetWindowPos(dlg, nullptr, dx, dy, 0, 0, SWP_NOSIZE | SWP_NOZORDER);

    EnableWindow(hwnd_, FALSE);
    MSG msg{};
    while (IsWindow(dlg) && GetMessageW(&msg, nullptr, 0, 0)) {
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    EnableWindow(hwnd_, TRUE);
    SetActiveWindow(hwnd_);
}

LRESULT CALLBACK AppWindow::ProcessDlgProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    AppWindow* self = reinterpret_cast<AppWindow*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
    case WM_CREATE: {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        self = static_cast<AppWindow*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));

        HWND lbl = CreateWindowW(L"STATIC", L"Filter:", WS_CHILD | WS_VISIBLE, 10, 12, 40, 20, hwnd, nullptr, self->instance_, nullptr);
        SendMessageW(lbl, WM_SETFONT, reinterpret_cast<WPARAM>(self->font_), TRUE);
        HWND filter = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                        50, 8, 300, 26, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_PROC_FILTER)), self->instance_, nullptr);
        SendMessageW(filter, WM_SETFONT, reinterpret_cast<WPARAM>(self->font_), TRUE);
        HWND btnRef = CreateWindowW(L"BUTTON", L"Refresh", WS_CHILD | WS_VISIBLE, 360, 8, 70, 26, hwnd,
                      reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_PROC_REFRESH)), self->instance_, nullptr);
        SendMessageW(btnRef, WM_SETFONT, reinterpret_cast<WPARAM>(self->font_), TRUE);
        HWND list = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                                    WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                                    10, 42, 520, 390, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_PROC_LIST)),
                                    self->instance_, nullptr);
        SendMessageW(list, WM_SETFONT, reinterpret_cast<WPARAM>(self->font_), TRUE);
        ListView_SetExtendedListViewStyle(list, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
        LVCOLUMNW col{};
        col.mask = LVCF_TEXT | LVCF_WIDTH;
        col.pszText = const_cast<wchar_t*>(L"PID");
        col.cx = 70;
        ListView_InsertColumn(list, 0, &col);
        col.pszText = const_cast<wchar_t*>(L"Name");
        col.cx = 180;
        ListView_InsertColumn(list, 1, &col);
        col.pszText = const_cast<wchar_t*>(L"Path");
        col.cx = 250;
        ListView_InsertColumn(list, 2, &col);

        HWND ok = CreateWindowW(L"BUTTON", L"Attach", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON, 360, 444, 80, 28, hwnd,
                      reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_PROC_OK)), self->instance_, nullptr);
        HWND cancel = CreateWindowW(L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE, 450, 444, 80, 28, hwnd,
                      reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_PROC_CANCEL)), self->instance_, nullptr);
        SendMessageW(ok, WM_SETFONT, reinterpret_cast<WPARAM>(self->font_), TRUE);
        SendMessageW(cancel, WM_SETFONT, reinterpret_cast<WPARAM>(self->font_), TRUE);

        for (size_t i = 0; i < self->processDialogList_.size(); ++i) {
            const auto& p = self->processDialogList_[i];
            LVITEMW item{};
            item.mask = LVIF_TEXT | LVIF_PARAM;
            std::wstring pid = std::to_wstring(p.pid);
            item.pszText = pid.data();
            item.lParam = static_cast<LPARAM>(i);
            item.iItem = static_cast<int>(i);
            const int row = ListView_InsertItem(list, &item);
            ListView_SetItemText(list, row, 1, const_cast<wchar_t*>(p.name.c_str()));
            ListView_SetItemText(list, row, 2, const_cast<wchar_t*>(p.path.c_str()));
        }
        return 0;
    }
    case WM_COMMAND: {
        if (!self) break;
        const int id = LOWORD(wParam);
        if (id == IDC_PROC_CANCEL) {
            DestroyWindow(hwnd);
            return 0;
        }
        if (id == IDC_PROC_REFRESH) {
            self->processDialogList_ = ProcessMemory::EnumerateProcesses();
            HWND list = GetDlgItem(hwnd, IDC_PROC_LIST);
            ListView_DeleteAllItems(list);
            for (size_t i = 0; i < self->processDialogList_.size(); ++i) {
                const auto& p = self->processDialogList_[i];
                LVITEMW item{};
                item.mask = LVIF_TEXT | LVIF_PARAM;
                std::wstring pid = std::to_wstring(p.pid);
                item.pszText = pid.data();
                item.lParam = static_cast<LPARAM>(i);
                item.iItem = static_cast<int>(i);
                const int row = ListView_InsertItem(list, &item);
                ListView_SetItemText(list, row, 1, const_cast<wchar_t*>(p.name.c_str()));
                ListView_SetItemText(list, row, 2, const_cast<wchar_t*>(p.path.c_str()));
            }
            return 0;
        }
        if (id == IDC_PROC_FILTER && HIWORD(wParam) == EN_CHANGE) {
            wchar_t filterText[256] = {};
            GetWindowTextW(GetDlgItem(hwnd, IDC_PROC_FILTER), filterText, 256);
            HWND list = GetDlgItem(hwnd, IDC_PROC_LIST);
            ListView_DeleteAllItems(list);
            int row = 0;
            for (size_t i = 0; i < self->processDialogList_.size(); ++i) {
                const auto& p = self->processDialogList_[i];
                if (filterText[0] != 0) {
                    std::wstring blob = p.name + L" " + p.path + L" " + std::to_wstring(p.pid);
                    if (!ContainsI(blob, filterText)) continue;
                }
                LVITEMW item{};
                item.mask = LVIF_TEXT | LVIF_PARAM;
                std::wstring pid = std::to_wstring(p.pid);
                item.pszText = pid.data();
                item.lParam = static_cast<LPARAM>(i);
                item.iItem = row;
                ListView_InsertItem(list, &item);
                ListView_SetItemText(list, row, 1, const_cast<wchar_t*>(p.name.c_str()));
                ListView_SetItemText(list, row, 2, const_cast<wchar_t*>(p.path.c_str()));
                ++row;
            }
            return 0;
        }
        if (id == IDC_PROC_OK) {
            HWND list = GetDlgItem(hwnd, IDC_PROC_LIST);
            const int sel = ListView_GetNextItem(list, -1, LVNI_SELECTED);
            if (sel >= 0) {
                LVITEMW item{};
                item.mask = LVIF_PARAM;
                item.iItem = sel;
                ListView_GetItem(list, &item);
                const size_t idx = static_cast<size_t>(item.lParam);
                if (idx < self->processDialogList_.size()) {
                    const auto& p = self->processDialogList_[idx];
                    self->AttachSelectedProcess(p.pid, p.name);
                    DestroyWindow(hwnd);
                }
            }
            return 0;
        }
        break;
    }
    case WM_NOTIFY: {
        auto* nm = reinterpret_cast<NMHDR*>(lParam);
        if (nm && nm->idFrom == IDC_PROC_LIST && nm->code == NM_DBLCLK) {
            SendMessageW(hwnd, WM_COMMAND, MAKEWPARAM(IDC_PROC_OK, BN_CLICKED), 0);
            return 0;
        }
        break;
    }
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

void AppWindow::AttachSelectedProcess(DWORD pid, const std::wstring& name) {
    if (!process_.Attach(pid)) {
        MessageBoxW(hwnd_, (L"Failed to attach process.\n" + process_.FormatLastError()).c_str(), L"Error",
                    MB_ICONERROR);
        return;
    }
    attachedPid_ = pid;
    attachedName_ = name;
    std::wstring label = name + L"  (PID " + std::to_wstring(pid) + L")";
    SetWindowTextW(lblProcess_, label.c_str());
    RefreshModules();
    NewScan();
    injector_.Clear();
    addressList_.clear();
    ListView_DeleteAllItems(listAddress_);
    if (!modules_.empty()) {
        viewAddress_ = modules_.front().base;
        SetWindowTextW(editAddress_, ToHex(viewAddress_).c_str());
    }
    RefreshMemoryView();
    UpdateStatus(L"Attached: " + label);
}

void AppWindow::DetachProcess() {
    process_.Detach();
    attachedPid_ = 0;
    attachedName_.clear();
    SetWindowTextW(lblProcess_, L"No process attached");
}

void AppWindow::RefreshModules() {
    modules_ = process_.EnumerateModules();
    SendMessageW(cmbModule_, CB_RESETCONTENT, 0, 0);
    for (const auto& m : modules_) {
        std::wstring line = m.name + L"  " + ToHex(m.base);
        SendMessageW(cmbModule_, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(line.c_str()));
    }
    if (!modules_.empty()) SendMessageW(cmbModule_, CB_SETCURSEL, 0, 0);
}

void AppWindow::JumpToAddress() {
    if (!process_.IsAttached()) {
        MessageBoxW(hwnd_, L"Please attach a process first.", L"Info", MB_ICONINFORMATION);
        return;
    }
    const auto text = GetWindowTextWstr(editAddress_);
    const auto addr = ParseAddress(text);
    if (addr == 0 && text != L"0" && text != L"0x0" && text != L"0X0") {
        MessageBoxW(hwnd_, L"Invalid address. Examples: 0x1234ABCD or game.exe+1A2B", L"Info", MB_ICONWARNING);
        return;
    }
    viewAddress_ = addr;
    RefreshMemoryView();
}

void AppWindow::RefreshMemoryView() {
    if (!process_.IsAttached()) {
        SetWindowTextW(editHex_, L"No process attached");
        return;
    }

    const auto data = process_.ReadBytes(viewAddress_, viewSize_);
    std::wstringstream ss;
    ss << L"Address           00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F  ASCII\r\n";
    ss << L"-------------------------------------------------------------------------\r\n";

    if (data.empty()) {
        ss << L"(Cannot read address: " << process_.FormatLastError() << L")";
        SetWindowTextW(editHex_, ss.str().c_str());
        UpdateStatus(L"Read failed @ " + ToHex(viewAddress_));
        return;
    }

    for (size_t i = 0; i < data.size(); i += 16) {
        ss << std::uppercase << std::hex << std::setw(16) << std::setfill(L'0') << (viewAddress_ + i) << L"  ";
        std::wstring ascii;
        for (size_t j = 0; j < 16; ++j) {
            if (j == 8) ss << L' ';
            if (i + j < data.size()) {
                const uint8_t b = data[i + j];
                ss << std::setw(2) << std::setfill(L'0') << static_cast<int>(b) << L' ';
                ascii.push_back((b >= 32 && b < 127) ? static_cast<wchar_t>(b) : L'.');
            } else {
                ss << L"   ";
                ascii.push_back(L' ');
            }
        }
        ss << L' ' << ascii << L"\r\n";
    }

    if (data.size() >= 8) {
        int8_t i8 = 0; int16_t i16 = 0; int32_t i32 = 0; int64_t i64 = 0; float f = 0; double d = 0;
        std::memcpy(&i8, data.data(), 1);
        std::memcpy(&i16, data.data(), 2);
        std::memcpy(&i32, data.data(), 4);
        std::memcpy(&i64, data.data(), 8);
        std::memcpy(&f, data.data(), 4);
        std::memcpy(&d, data.data(), 8);
        ss << L"\r\nDecode @ " << ToHex(viewAddress_) << L"\r\n";
        ss << std::dec
           << L"i8=" << static_cast<int>(i8)
           << L"  i16=" << i16
           << L"  i32=" << i32
           << L"  i64=" << i64
           << L"\r\nfloat=" << f
           << L"  double=" << d;
    }

    SetWindowTextW(editHex_, ss.str().c_str());
    UpdateStatus(L"Memory view @ " + ToHex(viewAddress_) + L"  (" + std::to_wstring(data.size()) + L" bytes)");
}

void AppWindow::WriteFromPanel() {
    if (!process_.IsAttached()) {
        MessageBoxW(hwnd_, L"Please attach a process first.", L"Info", MB_ICONINFORMATION);
        return;
    }
    const auto addr = ParseAddress(GetWindowTextWstr(editAddress_));
    const auto type = GetSelectedValueType(cmbWriteType_);
    std::vector<uint8_t> bytes;
    if (!MemoryScanner::ParseValue(type, GetWindowTextUtf8(editWriteValue_), bytes)) {
        MessageBoxW(hwnd_, L"Failed to parse write value. For AOB use hex like: DE AD BE EF", L"Info", MB_ICONWARNING);
        return;
    }
    if (!process_.WriteBytes(addr, bytes)) {
        MessageBoxW(hwnd_, (L"Write failed.\n" + process_.FormatLastError()).c_str(), L"Error", MB_ICONERROR);
        return;
    }
    viewAddress_ = addr;
    RefreshMemoryView();
    UpdateStatus(L"Write OK @ " + ToHex(addr) + L" value=" + GetWindowTextWstr(editWriteValue_));
}

void AppWindow::FirstScan() {
    if (!process_.IsAttached()) {
        MessageBoxW(hwnd_, L"Please attach a process first.", L"Info", MB_ICONINFORMATION);
        return;
    }

    const auto compare = IndexToCompare(static_cast<int>(SendMessageW(cmbScanType_, CB_GETCURSEL, 0, 0)));
    const auto type = GetSelectedValueType(cmbValueType_);
    const std::string a = GetWindowTextUtf8(editValueA_);
    const std::string b = GetWindowTextUtf8(editValueB_);

    UpdateStatus(L"First scan...");
    HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT));

    const bool ok = scanner_.FirstScan(type, compare, a, b, [&](int percent) {
        UpdateStatus(L"First scan... " + std::to_wstring(percent) + L"%");
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    });

    SetCursor(old);
    if (!ok) {
        MessageBoxW(hwnd_, L"Scan failed. Check value format.", L"Error", MB_ICONERROR);
        UpdateStatus(L"Scan failed");
        return;
    }

    ListView_DeleteAllItems(listScan_);
    const auto& results = scanner_.Results();
    const int show = static_cast<int>((results.size() < 5000) ? results.size() : 5000);
    for (int i = 0; i < show; ++i) {
        LVITEMW item{};
        item.mask = LVIF_TEXT;
        std::wstring addr = ToHex(results[i].address);
        item.pszText = addr.data();
        item.iItem = i;
        ListView_InsertItem(listScan_, &item);
        std::wstring cur = Utf8ToWide(MemoryScanner::FormatValue(scanner_.ValueType(), results[i].current));
        std::wstring prev = Utf8ToWide(MemoryScanner::FormatValue(scanner_.ValueType(), results[i].previous));
        ListView_SetItemText(listScan_, i, 1, cur.data());
        ListView_SetItemText(listScan_, i, 2, prev.data());
    }

    EnableWindow(btnNextScan_, TRUE);
    EnableWindow(cmbValueType_, FALSE);
    std::wstring msg = L"First scan done: " + std::to_wstring(results.size()) + L" results";
    if (results.size() > 5000) msg += L" (list shows first 5000)";
    UpdateStatus(msg);
}

void AppWindow::NextScan() {
    if (!process_.IsAttached() || !scanner_.ScannedOnce()) return;

    auto compare = IndexToCompare(static_cast<int>(SendMessageW(cmbScanType_, CB_GETCURSEL, 0, 0)));
    if (compare == ScanCompareType::UnknownInitial) {
        compare = ScanCompareType::Exact;
    }

    const std::string a = GetWindowTextUtf8(editValueA_);
    const std::string b = GetWindowTextUtf8(editValueB_);

    UpdateStatus(L"Next scan...");
    HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT));
    const bool ok = scanner_.NextScan(compare, a, b, [&](int percent) {
        UpdateStatus(L"Next scan... " + std::to_wstring(percent) + L"%");
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    });
    SetCursor(old);

    if (!ok) {
        MessageBoxW(hwnd_, L"Next scan failed.", L"Error", MB_ICONERROR);
        return;
    }

    ListView_DeleteAllItems(listScan_);
    const auto& results = scanner_.Results();
    const int show = static_cast<int>((results.size() < 5000) ? results.size() : 5000);
    for (int i = 0; i < show; ++i) {
        LVITEMW item{};
        item.mask = LVIF_TEXT;
        std::wstring addr = ToHex(results[i].address);
        item.pszText = addr.data();
        item.iItem = i;
        ListView_InsertItem(listScan_, &item);
        std::wstring cur = Utf8ToWide(MemoryScanner::FormatValue(scanner_.ValueType(), results[i].current));
        std::wstring prev = Utf8ToWide(MemoryScanner::FormatValue(scanner_.ValueType(), results[i].previous));
        ListView_SetItemText(listScan_, i, 1, cur.data());
        ListView_SetItemText(listScan_, i, 2, prev.data());
    }
    UpdateStatus(L"Next scan done: " + std::to_wstring(results.size()) + L" results");
}

void AppWindow::NewScan() {
    scanner_.Reset();
    ListView_DeleteAllItems(listScan_);
    EnableWindow(btnNextScan_, FALSE);
    EnableWindow(cmbValueType_, TRUE);
    UpdateStatus(L"Scan reset.");
}

void AppWindow::AddSelectedScanToList() {
    const int sel = ListView_GetNextItem(listScan_, -1, LVNI_SELECTED);
    if (sel < 0 || sel >= static_cast<int>(scanner_.Results().size())) return;

    AddressEntry e;
    e.description = L"Scan";
    e.address = scanner_.Results()[sel].address;
    e.type = scanner_.ValueType();
    e.freeze = false;
    addressList_.push_back(e);

    const int row = static_cast<int>(addressList_.size() - 1);
    LVITEMW item{};
    item.mask = LVIF_TEXT;
    item.pszText = e.description.data();
    item.iItem = row;
    ListView_InsertItem(listAddress_, &item);
    std::wstring addr = ToHex(e.address);
    ListView_SetItemText(listAddress_, row, 1, addr.data());
    ListView_SetItemText(listAddress_, row, 2, const_cast<wchar_t*>(ValueTypeName(e.type)));
    std::wstring val = Utf8ToWide(MemoryScanner::FormatValue(e.type, scanner_.Results()[sel].current));
    ListView_SetItemText(listAddress_, row, 3, val.data());
    ListView_SetItemText(listAddress_, row, 4, const_cast<wchar_t*>(L"No"));
}

void AppWindow::AddManualAddress() {
    if (!process_.IsAttached()) {
        MessageBoxW(hwnd_, L"Please attach a process first.", L"Info", MB_ICONINFORMATION);
        return;
    }
    AddressEntry e;
    e.description = L"Manual";
    e.address = ParseAddress(GetWindowTextWstr(editAddress_));
    e.type = GetSelectedValueType(cmbWriteType_);
    e.freeze = false;
    addressList_.push_back(e);

    const int row = static_cast<int>(addressList_.size() - 1);
    LVITEMW item{};
    item.mask = LVIF_TEXT;
    item.pszText = e.description.data();
    item.iItem = row;
    ListView_InsertItem(listAddress_, &item);
    std::wstring addr = ToHex(e.address);
    ListView_SetItemText(listAddress_, row, 1, addr.data());
    ListView_SetItemText(listAddress_, row, 2, const_cast<wchar_t*>(ValueTypeName(e.type)));
    auto bytes = process_.ReadBytes(e.address, MemoryScanner::ValueSize(e.type, 16));
    std::wstring val = Utf8ToWide(MemoryScanner::FormatValue(e.type, bytes));
    ListView_SetItemText(listAddress_, row, 3, val.data());
    ListView_SetItemText(listAddress_, row, 4, const_cast<wchar_t*>(L"No"));
}

void AppWindow::RefreshAddressListValues() {
    if (addressList_.empty() || !process_.IsAttached()) return;
    for (int i = 0; i < static_cast<int>(addressList_.size()); ++i) {
        auto& e = addressList_[i];
        size_t sz = MemoryScanner::ValueSize(e.type, e.freezeValue.empty() ? 16 : e.freezeValue.size());
        auto bytes = process_.ReadBytes(e.address, sz);
        std::wstring val = bytes.empty() ? L"???" : Utf8ToWide(MemoryScanner::FormatValue(e.type, bytes));
        ListView_SetItemText(listAddress_, i, 3, val.data());
    }
}

void AppWindow::ApplyFrozenValues() {
    if (!process_.IsAttached()) return;
    for (auto& e : addressList_) {
        if (e.freeze && !e.freezeValue.empty()) {
            process_.WriteBytes(e.address, e.freezeValue);
        }
    }
}

void AppWindow::SetHexSelectionFromClick(int, int) {}
void AppWindow::RefreshProcessListUi() {}


// ---------------- AI host + UI ----------------

bool AppWindow::IsAttached() const { return process_.IsAttached(); }
DWORD AppWindow::AttachedPid() const { return attachedPid_; }
std::wstring AppWindow::AttachedName() const { return attachedName_; }
ProcessMemory& AppWindow::Process() { return process_; }
MemoryScanner& AppWindow::Scanner() { return scanner_; }
std::vector<ModuleInfo>& AppWindow::Modules() { return modules_; }
std::vector<AddressEntry>& AppWindow::AddressList() { return addressList_; }
uintptr_t AppWindow::ViewAddress() const { return viewAddress_; }

void AppWindow::SetViewAddress(uintptr_t addr) {
    viewAddress_ = addr;
    wchar_t buf[64];
    swprintf(buf, 64, L"0x%llX", (unsigned long long)addr);
    SetWindowTextW(editAddress_, buf);
}

void AppWindow::RequestUiRefresh() {
    if (hwnd_) PostMessageW(hwnd_, WM_AI_REFRESH, 0, 0);
}

InjectHookManager& AppWindow::Injector() { return injector_; }

std::string AppWindow::ExecuteOnUiThread(const std::function<std::string()>& fn) {
    if (GetCurrentThreadId() == GetWindowThreadProcessId(hwnd_, nullptr)) {
        return fn ? fn() : std::string();
    }
    ResetEvent(aiUiDoneEvent_);
    EnterCriticalSection(&aiLock_);
    aiUiTask_ = fn;
    aiUiResult_.clear();
    LeaveCriticalSection(&aiLock_);
    PostMessageW(hwnd_, WM_AI_UI_TASK, 0, 0);
    // Pump is on UI thread; worker just waits.
    WaitForSingleObject(aiUiDoneEvent_, 120000);
    EnterCriticalSection(&aiLock_);
    std::string result = aiUiResult_;
    LeaveCriticalSection(&aiLock_);
    return result;
}

void AppWindow::AppendAiChat(const std::wstring& who, const std::wstring& text) {
    if (!editAiChat_) return;
    int len = GetWindowTextLengthW(editAiChat_);
    std::wstring old(len, L'\0');
    if (len > 0) GetWindowTextW(editAiChat_, old.data(), len + 1);
    std::wstring add = (old.empty() ? std::wstring() : std::wstring(L"\r\n\r\n"));
    add += L"[";
    add += who;
    add += L"]\r\n";
    add += text;
    std::wstring neu = old + add;
    // cap chat size
    if (neu.size() > 20000) neu = neu.substr(neu.size() - 20000);
    SetWindowTextW(editAiChat_, neu.c_str());
    SendMessageW(editAiChat_, EM_SETSEL, (WPARAM)neu.size(), (LPARAM)neu.size());
    SendMessageW(editAiChat_, EM_SCROLLCARET, 0, 0);
}

void AppWindow::ClearAiChat() {
    aiAgent_.ClearHistory();
    SetWindowTextW(editAiChat_, L"");
    AppendAiChat(L"System", L"Chat history cleared.");
    SetWindowTextW(lblAiStatus_, L"AI idle");
}

void AppWindow::RebuildScanListFromScanner() {
    if (!listScan_) return;
    ListView_DeleteAllItems(listScan_);
    const auto& results = scanner_.Results();
    const int show = (int)((results.size() < 5000) ? results.size() : 5000);
    for (int i = 0; i < show; ++i) {
        LVITEMW item{};
        item.mask = LVIF_TEXT;
        std::wstringstream ss;
        ss << L"0x" << std::uppercase << std::hex << results[i].address;
        std::wstring addr = ss.str();
        item.pszText = addr.data();
        item.iItem = i;
        ListView_InsertItem(listScan_, &item);
        std::wstring cur(MemoryScanner::FormatValue(scanner_.ValueType(), results[i].current).begin(),
                         MemoryScanner::FormatValue(scanner_.ValueType(), results[i].current).end());
        // utf8 to wide
        std::string cur8 = MemoryScanner::FormatValue(scanner_.ValueType(), results[i].current);
        std::string prev8 = MemoryScanner::FormatValue(scanner_.ValueType(), results[i].previous);
        int n = MultiByteToWideChar(CP_UTF8, 0, cur8.c_str(), -1, nullptr, 0);
        std::wstring curw(n > 0 ? n - 1 : 0, L'\0');
        if (n > 1) MultiByteToWideChar(CP_UTF8, 0, cur8.c_str(), -1, curw.data(), n);
        n = MultiByteToWideChar(CP_UTF8, 0, prev8.c_str(), -1, nullptr, 0);
        std::wstring prevw(n > 0 ? n - 1 : 0, L'\0');
        if (n > 1) MultiByteToWideChar(CP_UTF8, 0, prev8.c_str(), -1, prevw.data(), n);
        ListView_SetItemText(listScan_, i, 1, curw.data());
        ListView_SetItemText(listScan_, i, 2, prevw.data());
    }
    EnableWindow(btnNextScan_, scanner_.ScannedOnce() ? TRUE : FALSE);
    EnableWindow(cmbValueType_, scanner_.ScannedOnce() ? FALSE : TRUE);
}

void AppWindow::RebuildAddressListUi() {
    if (!listAddress_) return;
    ListView_DeleteAllItems(listAddress_);
    for (int i = 0; i < (int)addressList_.size(); ++i) {
        auto& e = addressList_[i];
        LVITEMW item{};
        item.mask = LVIF_TEXT;
        item.pszText = e.description.data();
        item.iItem = i;
        ListView_InsertItem(listAddress_, &item);
        std::wstringstream ss;
        ss << L"0x" << std::uppercase << std::hex << e.address;
        std::wstring addr = ss.str();
        ListView_SetItemText(listAddress_, i, 1, addr.data());
        const wchar_t* tn = L"4 Bytes";
        switch (e.type) {
        case ScanValueType::Int8: tn = L"1 Byte"; break;
        case ScanValueType::Int16: tn = L"2 Bytes"; break;
        case ScanValueType::Int32: tn = L"4 Bytes"; break;
        case ScanValueType::Int64: tn = L"8 Bytes"; break;
        case ScanValueType::Float: tn = L"Float"; break;
        case ScanValueType::Double: tn = L"Double"; break;
        case ScanValueType::Bytes: tn = L"AOB"; break;
        }
        ListView_SetItemText(listAddress_, i, 2, const_cast<wchar_t*>(tn));
        auto bytes = process_.IsAttached()
            ? process_.ReadBytes(e.address, MemoryScanner::ValueSize(e.type, 16))
            : std::vector<uint8_t>{};
        std::string v8 = bytes.empty() ? "?" : MemoryScanner::FormatValue(e.type, bytes);
        int n = MultiByteToWideChar(CP_UTF8, 0, v8.c_str(), -1, nullptr, 0);
        std::wstring vw(n > 0 ? n - 1 : 0, L'\0');
        if (n > 1) MultiByteToWideChar(CP_UTF8, 0, v8.c_str(), -1, vw.data(), n);
        ListView_SetItemText(listAddress_, i, 3, vw.data());
        ListView_SetItemText(listAddress_, i, 4, const_cast<wchar_t*>(e.freeze ? L"Yes" : L"No"));
    }
}

DWORD WINAPI AppWindow::AiWorkerThread(LPVOID param) {
    auto* self = static_cast<AppWindow*>(param);
    std::string user = self->aiPendingUser_;
    std::string err;
    auto reply = self->aiAgent_.Chat(user, &err, [self](const std::string& p) {
        std::wstring wp(p.begin(), p.end());
        SetWindowTextW(self->lblAiStatus_, wp.c_str());
    });
    self->aiPendingError_ = err;
    int n = MultiByteToWideChar(CP_UTF8, 0, reply.c_str(), -1, nullptr, 0);
    self->aiPendingReply_.assign(n > 0 ? n - 1 : 0, L'\0');
    if (n > 1) MultiByteToWideChar(CP_UTF8, 0, reply.c_str(), -1, self->aiPendingReply_.data(), n);
    PostMessageW(self->hwnd_, WM_AI_DONE, 0, 0);
    return 0;
}

void AppWindow::SendAiChat() {
    if (aiBusy_) {
        MessageBoxW(hwnd_, L"AI is busy.", L"AI", MB_ICONINFORMATION);
        return;
    }
    std::string user = GetWindowTextUtf8(editAiInput_);
    while (!user.empty() && (user.back()=='\n' || user.back()=='\r' || user.back()==' ')) user.pop_back();
    if (user.empty()) return;

    std::wstring userw = GetWindowTextWstr(editAiInput_);
    AppendAiChat(L"You", userw);
    SetWindowTextW(editAiInput_, L"");
    SetWindowTextW(lblAiStatus_, L"AI working...");
    aiBusy_ = true;
    EnableWindow(btnAiSend_, FALSE);
    aiPendingUser_ = user;
    aiPendingReply_.clear();
    aiPendingError_.clear();
    if (aiThread_) { CloseHandle(aiThread_); aiThread_ = nullptr; }
    aiThread_ = CreateThread(nullptr, 0, AppWindow::AiWorkerThread, this, 0, nullptr);
    if (!aiThread_) {
        aiBusy_ = false;
        EnableWindow(btnAiSend_, TRUE);
        MessageBoxW(hwnd_, L"Failed to start AI worker thread.", L"AI", MB_ICONERROR);
    }
}

void AppWindow::OnAiChatDone() {
    aiBusy_ = false;
    EnableWindow(btnAiSend_, TRUE);
    if (aiThread_) { CloseHandle(aiThread_); aiThread_ = nullptr; }
    if (!aiPendingError_.empty() && aiPendingReply_.empty()) {
        std::wstring err(aiPendingError_.begin(), aiPendingError_.end());
        // better utf8
        int n = MultiByteToWideChar(CP_UTF8, 0, aiPendingError_.c_str(), -1, nullptr, 0);
        std::wstring erw(n > 0 ? n - 1 : 0, L'\0');
        if (n > 1) MultiByteToWideChar(CP_UTF8, 0, aiPendingError_.c_str(), -1, erw.data(), n);
        AppendAiChat(L"Error", erw);
        SetWindowTextW(lblAiStatus_, L"AI error");
        UpdateStatus(L"AI error");
        return;
    }
    AppendAiChat(L"AI", aiPendingReply_.empty() ? L"(no content)" : aiPendingReply_);
    SetWindowTextW(lblAiStatus_, L"AI idle");
    UpdateStatus(L"AI response received");
    RefreshMemoryView();
    RebuildScanListFromScanner();
    RebuildAddressListUi();
    RebuildHookListUi();
}

void AppWindow::OpenAiSettingsDialog() {
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = AppWindow::AiSettingsDlgProc;
    wc.hInstance = instance_;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    wc.lpszClassName = L"MemDebugAiSettingsDlg";
    RegisterClassExW(&wc);

    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME, wc.lpszClassName, L"AI Settings (Custom API)",
                               WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                               0, 0, 640, 520, hwnd_, nullptr, instance_, this);
    if (!dlg) return;
    RECT prc{}, drc{};
    GetWindowRect(hwnd_, &prc);
    GetWindowRect(dlg, &drc);
    SetWindowPos(dlg, nullptr,
                 prc.left + ((prc.right - prc.left) - (drc.right - drc.left)) / 2,
                 prc.top + ((prc.bottom - prc.top) - (drc.bottom - drc.top)) / 2,
                 0, 0, SWP_NOSIZE | SWP_NOZORDER);
    EnableWindow(hwnd_, FALSE);
    MSG msg{};
    while (IsWindow(dlg) && GetMessageW(&msg, nullptr, 0, 0)) {
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    EnableWindow(hwnd_, TRUE);
    SetActiveWindow(hwnd_);
}

LRESULT CALLBACK AppWindow::AiSettingsDlgProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    AppWindow* self = reinterpret_cast<AppWindow*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
    case WM_CREATE: {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        self = static_cast<AppWindow*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
        auto mkStatic = [&](const wchar_t* text, int x, int y, int w, int hh) {
            HWND ctrl = CreateWindowW(L"STATIC", text, WS_CHILD | WS_VISIBLE, x, y, w, hh, hwnd, nullptr, self->instance_, nullptr);
            SendMessageW(ctrl, WM_SETFONT, reinterpret_cast<WPARAM>(self->font_), TRUE);
            return ctrl;
        };
        auto mkEdit = [&](int id, int x, int y, int w, int hh, bool multi=false, bool pass=false) {
            DWORD style = WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL;
            if (multi) style = WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN;
            if (pass) style |= ES_PASSWORD;
            HWND ctrl = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", style, x, y, w, hh, hwnd,
                                     reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), self->instance_, nullptr);
            SendMessageW(ctrl, WM_SETFONT, reinterpret_cast<WPARAM>(self->font_), TRUE);
            return ctrl;
        };
        mkStatic(L"API Base URL (OpenAI-compatible, e.g. https://api.openai.com/v1)", 16, 16, 600, 20);
        HWND eBase = mkEdit(IDC_AI_BASE, 16, 40, 590, 28);
        mkStatic(L"API Key", 16, 78, 200, 20);
        HWND eKey = mkEdit(IDC_AI_KEY, 16, 100, 590, 28, false, true);
        mkStatic(L"Model", 16, 138, 200, 20);
        HWND eModel = mkEdit(IDC_AI_MODEL, 16, 160, 280, 28);
        mkStatic(L"Temperature", 320, 138, 100, 20);
        HWND eTemp = mkEdit(IDC_AI_TEMP, 320, 160, 100, 28);
        mkStatic(L"Timeout ms", 440, 138, 100, 20);
        HWND eTimeout = mkEdit(IDC_AI_TIMEOUT, 440, 160, 120, 28);
        mkStatic(L"System Prompt", 16, 200, 200, 20);
        HWND eSys = mkEdit(IDC_AI_SYS, 16, 224, 590, 180, true);
        HWND save = CreateWindowW(L"BUTTON", L"Save", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON, 420, 430, 90, 32, hwnd,
                                  reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_AI_SAVE)), self->instance_, nullptr);
        HWND cancel = CreateWindowW(L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE, 520, 430, 90, 32, hwnd,
                                    reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_AI_CANCEL)), self->instance_, nullptr);
        SendMessageW(save, WM_SETFONT, reinterpret_cast<WPARAM>(self->font_), TRUE);
        SendMessageW(cancel, WM_SETFONT, reinterpret_cast<WPARAM>(self->font_), TRUE);

        auto& cfg = self->aiAgent_.Config();
        auto setUtf8 = [](HWND h, const std::string& s) {
            int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
            std::wstring w(n > 0 ? n - 1 : 0, L'\0');
            if (n > 1) MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, w.data(), n);
            SetWindowTextW(h, w.c_str());
        };
        setUtf8(eBase, cfg.baseUrl);
        setUtf8(eKey, cfg.apiKey);
        setUtf8(eModel, cfg.model);
        setUtf8(eSys, cfg.systemPrompt);
        SetWindowTextW(eTemp, std::to_wstring(cfg.temperature).c_str());
        SetWindowTextW(eTimeout, std::to_wstring(cfg.timeoutMs).c_str());
        return 0;
    }
    case WM_COMMAND: {
        if (!self) break;
        int id = LOWORD(wParam);
        if (id == IDC_AI_CANCEL) { DestroyWindow(hwnd); return 0; }
        if (id == IDC_AI_SAVE) {
            auto getUtf8 = [](HWND h) {
                int len = GetWindowTextLengthW(h);
                std::wstring w(len, L'\0');
                if (len) GetWindowTextW(h, w.data(), len + 1);
                int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, nullptr, 0, nullptr, nullptr);
                std::string s(n > 0 ? n - 1 : 0, '\0');
                if (n > 1) WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, s.data(), n, nullptr, nullptr);
                return s;
            };
            auto& cfg = self->aiAgent_.Config();
            cfg.baseUrl = getUtf8(GetDlgItem(hwnd, IDC_AI_BASE));
            cfg.apiKey = getUtf8(GetDlgItem(hwnd, IDC_AI_KEY));
            cfg.model = getUtf8(GetDlgItem(hwnd, IDC_AI_MODEL));
            cfg.systemPrompt = getUtf8(GetDlgItem(hwnd, IDC_AI_SYS));
            try { cfg.temperature = std::stod(getUtf8(GetDlgItem(hwnd, IDC_AI_TEMP))); } catch (...) {}
            try { cfg.timeoutMs = std::stoi(getUtf8(GetDlgItem(hwnd, IDC_AI_TIMEOUT))); } catch (...) {}
            if (!cfg.Save()) {
                MessageBoxW(hwnd, L"Failed to save config.", L"AI", MB_ICONWARNING);
            } else {
                MessageBoxW(hwnd, L"AI settings saved.", L"AI", MB_ICONINFORMATION);
                DestroyWindow(hwnd);
            }
            return 0;
        }
        break;
    }
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}


void AppWindow::RebuildHookListUi() {
    if (!listHooks_) return;
    ListView_DeleteAllItems(listHooks_);
    const auto& hooks = injector_.Hooks();
    for (int i = 0; i < (int)hooks.size(); ++i) {
        const auto& h = hooks[i];
        LVITEMW item{};
        item.mask = LVIF_TEXT | LVIF_PARAM;
        std::wstring id = std::to_wstring(h.id);
        item.pszText = id.data();
        item.lParam = h.id;
        item.iItem = i;
        ListView_InsertItem(listHooks_, &item);
        std::wstring name(h.name.begin(), h.name.end());
        ListView_SetItemText(listHooks_, i, 1, name.data());
        std::wstringstream ts, ds;
        ts << L"0x" << std::hex << std::uppercase << h.target;
        ds << L"0x" << std::hex << std::uppercase << h.detour;
        std::wstring tw = ts.str(), dw = ds.str();
        ListView_SetItemText(listHooks_, i, 2, tw.data());
        ListView_SetItemText(listHooks_, i, 3, dw.data());
        ListView_SetItemText(listHooks_, i, 4, const_cast<wchar_t*>(h.type == HookType::Inline ? L"inline" : L"patch"));
    }
}

void AppWindow::OnInjectDll() {
    if (!process_.IsAttached()) {
        MessageBoxW(hwnd_, L"Attach a process first.", L"Inject", MB_ICONINFORMATION);
        return;
    }
    wchar_t file[MAX_PATH] = {};
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwnd_;
    ofn.lpstrFilter = L"DLL (*.dll)\0*.dll\0All\0*.*\0";
    ofn.lpstrFile = file;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if (!GetOpenFileNameW(&ofn)) return;
    auto res = injector_.InjectDll(file);
    RebuildHookListUi();
    RefreshModules();
    std::wstring msg(res.message.begin(), res.message.end());
    // utf8 better
    int n = MultiByteToWideChar(CP_UTF8, 0, res.message.c_str(), -1, nullptr, 0);
    std::wstring mw(n > 0 ? n - 1 : 0, L'\0');
    if (n > 1) MultiByteToWideChar(CP_UTF8, 0, res.message.c_str(), -1, mw.data(), n);
    MessageBoxW(hwnd_, mw.c_str(), res.ok ? L"Inject OK" : L"Inject Failed", res.ok ? MB_ICONINFORMATION : MB_ICONERROR);
    UpdateStatus(mw);
}

void AppWindow::OnInjectShellcode() {
    if (!process_.IsAttached()) {
        MessageBoxW(hwnd_, L"Attach a process first.", L"Inject", MB_ICONINFORMATION);
        return;
    }
    std::string hex = GetWindowTextUtf8(editShellcode_);
    std::vector<uint8_t> code;
    if (!InjectHookManager::ParseHexBytes(hex, code)) {
        MessageBoxW(hwnd_, L"Invalid shellcode hex.", L"Inject", MB_ICONWARNING);
        return;
    }
    auto res = injector_.InjectShellcode(code, true, 3000);
    RebuildHookListUi();
    int n = MultiByteToWideChar(CP_UTF8, 0, res.message.c_str(), -1, nullptr, 0);
    std::wstring mw(n > 0 ? n - 1 : 0, L'\0');
    if (n > 1) MultiByteToWideChar(CP_UTF8, 0, res.message.c_str(), -1, mw.data(), n);
    MessageBoxW(hwnd_, mw.c_str(), res.ok ? L"Shellcode OK" : L"Shellcode Failed", res.ok ? MB_ICONINFORMATION : MB_ICONERROR);
    if (res.ok && res.address) {
        viewAddress_ = res.address;
        SetViewAddress(res.address);
        RefreshMemoryView();
    }
    UpdateStatus(mw);
}

void AppWindow::OnRemoveSelectedHook() {
    if (!listHooks_) return;
    int sel = ListView_GetNextItem(listHooks_, -1, LVNI_SELECTED);
    if (sel < 0) return;
    LVITEMW item{}; item.mask = LVIF_PARAM; item.iItem = sel;
    ListView_GetItem(listHooks_, &item);
    auto res = injector_.RemoveHook((int)item.lParam);
    RebuildHookListUi();
    RefreshMemoryView();
    int n = MultiByteToWideChar(CP_UTF8, 0, res.message.c_str(), -1, nullptr, 0);
    std::wstring mw(n > 0 ? n - 1 : 0, L'\0');
    if (n > 1) MultiByteToWideChar(CP_UTF8, 0, res.message.c_str(), -1, mw.data(), n);
    UpdateStatus(mw);
}

void AppWindow::OnRemoveAllHooks() {
    auto res = injector_.RemoveAllHooks();
    RebuildHookListUi();
    RefreshMemoryView();
    int n = MultiByteToWideChar(CP_UTF8, 0, res.message.c_str(), -1, nullptr, 0);
    std::wstring mw(n > 0 ? n - 1 : 0, L'\0');
    if (n > 1) MultiByteToWideChar(CP_UTF8, 0, res.message.c_str(), -1, mw.data(), n);
    UpdateStatus(mw);
}
