#pragma once

#include <Windows.h>
#include <string>
#include <vector>
#include <memory>
#include "ProcessMemory.h"
#include "MemoryScanner.h"
#include "MemoryTypes.h"
#include "AiAgent.h"
#include "InjectHook.h"
#include <functional>

class AppWindow : public IAiMemoryHost {
public:
    AppWindow();
    ~AppWindow();

    bool Create(HINSTANCE instance);
    int Run();

    bool IsAttached() const override;
    DWORD AttachedPid() const override;
    std::wstring AttachedName() const override;
    ProcessMemory& Process() override;
    MemoryScanner& Scanner() override;
    std::vector<ModuleInfo>& Modules() override;
    std::vector<AddressEntry>& AddressList() override;
    uintptr_t ViewAddress() const override;
    void SetViewAddress(uintptr_t addr) override;
    void RequestUiRefresh() override;
    std::string ExecuteOnUiThread(const std::function<std::string()>& fn) override;
    InjectHookManager& Injector() override;

private:
    static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
    static LRESULT CALLBACK ProcessDlgProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
    LRESULT HandleMessage(UINT msg, WPARAM wParam, LPARAM lParam);

    void OnCreate();
    void OnSize(int width, int height);
    void OnCommand(WPARAM wParam, LPARAM lParam);
    void OnNotify(LPARAM lParam);
    void OnTimer(WPARAM timerId);
    void OnDestroy();

    void CreateControls();
    void LayoutControls(int width, int height);
    void RefreshProcessListUi();
    void OpenProcessDialog();
    void AttachSelectedProcess(DWORD pid, const std::wstring& name);
    void DetachProcess();
    void RefreshModules();
    void JumpToAddress();
    void RefreshMemoryView();
    void WriteFromPanel();
    void FirstScan();
    void NextScan();
    void NewScan();
    void AddSelectedScanToList();
    void AddManualAddress();
    void RefreshAddressListValues();
    void ApplyFrozenValues();
    void UpdateStatus(const std::wstring& text);
    void FillValueTypeCombo(HWND combo);
    ScanValueType GetSelectedValueType(HWND combo) const;
    std::wstring GetWindowTextWstr(HWND hwnd) const;
    std::string GetWindowTextUtf8(HWND hwnd) const;
    uintptr_t ParseAddress(const std::wstring& text) const;
    void SetHexSelectionFromClick(int x, int y);

    void OpenAiSettingsDialog();
    void SendAiChat();
    void ClearAiChat();
    void AppendAiChat(const std::wstring& who, const std::wstring& text);
    void OnAiChatDone();
    void RebuildScanListFromScanner();
    void RebuildAddressListUi();
    void RebuildHookListUi();
    void OnInjectDll();
    void OnInjectShellcode();
    void OnRemoveSelectedHook();
    void OnRemoveAllHooks();

    static LRESULT CALLBACK AiSettingsDlgProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
    static DWORD WINAPI AiWorkerThread(LPVOID param);

    HINSTANCE instance_ = nullptr;
    HWND hwnd_ = nullptr;
    HFONT font_ = nullptr;
    HFONT monoFont_ = nullptr;

    // Top bar
    HWND btnProcess_ = nullptr;
    HWND lblProcess_ = nullptr;
    HWND editAddress_ = nullptr;
    HWND btnGoto_ = nullptr;
    HWND btnRefresh_ = nullptr;
    HWND cmbModule_ = nullptr;
    HWND btnAddModuleBase_ = nullptr;

    // Memory view
    HWND editHex_ = nullptr;

    // Scan panel
    HWND cmbScanType_ = nullptr;
    HWND cmbValueType_ = nullptr;
    HWND editValueA_ = nullptr;
    HWND editValueB_ = nullptr;
    HWND btnFirstScan_ = nullptr;
    HWND btnNextScan_ = nullptr;
    HWND btnNewScan_ = nullptr;
    HWND listScan_ = nullptr;

    // Write panel
    HWND cmbWriteType_ = nullptr;
    HWND editWriteValue_ = nullptr;
    HWND btnWrite_ = nullptr;
    HWND btnAddAddress_ = nullptr;

    // Address list
    HWND listAddress_ = nullptr;
    HWND status_ = nullptr;

    ProcessMemory process_;
    MemoryScanner scanner_{process_};
    InjectHookManager injector_{process_};
    std::vector<ModuleInfo> modules_;
    std::vector<AddressEntry> addressList_;
    std::vector<ProcessInfo> processDialogList_;

    uintptr_t viewAddress_ = 0;
    size_t viewSize_ = 512;
    DWORD attachedPid_ = 0;
    std::wstring attachedName_;

    HWND editAiChat_ = nullptr;
    HWND editAiInput_ = nullptr;
    HWND btnAiSend_ = nullptr;
    HWND btnAiSettings_ = nullptr;
    HWND btnAiClear_ = nullptr;
    HWND lblAiStatus_ = nullptr;
    HWND btnInjectDll_ = nullptr;
    HWND btnInjectSc_ = nullptr;
    HWND btnRemoveHook_ = nullptr;
    HWND btnRemoveAllHooks_ = nullptr;
    HWND editShellcode_ = nullptr;
    HWND listHooks_ = nullptr;


    AiAgent aiAgent_{*this};
    std::wstring aiPendingReply_;
    std::string aiPendingError_;
    std::string aiPendingUser_;
    HANDLE aiThread_ = nullptr;
    bool aiBusy_ = false;
    CRITICAL_SECTION aiLock_{};
    std::function<std::string()> aiUiTask_;
    HANDLE aiUiDoneEvent_ = nullptr;
    std::string aiUiResult_;
};

