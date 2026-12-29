# MemDebug - 本机内存读写调试工具（含 AI 操控）

面向 **Windows 11 本机项目开发 / 内存调试** 的轻量 CE 风格工具。
纯 C++ / Win32 实现。支持接入 **自定义 AI API（OpenAI 兼容）**，由模型通过工具调用执行读/写/扫描等内存操作。

> 仅用于调试你自己有权限的进程。请勿用于未授权程序。

## 功能

### 内存调试
- 进程列表选择 / 过滤 / 附加
- 十六进制内存视图 + ASCII + 类型解码
- 地址跳转（`0x...` / `module.dll+offset`）
- 数值扫描与再次扫描
- 写入、地址列表、冻结

### AI 助手
- 自定义 **Base URL / API Key / Model**
- 兼容 OpenAI `v1/chat/completions` 协议（多数中转/自建网关可用）
- AI 可调用工具：
  - `get_status` / `list_modules`
  - `read_memory` / `write_memory` / `goto_address`
  - `first_scan` / `next_scan` / `new_scan` / `list_scan_results`
  - `add_address` / `list_addresses` / `set_freeze`
- 配置保存在：`%APPDATA%\MemDebug\ai_config.ini`

## 编译

```bat
cd /d <项目目录>
build.bat
```

产物：
- `bin\MemDebug.exe`
- `bin\SampleTarget.exe`

## 使用

1. 运行 `SampleTarget.exe`（或你的程序）
2. 运行 `MemDebug.exe`，附加目标进程
3. 点 **AI Settings**：
   - Base URL 例：`https://api.openai.com/v1` 或你的网关 `https://your.gateway/v1`
   - 填入 API Key、Model（如 `gpt-4o-mini`）
4. 在右下角 AI 面板输入需求，点 **Send AI**

### 示例提问
- `先看当前附加状态，然后读取 g_health 附近？我还不知道地址，先对 int 值 100 做 first_scan`
- `把地址 0x... 的 4 字节改成 999，并加入地址列表`
- `列出模块，跳到 SampleTarget.exe 基址，给我前 64 字节 hex`

## API 说明
- 请求：`POST {baseUrl}/chat/completions`
- Header：`Authorization: Bearer <api_key>`
- 若 baseUrl 已包含 `/chat/completions` 则不会重复拼接
- 需要本机可访问该 API 的网络权限

## 技术栈
- Win32 UI + Common Controls
- `ReadProcessMemory` / `WriteProcessMemory` / `VirtualQueryEx`
- WinHTTP 调用 AI
- OpenAI tools / function calling 多轮工具循环

## 注入 / Hook（可由 AI 控制）

UI 左下 **Inject / Hooks**：
- Inject DLL...：远程 LoadLibraryW 注入
- Inject Shellcode：执行 SC Hex 机器码
- Remove Hook / Remove All：恢复并清理

AI 工具：`remote_alloc`/`remote_free`/`inject_dll`/`inject_shellcode`/`create_remote_thread`/`install_inline_hook`/`install_jump_hook`/`patch_bytes`/`nop_bytes`/`remove_hook`/`remove_all_hooks`/`list_hooks`

测试 DLL：`bin\SampleInjectDll.dll`（注入后弹窗）
注意：调试器与目标需同架构（默认 x64），仅用于本机自有进程调试。

## 本地接口（oakridge 专用，仅 127.0.0.1）

MemDebug 启动后暴露一个**只绑定本机回环地址**的 HTTP 接口，供 oakridge 编排层
下发「bluebox 捕获到的 payload → Sandboxie 沙箱内动态分析」任务。
没有远程监听选项；来源必须是 127.0.0.1，且除 `/health` 外都要带 `X-Agent-Token`。

配置：`%APPDATA%\MemDebug\agent_api.ini`（首次启动自动生成，含随机 token）

```ini
enabled=1
port=8740
token=<随机 48 位 hex；填到 oakridge 设置 → memdebug.token>
sandboxie_start=            ; 留空 = 自动探测 C:\Program Files\Sandboxie-Plus\Start.exe 等
box=BlueTeamDynamic
timeout_s=60
```

### 端点

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/agent/v1/health` | 公开最小响应 |
| GET | `/api/agent/v1/manifest` | 任务类型 + Sandboxie 是否可用 |
| POST | `/api/agent/v1/dynamic/analyze` | 提交动态 payload 分析任务 |
| GET | `/api/agent/v1/tasks` | 最近任务 |
| GET | `/api/agent/v1/tasks/<task_id>` | 任务状态/结果 |
| POST | `/api/agent/v1/tasks/<task_id>/cancel` | 取消（置 cancel 标志） |

`POST /api/agent/v1/dynamic/analyze` 请求体：

```json
{
  "task_id": "mem-0001", "kind": "dynamic_analyze",
  "params": {
    "payload_path": "D:/tran_mod/blue-team-agent/sandbox/vault/<case>/<file>",
    "sha256": "<期望哈希，可空>",
    "timeout_s": 60, "box": "BlueTeamDynamic", "wait": false
  },
  "scope_ref": "engagement-2026-Q3-001", "issued_by": "oakridge"
}
```

返回 `202 {"ok":true,"task_id":"…","status":"running"}`（`wait:true` 时同步返回 200 + 结果）；
之后用 `GET /tasks/<task_id>` 轮询。

### 动态分析做了什么

1. 校验样本存在并计算 SHA-256（与 `sha256` 期望值比对，写入 `sha256_match`）。
2. 通过 Sandboxie `Start.exe /box:<box> "<payload>"` 在沙箱内启动样本。
   **找不到 `Start.exe` 时直接返回 `status=blocked`，绝不在沙箱外执行样本（fail-closed）。**
3. 分析窗口内轮询新出现的进程（Toolhelp32 快照对比基线），对每个新进程扫描私有提交内存里的
   行为字符串指标（`http://`、`powershell`、`CreateRemoteThread`、`VirtualAllocEx`、
   `CurrentVersion\Run`、`URLDownloadToFile`、`private_pe_image` 等），限制总读取量。
4. 超时后尽力终止本次窗口内仍在运行的沙箱进程（`terminated_pids`），不碰其他进程。
5. 结果：`status`（`done` / `timeout` / `cancelled` / `blocked` / `failed`）、`processes[]`、
   `indicators[]`、`verdict`（`suspicious` / `no_indicators` / `no_child_process_observed`）。
   沙箱网络隔离是否生效由 bluebox `sandbox/sandboxie.py` 的差分验证负责，
   这里如实标注 `network_isolation_verified: false`。

自检：

```bat
build.bat
bin\MemDebugAgentApiTest.exe     :: 19 项：SHA-256 向量 / 401 / 400 / fail-closed / 轮询 / 取消
```

## 许可证

本项目基于 [MIT License](LICENSE) 开源。
